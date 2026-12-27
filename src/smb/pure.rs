//! Pure-Rust SMB enumeration backend (cross-platform; supports remote auth and pass-the-hash).
//!
//! Adapts the async `sm-smb` client to the synchronous [`ShareEnumerator`] trait by driving it
//! on a short-lived current-thread Tokio runtime per host (so concurrent calls from the scan's
//! thread pool never share a runtime). Shares and their DACLs are mapped into the core model;
//! SIDs are shown as friendly names where well known, else as `S-1-…` strings.

use crate::crawl::{CrawlConfig, InterestingMatcher};
use crate::model::{AccessType, FileEntry, NtfsAce, Share, ShareAcl};
use crate::secrets::DEFAULT_MAX_SECRET_FILE;
use crate::smb::ShareEnumerator;
use sm_auth::Credential;
use sm_secrets::Registry;
use sm_smb::client::{
    crawl_host, crawl_host_kerberos, enumerate_host, enumerate_host_kerberos, CrawledEntry,
    EnumeratedShare,
};
use sm_smb::sd::{mask_to_right, mask_to_right_ntfs, well_known_name};
use std::sync::Arc;
use std::time::Duration;

/// A Kerberos identity for the pure-Rust backend: a TGT obtained once (one AS-REQ), reused to mint
/// a `cifs/<host>` service ticket per target. Cheap to clone (the TGT is shared behind an `Arc`),
/// so the same identity serves every worker thread.
#[derive(Clone)]
pub struct KerberosAuth {
    tgt: Arc<sm_krb::Tgt>,
    kdc: String,
}

impl KerberosAuth {
    /// Acquire a TGT for `username`@`realm` from the KDC at `kdc` using a password (one AS-REQ).
    pub fn acquire(kdc: &str, realm: &str, username: &str, password: &str) -> anyhow::Result<Self> {
        let tgt = sm_krb::get_tgt(kdc, realm, username, password)
            .map_err(|e| anyhow::anyhow!("Kerberos AS-REQ to {kdc} for {username}@{realm}: {e}"))?;
        Ok(KerberosAuth {
            tgt: Arc::new(tgt),
            kdc: kdc.to_string(),
        })
    }

    /// Pass-the-key: obtain a TGT with a long-term Kerberos `key` (a dumped AES key) instead of a
    /// password (one AS-REQ, no password on the wire).
    pub fn acquire_with_key(
        kdc: &str,
        realm: &str,
        username: &str,
        key: sm_krb::Key,
    ) -> anyhow::Result<Self> {
        let tgt = sm_krb::get_tgt_with_key(kdc, realm, username, &key).map_err(|e| {
            anyhow::anyhow!("Kerberos AS-REQ (pass-the-key) to {kdc} for {username}@{realm}: {e}")
        })?;
        Ok(KerberosAuth {
            tgt: Arc::new(tgt),
            kdc: kdc.to_string(),
        })
    }

    /// Pass-the-ticket: build from an already-obtained TGT (parsed from a `.kirbi`), so no AS-REQ /
    /// password is needed — only the KDC to mint service tickets against.
    pub fn from_tgt(tgt: sm_krb::Tgt, kdc: &str) -> Self {
        KerberosAuth {
            tgt: Arc::new(tgt),
            kdc: kdc.to_string(),
        }
    }

    /// Request a `cifs/<host>` service ticket (one TGS-REQ). `host` must be the SPN FQDN.
    fn service_ticket(&self, host: &str) -> anyhow::Result<sm_krb::ServiceTicket> {
        sm_krb::get_service_ticket(&self.kdc, &self.tgt, &["cifs", host])
            .map_err(|e| anyhow::anyhow!("Kerberos TGS-REQ for cifs/{host}: {e}"))
    }

    /// Request a service ticket for an arbitrary SPN (e.g. `MSSQLSvc/db.lab.local:1433`), splitting
    /// it into Kerberos name components on `/`. Used for Kerberoasting.
    pub fn ticket_for_spn(&self, spn: &str) -> anyhow::Result<sm_krb::ServiceTicket> {
        let parts: Vec<&str> = spn.split('/').collect();
        sm_krb::get_service_ticket(&self.kdc, &self.tgt, &parts)
            .map_err(|e| anyhow::anyhow!("Kerberos TGS-REQ for {spn}: {e}"))
    }

    /// The realm of the underlying TGT (the hash's realm field for Kerberoasting).
    pub fn realm(&self) -> &str {
        &self.tgt.realm
    }
}

/// Last path component of a backslash/forward-slash relative path.
fn base_name(rel: &str) -> &str {
    rel.rsplit(['\\', '/']).next().unwrap_or(rel)
}

/// Crawl the named shares on `host` over an **authenticated pure-Rust SMB session**, so a remote
/// / pass-the-hash identity walks directories and reads files *as that identity* (not via the OS
/// UNC layer, which has no session to this host). Secret-candidate files (those a parser wants,
/// under the read cap) are read in-session and their bytes carried in [`FileEntry::content`];
/// everything else is listed without a read. Shares in `cfg.skip_shares` (IPC$, and C$/ADMIN$
/// unless `--crawl-admin`) are not crawled.
pub fn crawl_host_files(
    host: &str,
    cred: &Credential,
    share_names: &[String],
    cfg: &CrawlConfig,
    matcher: &InterestingMatcher,
) -> anyhow::Result<Vec<FileEntry>> {
    let targets: Vec<String> = share_names
        .iter()
        .filter(|s| !cfg.is_skipped(s))
        .cloned()
        .collect();
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    // Read only files a secret parser is interested in, bounded by the secret-scan cap, so the
    // crawl does not pull every file off the wire.
    let reg = Registry::with_defaults();
    let read_if = |_share: &str, rel: &str, size: u64| -> Option<usize> {
        if size <= DEFAULT_MAX_SECRET_FILE && reg.wants_path(base_name(rel), rel) {
            Some(size as usize)
        } else {
            None
        }
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| anyhow::anyhow!("tokio runtime: {e}"))?;
    let entries = rt
        .block_on(crawl_host(
            host,
            cred,
            Duration::from_secs(10),
            &targets,
            cfg.max_depth,
            cfg.max_files_per_share,
            cfg.want_acls,
            read_if,
        ))
        .map_err(|e| anyhow::anyhow!("{host}: {e}"))?;

    Ok(entries
        .into_iter()
        .map(|e| map_entry(host, e, matcher))
        .collect())
}

/// Like [`crawl_host_files`] but authenticates with Kerberos (no password on the SMB wire). `host`
/// must be the SPN FQDN the `kerb` identity can get a `cifs/<host>` ticket for.
pub fn crawl_host_files_kerberos(
    host: &str,
    kerb: &KerberosAuth,
    share_names: &[String],
    cfg: &CrawlConfig,
    matcher: &InterestingMatcher,
) -> anyhow::Result<Vec<FileEntry>> {
    let targets: Vec<String> = share_names
        .iter()
        .filter(|s| !cfg.is_skipped(s))
        .cloned()
        .collect();
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    let reg = Registry::with_defaults();
    let read_if = |_share: &str, rel: &str, size: u64| -> Option<usize> {
        if size <= DEFAULT_MAX_SECRET_FILE && reg.wants_path(base_name(rel), rel) {
            Some(size as usize)
        } else {
            None
        }
    };
    let ticket = kerb.service_ticket(host)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| anyhow::anyhow!("tokio runtime: {e}"))?;
    let entries = rt
        .block_on(crawl_host_kerberos(
            host,
            kerb.tgt.as_ref(),
            &ticket,
            Duration::from_secs(10),
            &targets,
            cfg.max_depth,
            cfg.max_files_per_share,
            cfg.want_acls,
            read_if,
        ))
        .map_err(|e| anyhow::anyhow!("{host}: {e}"))?;
    Ok(entries
        .into_iter()
        .map(|e| map_entry(host, e, matcher))
        .collect())
}

/// Map a session [`CrawledEntry`] into the core [`FileEntry`], classifying interest by name and
/// synthesizing a UNC-style display path (bytes, when present, are carried for secret parsing).
fn map_entry(host: &str, e: CrawledEntry, matcher: &InterestingMatcher) -> FileEntry {
    let name = base_name(&e.rel_path).to_string();
    let interest = if e.is_dir { None } else { matcher.check(&name) };
    let is_dir = e.is_dir;
    // Owner/group carry an LSAT-resolved name (or a raw SID when unresolved); map a bare SID to its
    // friendly well-known name, else show it as-is — the same precedence `map_share` uses.
    let resolve = |s: String| well_known_name(&s).map(|n| n.to_string()).unwrap_or(s);
    let ntfs_acls = e
        .acls
        .iter()
        .map(|a| NtfsAce {
            identity: a
                .name
                .clone()
                .or_else(|| well_known_name(&a.sid).map(|n| n.to_string()))
                .unwrap_or_else(|| a.sid.clone()),
            permissions: mask_to_right_ntfs(a.mask, is_dir).to_string(),
            access_type: if a.allow {
                AccessType::Allow
            } else {
                AccessType::Deny
            },
            sid: if a.sid.is_empty() {
                None
            } else {
                Some(a.sid.clone())
            },
            access_mask: Some(a.mask),
        })
        .collect();
    FileEntry {
        computer: host.to_string(),
        share_name: e.share.clone(),
        unc_path: format!("\\\\{host}\\{}\\{}", e.share, e.rel_path),
        relative_path: e.rel_path,
        is_dir,
        size: e.size,
        created: None,
        modified: None,
        accessed: None,
        interesting: interest.is_some(),
        interest_reason: interest,
        owner: e.owner.map(resolve),
        group: e.group.map(resolve),
        ntfs_acls,
        content: e.content,
    }
}

/// How the pure-Rust enumerator authenticates: NTLM (password / pass-the-hash / anonymous) or
/// Kerberos (ticket, no password on the wire).
enum PureAuth {
    Credential(Credential),
    Kerberos(KerberosAuth),
}

pub struct PureRustEnumerator {
    auth: PureAuth,
    connect_timeout: Duration,
}

impl PureRustEnumerator {
    pub fn new(cred: Credential) -> Self {
        PureRustEnumerator {
            auth: PureAuth::Credential(cred),
            connect_timeout: Duration::from_secs(10),
        }
    }

    /// Build an enumerator that authenticates every host with Kerberos (no password on the wire).
    pub fn new_kerberos(kerb: KerberosAuth) -> Self {
        PureRustEnumerator {
            auth: PureAuth::Kerberos(kerb),
            connect_timeout: Duration::from_secs(10),
        }
    }
}

impl ShareEnumerator for PureRustEnumerator {
    fn enumerate(&self, host: &str) -> anyhow::Result<Vec<Share>> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| anyhow::anyhow!("tokio runtime: {e}"))?;
        let shares = match &self.auth {
            PureAuth::Credential(cred) => rt
                .block_on(enumerate_host(host, cred, self.connect_timeout, true))
                .map_err(|e| anyhow::anyhow!("{host}: {e}"))?,
            PureAuth::Kerberos(kerb) => {
                // Mint the per-host service ticket synchronously (blocking TCP/88) before entering
                // the async SMB runtime.
                let ticket = kerb.service_ticket(host)?;
                rt.block_on(enumerate_host_kerberos(
                    host,
                    kerb.tgt.as_ref(),
                    &ticket,
                    self.connect_timeout,
                    true,
                ))
                .map_err(|e| anyhow::anyhow!("{host}: {e}"))?
            }
        };
        Ok(shares.into_iter().map(|s| map_share(host, s)).collect())
    }

    fn backend_name(&self) -> &'static str {
        match &self.auth {
            PureAuth::Kerberos(_) => "pure-rust (kerberos)",
            PureAuth::Credential(_) => "pure-rust",
        }
    }
}

fn map_share(host: &str, s: EnumeratedShare) -> Share {
    let remark = if s.remark.is_empty() {
        None
    } else {
        Some(s.remark.clone())
    };
    let acls = s
        .acls
        .iter()
        .map(|a| ShareAcl {
            computer: host.to_string(),
            share_name: s.name.clone(),
            share_path: None,
            share_remark: remark.clone(),
            identity: a
                .name
                .clone()
                .or_else(|| well_known_name(&a.sid).map(|n| n.to_string()))
                .unwrap_or_else(|| a.sid.clone()),
            permissions: mask_to_right(a.mask).to_string(),
            access_type: if a.allow {
                AccessType::Allow
            } else {
                AccessType::Deny
            },
            sid: if a.sid.is_empty() {
                None
            } else {
                Some(a.sid.clone())
            },
            access_mask: Some(a.mask),
        })
        .collect();
    Share {
        computer: host.to_string(),
        name: s.name,
        path: None,
        remark,
        acls,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sm_smb::sd::Ace;

    #[test]
    fn maps_enumerated_share_and_acls() {
        let es = EnumeratedShare {
            name: "Finance".to_string(),
            share_type: 0,
            remark: "Shared drive".to_string(),
            acls: vec![
                Ace {
                    sid: "S-1-1-0".to_string(),
                    mask: 0x001F_01FF,
                    allow: true,
                    name: None,
                }, // Everyone / Full
                Ace {
                    sid: "S-1-5-21-1-2-3-1234".to_string(),
                    mask: 0x0012_00A9,
                    allow: false,
                    name: None,
                }, // deny Read
            ],
        };
        let share = map_share("FS01", es);
        assert_eq!(share.computer, "FS01");
        assert_eq!(share.name, "Finance");
        assert_eq!(share.remark.as_deref(), Some("Shared drive"));
        assert_eq!(share.acls.len(), 2);

        let a0 = &share.acls[0];
        assert_eq!(a0.identity, "Everyone"); // well-known SID resolved to a friendly name
        assert_eq!(a0.permissions, "Full Control");
        assert_eq!(a0.access_type, AccessType::Allow);

        let a1 = &share.acls[1];
        assert_eq!(a1.identity, "S-1-5-21-1-2-3-1234"); // unknown SID kept as string
        assert_eq!(a1.permissions, "Read");
        assert_eq!(a1.access_type, AccessType::Deny);
    }

    #[test]
    fn lsat_resolved_name_wins_over_raw_sid() {
        let es = EnumeratedShare {
            name: "Finance".to_string(),
            share_type: 0,
            remark: String::new(),
            acls: vec![Ace {
                sid: "S-1-5-21-702416465-2486622974-2972522756-1126".to_string(),
                mask: 0x0012_00A9,
                allow: true,
                name: Some("LAB\\smlab_dom_users".to_string()),
            }],
        };
        let share = map_share("DC01", es);
        // A custom domain principal that LSAT resolved shows the name, not the raw SID.
        assert_eq!(share.acls[0].identity, "LAB\\smlab_dom_users");
    }

    #[test]
    fn maps_crawled_entry_with_content_and_interest() {
        let m = InterestingMatcher::default();
        let f = map_entry(
            "FS01",
            CrawledEntry {
                share: "Finance".into(),
                rel_path: "sub\\web.config".into(),
                is_dir: false,
                size: 42,
                content: Some(b"<configuration/>".to_vec()),
                owner: None,
                group: None,
                acls: Vec::new(),
            },
            &m,
        );
        assert_eq!(f.computer, "FS01");
        assert_eq!(f.share_name, "Finance");
        assert_eq!(f.relative_path, "sub\\web.config");
        // UNC-style display path is synthesized from host/share/rel.
        assert_eq!(f.unc_path, "\\\\FS01\\Finance\\sub\\web.config");
        assert!(!f.is_dir);
        assert_eq!(f.size, 42);
        assert!(f.interesting); // web.config is a known sensitive file
        assert!(f.interest_reason.is_some());
        assert_eq!(f.content.as_deref(), Some(b"<configuration/>".as_slice()));
        // No ACL data collected -> owner/group/ntfs_acls stay empty (byte-stable default crawl).
        assert!(f.owner.is_none() && f.group.is_none() && f.ntfs_acls.is_empty());
    }

    #[test]
    fn maps_directory_entry_without_interest_or_content() {
        let m = InterestingMatcher::default();
        let f = map_entry(
            "FS01",
            CrawledEntry {
                share: "Finance".into(),
                rel_path: "sub".into(),
                is_dir: true,
                size: 0,
                content: None,
                owner: None,
                group: None,
                acls: Vec::new(),
            },
            &m,
        );
        assert!(f.is_dir);
        assert!(!f.interesting);
        assert!(f.interest_reason.is_none());
        assert!(f.content.is_none());
    }

    #[test]
    fn maps_ntfs_acls_owner_group_and_identity_precedence() {
        use sm_smb::sd::Ace;
        let m = InterestingMatcher::default();
        let f = map_entry(
            "FS01",
            CrawledEntry {
                share: "Finance".into(),
                rel_path: "reports\\q4.xlsx".into(),
                is_dir: false,
                size: 10,
                content: None,
                // owner already LSAT-resolved; group a bare well-known SID.
                owner: Some("LAB\\Administrator".into()),
                group: Some("S-1-5-18".into()),
                acls: vec![
                    Ace {
                        sid: "S-1-1-0".into(),
                        mask: 0x001F_01FF,
                        allow: true,
                        name: None,
                    }, // Everyone / FullControl (well-known fallback)
                    Ace {
                        sid: "S-1-5-21-1-2-3-1126".into(),
                        mask: 0x0012_0089,
                        allow: false,
                        name: Some("LAB\\devs".into()),
                    }, // LSAT name wins; deny Read
                ],
            },
            &m,
        );
        // owner kept as the LSAT name; group's well-known SID resolved to a friendly name.
        assert_eq!(f.owner.as_deref(), Some("LAB\\Administrator"));
        assert_eq!(f.group.as_deref(), Some("SYSTEM"));
        assert_eq!(f.ntfs_acls.len(), 2);
        assert_eq!(f.ntfs_acls[0].identity, "Everyone");
        assert_eq!(f.ntfs_acls[0].permissions, "FullControl");
        assert_eq!(f.ntfs_acls[0].access_type, AccessType::Allow);
        assert_eq!(f.ntfs_acls[0].sid.as_deref(), Some("S-1-1-0"));
        assert_eq!(f.ntfs_acls[0].access_mask, Some(0x001F_01FF));
        assert_eq!(f.ntfs_acls[1].identity, "LAB\\devs"); // LSAT name over raw SID
        assert_eq!(f.ntfs_acls[1].permissions, "Read");
        assert_eq!(f.ntfs_acls[1].access_type, AccessType::Deny);
    }

    #[test]
    fn empty_remark_becomes_none() {
        let es = EnumeratedShare {
            name: "IPC$".to_string(),
            share_type: 3,
            remark: String::new(),
            acls: vec![],
        };
        let share = map_share("FS01", es);
        assert!(share.remark.is_none());
        assert!(share.acls.is_empty());
    }
}
