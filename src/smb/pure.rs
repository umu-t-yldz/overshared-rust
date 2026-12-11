//! Pure-Rust SMB enumeration backend (cross-platform; supports remote auth and pass-the-hash).
//!
//! Adapts the async `sm-smb` client to the synchronous [`ShareEnumerator`] trait by driving it
//! on a short-lived current-thread Tokio runtime per host (so concurrent calls from the scan's
//! thread pool never share a runtime). Shares and their DACLs are mapped into the core model;
//! SIDs are shown as friendly names where well known, else as `S-1-…` strings.

use crate::crawl::{CrawlConfig, InterestingMatcher};
use crate::model::{AccessType, FileEntry, Share, ShareAcl};
use crate::secrets::DEFAULT_MAX_SECRET_FILE;
use crate::smb::ShareEnumerator;
use sm_auth::Credential;
use sm_secrets::Registry;
use sm_smb::client::{crawl_host, enumerate_host, CrawledEntry, EnumeratedShare};
use sm_smb::sd::{mask_to_right, well_known_name};
use std::time::Duration;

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
    FileEntry {
        computer: host.to_string(),
        share_name: e.share.clone(),
        unc_path: format!("\\\\{host}\\{}\\{}", e.share, e.rel_path),
        relative_path: e.rel_path,
        is_dir: e.is_dir,
        size: e.size,
        created: None,
        modified: None,
        accessed: None,
        interesting: interest.is_some(),
        interest_reason: interest,
        content: e.content,
    }
}

pub struct PureRustEnumerator {
    cred: Credential,
    connect_timeout: Duration,
}

impl PureRustEnumerator {
    pub fn new(cred: Credential) -> Self {
        PureRustEnumerator {
            cred,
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
        let shares = rt
            .block_on(enumerate_host(host, &self.cred, self.connect_timeout, true))
            .map_err(|e| anyhow::anyhow!("{host}: {e}"))?;
        Ok(shares.into_iter().map(|s| map_share(host, s)).collect())
    }

    fn backend_name(&self) -> &'static str {
        "pure-rust"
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
            },
            &m,
        );
        assert!(f.is_dir);
        assert!(!f.interesting);
        assert!(f.interest_reason.is_none());
        assert!(f.content.is_none());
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
