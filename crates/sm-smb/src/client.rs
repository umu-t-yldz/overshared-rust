//! High-level entry point: authenticate to a host and return its shares with ACLs.
//!
//! This is the single call the scan pipeline / backend selector uses for the pure-Rust path.
//! It ties together connect → negotiate → NTLM session-setup → tree-connect IPC$ → DCERPC
//! `srvsvc` enumeration → per-share DACL retrieval.

use std::collections::HashMap;
use std::time::Duration;

use sm_auth::Credential;

use crate::sd::Ace;
use crate::session::SessionError;
use crate::srvsvc::{SrvError, SrvsvcClient};
use crate::transport::Connection;
use crate::{ops, session, wire};

/// A share plus its share-level DACL.
#[derive(Debug, Clone)]
pub struct EnumeratedShare {
    pub name: String,
    pub share_type: u32,
    pub remark: String,
    /// Share-level ACEs. Empty if the server denied the level-502 query (non-admin).
    pub acls: Vec<Ace>,
}

/// Connect to `host`, authenticate with `cred`, and return its shares (with ACLs where readable).
///
/// `want_acls` controls whether the (admin-only) level-502 DACL query is attempted per share.
pub async fn enumerate_host(
    host: &str,
    cred: &Credential,
    connect_timeout: Duration,
    want_acls: bool,
) -> Result<Vec<EnumeratedShare>, SrvError> {
    let mut conn = connect_negotiate(host, connect_timeout).await?;
    session::authenticate(&mut conn, cred).await?;
    enum_after_auth(&mut conn, host, want_acls).await
}

/// Like [`enumerate_host`] but authenticates with a Kerberos service ticket (no password on the
/// wire). `ticket` must be for `cifs/<host-fqdn>`, and `host` must be that same FQDN.
pub async fn enumerate_host_kerberos(
    host: &str,
    tgt: &sm_krb::Tgt,
    ticket: &sm_krb::ServiceTicket,
    connect_timeout: Duration,
    want_acls: bool,
) -> Result<Vec<EnumeratedShare>, SrvError> {
    let mut conn = connect_negotiate(host, connect_timeout).await?;
    session::kerberos_login(&mut conn, tgt, ticket).await?;
    enum_after_auth(&mut conn, host, want_acls).await
}

/// Connect to `host` and run the SMB NEGOTIATE, returning the ready-to-authenticate connection.
async fn connect_negotiate(
    host: &str,
    connect_timeout: Duration,
) -> Result<Connection, SessionError> {
    let mut conn = Connection::connect(host, connect_timeout).await?;
    conn.negotiate().await?;
    Ok(conn)
}

/// Shared post-authentication body: tree-connect IPC$, enumerate shares (+ DACLs + LSAT name
/// resolution when `want_acls`), used by both the NTLM and Kerberos entry points.
async fn enum_after_auth(
    conn: &mut Connection,
    host: &str,
    want_acls: bool,
) -> Result<Vec<EnumeratedShare>, SrvError> {
    let unc = format!("\\\\{host}\\IPC$");
    let tree = ops::tree_connect(conn, &unc).await?;
    let cli = SrvsvcClient::open(conn, tree.tree_id).await?;

    let shares = cli.enum_shares(conn).await?;
    let mut out = Vec::with_capacity(shares.len());
    for s in shares {
        let acls = if want_acls {
            cli.share_dacl(conn, &s.netname).await.unwrap_or_default()
        } else {
            Vec::new()
        };
        out.push(EnumeratedShare {
            name: s.netname,
            share_type: s.share_type,
            remark: s.remark,
            acls,
        });
    }

    cli.close(conn).await;

    // Resolve the domain SIDs the static well-known table can't name (custom principals,
    // RID >= 1000) to DOMAIN\name via one batched LSAT lookup over the same IPC$ tree. Best-effort:
    // a non-DC host, a denied policy open, or any LSAT failure just leaves those ACEs as raw SIDs.
    if want_acls {
        resolve_acl_names(conn, tree.tree_id, &mut out).await;
    }

    let _ = ops::tree_disconnect(conn, tree.tree_id).await;
    Ok(out)
}

/// Fill in `Ace::name` for every ACE whose SID is a non-well-known domain principal, using one
/// `LsarLookupSids` batch. Silently leaves SIDs unresolved on any error.
async fn resolve_acl_names(
    conn: &mut Connection,
    ipc_tree_id: u32,
    shares: &mut [EnumeratedShare],
) {
    let mut unknown: Vec<String> = Vec::new();
    for sh in shares.iter() {
        for a in &sh.acls {
            if crate::sd::well_known_name(&a.sid).is_none() && !unknown.contains(&a.sid) {
                unknown.push(a.sid.clone());
            }
        }
    }
    if unknown.is_empty() {
        return;
    }
    let Ok(map) = crate::lsarpc::resolve_sids(conn, ipc_tree_id, &unknown).await else {
        return;
    };
    for sh in shares.iter_mut() {
        for a in &mut sh.acls {
            if a.name.is_none() {
                if let Some(n) = map.get(&a.sid) {
                    a.name = Some(n.clone());
                }
            }
        }
    }
}

/// A file or directory discovered while crawling a share over the SMB session.
#[derive(Debug, Clone)]
pub struct CrawledEntry {
    pub share: String,
    /// Path relative to the share root, backslash-separated (e.g. `sub\\config.ini`).
    pub rel_path: String,
    pub is_dir: bool,
    pub size: u64,
    /// File bytes — present only when `read_if` asked for this file to be read.
    pub content: Option<Vec<u8>>,
    /// Owner principal of the object's NTFS security descriptor. A resolved `DOMAIN\name` after
    /// the LSAT pass (or a well-known / raw SID if unresolved); `None` unless per-object ACLs were
    /// collected (`want_acls`). Empty on the default crawl.
    pub owner: Option<String>,
    /// Group principal of the object's NTFS security descriptor (see `owner`).
    pub group: Option<String>,
    /// Per-object NTFS DACL ACEs. Empty unless per-object ACLs were collected (`want_acls`).
    pub acls: Vec<Ace>,
}

/// Join a share-relative directory path and an entry name with a backslash (root dir = empty).
fn join_rel(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}\\{name}")
    }
}

/// Crawl `shares` on `host` over the authenticated SMB session (not the OS UNC layer), so a
/// pass-the-hash / remote identity walks and reads files *as* `cred`.
///
/// `read_if(share, rel_path, size) -> Option<cap>` decides, per file, whether to read it and the
/// byte cap to read. Directory recursion is bounded by `max_depth` (root entries are depth 0);
/// each share records at most `max_files_per_share` files. Shares/dirs the identity cannot open
/// are skipped rather than failing the whole crawl.
///
/// `want_acls` opts into collecting each object's NTFS security descriptor (owner/group/DACL) via
/// one extra QUERY_INFO round-trip per object, then resolving SIDs through one batched LSAT lookup
/// over IPC$. It is off by default so the standard crawl pays no extra traffic.
#[allow(clippy::too_many_arguments)]
pub async fn crawl_host<F>(
    host: &str,
    cred: &Credential,
    connect_timeout: Duration,
    shares: &[String],
    max_depth: usize,
    max_files_per_share: usize,
    want_acls: bool,
    read_if: F,
) -> Result<Vec<CrawledEntry>, SrvError>
where
    F: Fn(&str, &str, u64) -> Option<usize>,
{
    let mut conn = connect_negotiate(host, connect_timeout).await?;
    session::authenticate(&mut conn, cred).await?;
    crawl_after_auth(
        &mut conn,
        host,
        shares,
        max_depth,
        max_files_per_share,
        want_acls,
        read_if,
    )
    .await
}

/// Like [`crawl_host`] but authenticates with a Kerberos service ticket (no password on the wire).
#[allow(clippy::too_many_arguments)]
pub async fn crawl_host_kerberos<F>(
    host: &str,
    tgt: &sm_krb::Tgt,
    ticket: &sm_krb::ServiceTicket,
    connect_timeout: Duration,
    shares: &[String],
    max_depth: usize,
    max_files_per_share: usize,
    want_acls: bool,
    read_if: F,
) -> Result<Vec<CrawledEntry>, SrvError>
where
    F: Fn(&str, &str, u64) -> Option<usize>,
{
    let mut conn = connect_negotiate(host, connect_timeout).await?;
    session::kerberos_login(&mut conn, tgt, ticket).await?;
    crawl_after_auth(
        &mut conn,
        host,
        shares,
        max_depth,
        max_files_per_share,
        want_acls,
        read_if,
    )
    .await
}

/// Shared post-authentication crawl body, used by both the NTLM and Kerberos entry points.
#[allow(clippy::too_many_arguments)]
async fn crawl_after_auth<F>(
    conn: &mut Connection,
    host: &str,
    shares: &[String],
    max_depth: usize,
    max_files_per_share: usize,
    want_acls: bool,
    read_if: F,
) -> Result<Vec<CrawledEntry>, SrvError>
where
    F: Fn(&str, &str, u64) -> Option<usize>,
{
    // AdditionalInformation for a per-object SECURITY query: owner + group + DACL (SACL skipped —
    // it needs ACCESS_SYSTEM_SECURITY + SeSecurityPrivilege).
    const SD_INFO: u32 = wire::secinfo::OWNER | wire::secinfo::GROUP | wire::secinfo::DACL;
    // DesiredAccess additions when collecting SDs — READ_CONTROL is required or QUERY_INFO SECURITY
    // is denied.
    let dir_access = wire::create::FILE_LIST_DIRECTORY | wire::create::FILE_READ_ATTRIBUTES;

    let mut out = Vec::new();
    for share in shares {
        let unc = format!("\\\\{host}\\{share}");
        let tree = match ops::tree_connect(conn, &unc).await {
            Ok(t) => t,
            Err(_) => continue, // identity has no access to this share
        };
        let share_start = out.len();
        // Directory SDs, keyed by share-relative path, collected while each directory handle is
        // open and applied to that share's directory entries at the end of the share.
        let mut dir_sds: HashMap<String, crate::sd::SecurityDescriptor> = HashMap::new();
        let mut files_seen = 0usize;
        // Depth-first stack of (relative dir path, depth); root is "".
        let mut stack = vec![(String::new(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            // Open the directory. When collecting ACLs we ask for READ_CONTROL so the directory's
            // own SECURITY descriptor can be queried; if that open is denied we retry once WITHOUT
            // READ_CONTROL so an identity with list/traverse but not READ_CONTROL still enumerates
            // (and secret-scans) the whole subtree — it just won't carry an SD. `has_read_control`
            // tracks whether the handle can actually serve the SECURITY query.
            let (dir_fid, has_read_control) = if want_acls {
                match ops::open(
                    conn,
                    tree.tree_id,
                    &dir,
                    dir_access | wire::create::READ_CONTROL,
                    wire::create::FILE_DIRECTORY_FILE,
                )
                .await
                {
                    Ok(f) => (f, true),
                    // READ_CONTROL denied — fall back to a plain open so the subtree is not lost.
                    Err(_) => match ops::open(
                        conn,
                        tree.tree_id,
                        &dir,
                        dir_access,
                        wire::create::FILE_DIRECTORY_FILE,
                    )
                    .await
                    {
                        Ok(f) => (f, false),
                        Err(_) => continue,
                    },
                }
            } else {
                match ops::open(
                    conn,
                    tree.tree_id,
                    &dir,
                    dir_access,
                    wire::create::FILE_DIRECTORY_FILE,
                )
                .await
                {
                    Ok(f) => (f, false),
                    Err(_) => continue,
                }
            };
            // Query this directory's own SD while its handle is open (best-effort). Skip it when the
            // handle lacks READ_CONTROL (the fallback open), where the query would only be denied.
            if want_acls && has_read_control {
                let sd_bytes = ops::query_security(conn, tree.tree_id, dir_fid, SD_INFO)
                    .await
                    .unwrap_or_default();
                if !sd_bytes.is_empty() {
                    if let Ok(sd) = crate::sd::parse_security_descriptor(&sd_bytes) {
                        dir_sds.insert(dir.clone(), sd);
                    }
                }
            }
            let entries = ops::list_directory(conn, tree.tree_id, dir_fid).await;
            let _ = ops::close(conn, tree.tree_id, dir_fid).await;
            let Ok(entries) = entries else { continue };

            for e in entries {
                if e.name == "." || e.name == ".." {
                    continue;
                }
                let rel = join_rel(&dir, &e.name);
                if e.is_dir() {
                    out.push(CrawledEntry {
                        share: share.clone(),
                        rel_path: rel.clone(),
                        is_dir: true,
                        size: 0,
                        content: None,
                        owner: None,
                        group: None,
                        acls: Vec::new(),
                    });
                    if depth < max_depth {
                        stack.push((rel, depth + 1));
                    }
                } else {
                    if files_seen >= max_files_per_share {
                        continue;
                    }
                    files_seen += 1;
                    let want_read = read_if(share, &rel, e.size);
                    let (content, owner, group, acls) =
                        collect_file(conn, tree.tree_id, &rel, want_acls, want_read, SD_INFO).await;
                    out.push(CrawledEntry {
                        share: share.clone(),
                        rel_path: rel,
                        is_dir: false,
                        size: e.size,
                        content,
                        owner,
                        group,
                        acls,
                    });
                }
            }
        }
        // Fold each directory's SD onto its entry (the entry was pushed by the parent listing).
        if want_acls {
            for e in out[share_start..].iter_mut() {
                if e.is_dir {
                    if let Some(sd) = dir_sds.get(&e.rel_path) {
                        e.owner = sd.owner.clone();
                        e.group = sd.group.clone();
                        e.acls = sd.dacl.clone();
                    }
                }
            }
        }
        let _ = ops::tree_disconnect(conn, tree.tree_id).await;
    }

    // One batched LSAT lookup over IPC$ resolves every custom SID (owner/group/ACE) the crawl
    // surfaced; best-effort, so any failure just leaves those as raw SIDs.
    if want_acls {
        resolve_crawl_acl_names(conn, host, &mut out).await;
    }
    Ok(out)
}

/// Gather a file's content and (when `want_acls`) its NTFS security descriptor over a SINGLE open
/// handle: the handle carries `READ_CONTROL` for the SECURITY query plus `FILE_READ_DATA` only when
/// the content is wanted, and the read reuses that same handle. Returns
/// `(content, owner_sid, group_sid, dacl)`. Best-effort throughout: a denied SECURITY open falls
/// back to the plain read path so content gathering (secret scanning) is never lost, and the SD
/// simply stays empty. With `want_acls` off it is byte-for-byte the original read-only behaviour.
async fn collect_file(
    conn: &mut Connection,
    tree_id: u32,
    rel: &str,
    want_acls: bool,
    want_read: Option<usize>,
    sd_info: u32,
) -> (Option<Vec<u8>>, Option<String>, Option<String>, Vec<Ace>) {
    if !want_acls {
        let content = match want_read {
            Some(cap) => ops::read_file(conn, tree_id, rel, cap).await.ok(),
            None => None,
        };
        return (content, None, None, Vec::new());
    }

    let mut access = wire::create::FILE_READ_ATTRIBUTES | wire::create::READ_CONTROL;
    if want_read.is_some() {
        access |= wire::create::FILE_READ_DATA;
    }
    match ops::open(
        conn,
        tree_id,
        rel,
        access,
        wire::create::FILE_NON_DIRECTORY_FILE,
    )
    .await
    {
        Ok(fid) => {
            let sd_bytes = ops::query_security(conn, tree_id, fid, sd_info)
                .await
                .unwrap_or_default();
            let (owner, group, acls) = match crate::sd::parse_security_descriptor(&sd_bytes) {
                Ok(sd) if !sd_bytes.is_empty() => (sd.owner, sd.group, sd.dacl),
                _ => (None, None, Vec::new()),
            };
            let content = match want_read {
                Some(cap) => ops::read_open_file(conn, tree_id, fid, cap).await.ok(),
                None => None,
            };
            let _ = ops::close(conn, tree_id, fid).await;
            (content, owner, group, acls)
        }
        // Could not open with READ_CONTROL (no SD) — still gather content via the plain path.
        Err(_) => {
            let content = match want_read {
                Some(cap) => ops::read_file(conn, tree_id, rel, cap).await.ok(),
                None => None,
            };
            (content, None, None, Vec::new())
        }
    }
}

/// Resolve the custom domain SIDs (owner/group/ACE principals the static well-known table can't
/// name) that the crawl surfaced to `DOMAIN\name` via one batched `LsarLookupSids` over IPC$.
/// Mirrors [`resolve_acl_names`]. Best-effort: a non-DC host, a denied policy open, or any LSAT
/// failure just leaves those as raw SIDs.
async fn resolve_crawl_acl_names(conn: &mut Connection, host: &str, out: &mut [CrawledEntry]) {
    let mut unknown: Vec<String> = Vec::new();
    let push_unknown = |sid: &str, unknown: &mut Vec<String>| {
        if !sid.is_empty()
            && crate::sd::well_known_name(sid).is_none()
            && !unknown.iter().any(|s| s == sid)
        {
            unknown.push(sid.to_string());
        }
    };
    for e in out.iter() {
        if let Some(o) = &e.owner {
            push_unknown(o, &mut unknown);
        }
        if let Some(g) = &e.group {
            push_unknown(g, &mut unknown);
        }
        for a in &e.acls {
            push_unknown(&a.sid, &mut unknown);
        }
    }
    if unknown.is_empty() {
        return;
    }
    let unc = format!("\\\\{host}\\IPC$");
    let Ok(tree) = ops::tree_connect(conn, &unc).await else {
        return;
    };
    let map = crate::lsarpc::resolve_sids(conn, tree.tree_id, &unknown).await;
    let _ = ops::tree_disconnect(conn, tree.tree_id).await;
    let Ok(map) = map else {
        return;
    };
    for e in out.iter_mut() {
        if let Some(n) = e.owner.as_ref().and_then(|o| map.get(o)).cloned() {
            e.owner = Some(n);
        }
        if let Some(n) = e.group.as_ref().and_then(|g| map.get(g)).cloned() {
            e.group = Some(n);
        }
        for a in &mut e.acls {
            if a.name.is_none() {
                if let Some(n) = map.get(&a.sid) {
                    a.name = Some(n.clone());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::join_rel;

    #[test]
    fn join_rel_builds_backslash_paths() {
        assert_eq!(join_rel("", "file.ini"), "file.ini");
        assert_eq!(join_rel("sub", "file.ini"), "sub\\file.ini");
        assert_eq!(join_rel("a\\b", "c.txt"), "a\\b\\c.txt");
    }
}
