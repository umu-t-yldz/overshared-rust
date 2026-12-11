//! High-level entry point: authenticate to a host and return its shares with ACLs.
//!
//! This is the single call the scan pipeline / backend selector uses for the pure-Rust path.
//! It ties together connect → negotiate → NTLM session-setup → tree-connect IPC$ → DCERPC
//! `srvsvc` enumeration → per-share DACL retrieval.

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
pub async fn crawl_host<F>(
    host: &str,
    cred: &Credential,
    connect_timeout: Duration,
    shares: &[String],
    max_depth: usize,
    max_files_per_share: usize,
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
        read_if,
    )
    .await
}

/// Shared post-authentication crawl body, used by both the NTLM and Kerberos entry points.
async fn crawl_after_auth<F>(
    conn: &mut Connection,
    host: &str,
    shares: &[String],
    max_depth: usize,
    max_files_per_share: usize,
    read_if: F,
) -> Result<Vec<CrawledEntry>, SrvError>
where
    F: Fn(&str, &str, u64) -> Option<usize>,
{
    let mut out = Vec::new();
    for share in shares {
        let unc = format!("\\\\{host}\\{share}");
        let tree = match ops::tree_connect(conn, &unc).await {
            Ok(t) => t,
            Err(_) => continue, // identity has no access to this share
        };
        let mut files_seen = 0usize;
        // Depth-first stack of (relative dir path, depth); root is "".
        let mut stack = vec![(String::new(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            let dir_fid = match ops::open(
                conn,
                tree.tree_id,
                &dir,
                wire::create::FILE_LIST_DIRECTORY | wire::create::FILE_READ_ATTRIBUTES,
                wire::create::FILE_DIRECTORY_FILE,
            )
            .await
            {
                Ok(f) => f,
                Err(_) => continue,
            };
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
                    });
                    if depth < max_depth {
                        stack.push((rel, depth + 1));
                    }
                } else {
                    if files_seen >= max_files_per_share {
                        continue;
                    }
                    files_seen += 1;
                    let content = match read_if(share, &rel, e.size) {
                        Some(cap) => ops::read_file(conn, tree.tree_id, &rel, cap).await.ok(),
                        None => None,
                    };
                    out.push(CrawledEntry {
                        share: share.clone(),
                        rel_path: rel,
                        is_dir: false,
                        size: e.size,
                        content,
                    });
                }
            }
        }
        let _ = ops::tree_disconnect(conn, tree.tree_id).await;
    }
    Ok(out)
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
