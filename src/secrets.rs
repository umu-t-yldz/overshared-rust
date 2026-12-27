//! Secret extraction over crawled files, using the `sm-secrets` parser engine.
//!
//! For each crawled file a parser is interested in (`Registry::wants`), the file is read
//! (bounded) and run through the registry; every [`sm_secrets::FoundSecret`] becomes a
//! [`SecretFinding`] tagged with its share/path. Files are read with `std::fs` from the UNC
//! path the crawl recorded, so this works over the Windows-native backend and local paths.

use crate::model::{FileEntry, SecretFinding};
use rayon::prelude::*;
use sm_secrets::{FileCtx, Registry};
use std::fs;

/// Default per-file read cap for secret scanning (4 MiB).
pub const DEFAULT_MAX_SECRET_FILE: u64 = 4 * 1024 * 1024;

fn base_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Scan one crawled file; returns any secrets found (empty if not a candidate or unreadable).
fn scan_one(reg: &Registry, f: &FileEntry, max_file: u64) -> Vec<SecretFinding> {
    if f.is_dir {
        return Vec::new();
    }
    let name = base_name(&f.unc_path);
    if !reg.wants_path(name, &f.unc_path) {
        return Vec::new();
    }
    // Prefer bytes captured over the SMB session during a pure-Rust / pass-the-hash crawl (the OS
    // has no UNC session to this host as the remote identity); otherwise read from the UNC/local
    // path the crawl recorded. The size cap only gates on-demand disk reads — in-session bytes
    // were already bounded when they were read.
    let from_disk;
    let bytes: &[u8] = match f.content.as_deref() {
        Some(b) => b,
        None => {
            if f.size > max_file {
                return Vec::new();
            }
            from_disk = match fs::read(&f.unc_path) {
                Ok(b) => b,
                Err(_) => return Vec::new(),
            };
            &from_disk
        }
    };
    let ctx = FileCtx {
        name,
        path: &f.unc_path,
        bytes,
    };
    reg.parse_file(&ctx)
        .into_iter()
        .map(|s| SecretFinding {
            computer: f.computer.clone(),
            share_name: f.share_name.clone(),
            relative_path: f.relative_path.clone(),
            unc_path: f.unc_path.clone(),
            kind: s.kind,
            username: s.username,
            secret: s.secret,
            note: s.note,
            decrypted: s.decrypted,
        })
        .collect()
}

/// Scan every crawled file for secrets, in parallel (reads are I/O-bound over SMB). Call inside
/// a `pool.install(...)` to use a configured rayon pool, else the global pool is used.
pub fn scan_files(files: &[FileEntry], max_file: u64) -> Vec<SecretFinding> {
    let reg = Registry::with_defaults();
    files
        .par_iter()
        .flat_map(|f| scan_one(&reg, f, max_file))
        .collect()
}

/// The number of parsers in the default registry (for logging/reporting).
pub fn parser_count() -> usize {
    Registry::with_defaults().len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str) -> FileEntry {
        FileEntry {
            computer: "HOST".into(),
            share_name: "share".into(),
            unc_path: format!("\\\\HOST\\share\\{name}"),
            relative_path: name.into(),
            is_dir: false,
            size: 10,
            created: None,
            modified: None,
            accessed: None,
            interesting: true,
            interest_reason: None,
            owner: None,
            group: None,
            ntfs_acls: Vec::new(),
            content: None,
        }
    }

    #[test]
    fn base_name_handles_both_separators() {
        assert_eq!(base_name("\\\\h\\s\\dir\\groups.xml"), "groups.xml");
        assert_eq!(base_name("/mnt/s/.netrc"), ".netrc");
    }

    #[test]
    fn non_candidate_files_are_skipped() {
        let reg = Registry::with_defaults();
        // A readme the registry does not want yields nothing (and is never read).
        assert!(scan_one(&reg, &entry("readme.txt"), DEFAULT_MAX_SECRET_FILE).is_empty());
    }

    #[test]
    fn in_session_content_is_parsed_without_disk_read() {
        let reg = Registry::with_defaults();
        // unc_path points at a host the OS cannot reach; parsing must use the in-memory bytes the
        // SMB-session crawl captured (the pure-Rust / pass-the-hash path), never fs::read.
        let mut f = entry(".netrc");
        f.unc_path = "\\\\UNREACHABLE-HOST-XYZ\\share\\.netrc".into();
        let blob = b"machine example.com login alice password s3cret\n".to_vec();
        f.size = blob.len() as u64;
        f.content = Some(blob);
        let found = scan_one(&reg, &f, DEFAULT_MAX_SECRET_FILE);
        assert_eq!(found.len(), 1, "expected one secret from in-memory .netrc");
        assert_eq!(found[0].secret.as_deref(), Some("s3cret"));
        assert_eq!(found[0].username.as_deref(), Some("alice"));
    }

    #[test]
    fn candidate_with_no_content_and_unreadable_path_yields_nothing() {
        let reg = Registry::with_defaults();
        // A wanted file with no captured bytes and an unreadable UNC path must fail closed, not
        // panic (e.g. a pure-crawl candidate that exceeded the read cap).
        let mut f = entry(".netrc");
        f.unc_path = "\\\\UNREACHABLE-HOST-XYZ\\share\\.netrc".into();
        assert!(scan_one(&reg, &f, DEFAULT_MAX_SECRET_FILE).is_empty());
    }
}
