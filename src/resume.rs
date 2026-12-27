//! Scan resume: checkpoint per-host enumeration so an interrupted scan can skip the hosts it
//! already enumerated when it is re-run. The connect + authenticate + `NetrShareEnum` step is the
//! slow, lockout-sensitive part of a large scan, so skipping completed hosts saves both time and
//! authentication attempts.
//!
//! The checkpoint is newline-delimited JSON — one record per host, appended as each host finishes
//! enumerating and flushed immediately, so a crash mid-scan still leaves a usable checkpoint. On
//! open, existing records load as the resume cache.
//!
//! Two phases are checkpointed, each in its own NDJSON file sharing the one `--resume` path:
//!
//! * **Enumeration** ([`Checkpoint`], the `--resume` file): per-host shares + ACLs.
//! * **Crawl** ([`CrawlCheckpoint`], a sibling `<--resume>.crawl` file): per-host crawled file
//!   *metadata* plus the *extracted secrets*. The in-session file bytes that feed the secret
//!   engine are deliberately never serialized ([`crate::model::FileEntry::content`] is
//!   `#[serde(skip)]`), so the crawl checkpoint persists the already-recovered secrets rather than
//!   the content — a resumed run that skips a cached host still reports that host's secrets. This
//!   is why crawl resume stores secrets and not file content.
//!
//! Crawl resume is scoped to the **pure-Rust / pass-the-hash crawl path** (the expensive one that
//! reads bytes in-session); the OS-UNC crawl re-reads from the live filesystem on resume, as
//! before. One caveat, documented for honesty: DPAPI *auto-decryption* is a post-pass over the
//! live crawl's in-memory master-key bytes, which are not persisted, so a cached host's
//! DPAPI-encrypted findings are reported from the checkpoint still encrypted (run without
//! `--resume`, or clear that host from the checkpoint, to re-run DPAPI over fresh content). Plain
//! secrets are preserved exactly.

use crate::model::{FileEntry, SecretFinding, Share};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;
use std::sync::Mutex;

#[derive(Serialize, Deserialize)]
struct Entry {
    host: String,
    shares: Vec<Share>,
    /// Source AD domain, on a multi-domain (`--domains-file`) run. Serde-default + omitted-when-None
    /// so legacy single-domain checkpoints (host + shares only) still load and round-trip identically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    domain: Option<String>,
}

/// Composite resume cache key for a `(domain, host)` pair.
///
/// * `None` domain → the bare host string, verbatim — identical to the pre-sharding key, so legacy
///   host-only checkpoint files keep matching a single-domain run.
/// * `Some(domain)` → the ASCII-lowercased domain and host joined by U+001F (unit separator), so
///   the same bare host discovered in two domains yields two distinct entries and a scan never
///   mistakes one domain's host for another's.
///
/// ASCII-case-fold only (`to_ascii_lowercase`) — Turkish-locale safe; never Unicode casefold.
fn key(domain: Option<&str>, host: &str) -> String {
    match domain {
        None => host.to_string(),
        Some(d) => format!(
            "{}\u{1f}{}",
            d.to_ascii_lowercase(),
            host.to_ascii_lowercase()
        ),
    }
}

/// A per-host enumeration checkpoint. Share it by reference across the worker pool; recording is
/// internally synchronized.
pub struct Checkpoint {
    cache: HashMap<String, Vec<Share>>,
    writer: Option<Mutex<BufWriter<File>>>,
}

impl Checkpoint {
    /// A disabled checkpoint: nothing is cached and recording is a no-op. Used when `--resume` is
    /// not given, so the scan behaves exactly as before.
    pub fn disabled() -> Self {
        Self {
            cache: HashMap::new(),
            writer: None,
        }
    }

    /// Open (creating if needed) a checkpoint file: load any existing per-host records as the
    /// resume cache, then keep the file open to append new records.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let mut cache = HashMap::new();
        if let Ok(f) = File::open(path) {
            for line in BufReader::new(f).lines() {
                let line = line?;
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                // Tolerate a partially-written / corrupt trailing line from a hard crash.
                if let Ok(e) = serde_json::from_str::<Entry>(line) {
                    cache.insert(key(e.domain.as_deref(), &e.host), e.shares);
                }
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            cache,
            writer: Some(Mutex::new(BufWriter::new(file))),
        })
    }

    /// How many hosts are already present in the resume cache (loaded from a previous run).
    pub fn cached_count(&self) -> usize {
        self.cache.len()
    }

    /// Cached shares for `host` (single-domain / legacy lookup) if it was enumerated in a previous
    /// run (even if it had none). Thin wrapper over [`Self::cached_shares_keyed`] with no domain.
    pub fn cached_shares(&self, host: &str) -> Option<Vec<Share>> {
        self.cached_shares_keyed(None, host)
    }

    /// Cached shares for a `(domain, host)` pair; `None` domain is the legacy host-only lookup.
    pub fn cached_shares_keyed(&self, domain: Option<&str>, host: &str) -> Option<Vec<Share>> {
        self.cache.get(&key(domain, host)).cloned()
    }

    /// Append a host's enumerated shares to the checkpoint and flush (single-domain / legacy keying).
    pub fn record(&self, host: &str, shares: &[Share]) {
        self.record_keyed(None, host, shares);
    }

    /// Append a `(domain, host)` host's enumerated shares to the checkpoint and flush. `None` domain
    /// writes a legacy host-only record (byte-for-byte identical to the pre-sharding format). No-op
    /// when disabled. Best-effort: a write error is swallowed so a checkpoint-disk problem never
    /// aborts a scan.
    pub fn record_keyed(&self, domain: Option<&str>, host: &str, shares: &[Share]) {
        let Some(m) = &self.writer else {
            return;
        };
        let entry = Entry {
            host: host.to_string(),
            shares: shares.to_vec(),
            domain: domain.map(str::to_string),
        };
        if let Ok(line) = serde_json::to_string(&entry) {
            if let Ok(mut w) = m.lock() {
                let _ = writeln!(w, "{line}");
                let _ = w.flush();
            }
        }
    }
}

/// Derive the crawl-checkpoint path from the enumeration `--resume` path by appending `.crawl`,
/// so one `--resume <file>` flag drives both phases (e.g. `scan.ndjson` → `scan.ndjson.crawl`).
pub fn crawl_path(enum_path: &Path) -> std::path::PathBuf {
    let mut p = enum_path.as_os_str().to_owned();
    p.push(".crawl");
    std::path::PathBuf::from(p)
}

#[derive(Serialize, Deserialize)]
struct CrawlEntry {
    host: String,
    /// File metadata only — `FileEntry::content` is `#[serde(skip)]`, so bytes are never written.
    files: Vec<FileEntry>,
    secrets: Vec<SecretFinding>,
    /// Source AD domain, on a multi-domain run. Serde-default + omitted-when-None so legacy crawl
    /// checkpoints still load and round-trip identically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    domain: Option<String>,
}

/// A per-host **crawl** checkpoint: records each host's crawled file inventory and the secrets
/// extracted from it, so a resumed scan skips re-crawling and re-parsing a completed host while
/// still reporting its recovered secrets. Mirrors [`Checkpoint`]'s append-only NDJSON mechanics
/// deliberately (kept as a separate type rather than refactoring the live-verified enumeration
/// checkpoint). Share it by reference across the worker pool; recording is internally synchronized.
pub struct CrawlCheckpoint {
    #[allow(clippy::type_complexity)]
    cache: HashMap<String, (Vec<FileEntry>, Vec<SecretFinding>)>,
    writer: Option<Mutex<BufWriter<File>>>,
}

impl CrawlCheckpoint {
    /// A disabled checkpoint: nothing cached, recording a no-op. Used when `--resume` is absent.
    pub fn disabled() -> Self {
        Self {
            cache: HashMap::new(),
            writer: None,
        }
    }

    /// Open (creating if needed) the crawl checkpoint: load existing per-host records as the resume
    /// cache, then keep the file open to append new records.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let mut cache = HashMap::new();
        if let Ok(f) = File::open(path) {
            for line in BufReader::new(f).lines() {
                let line = line?;
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                // Tolerate a partially-written / corrupt trailing line from a hard crash.
                if let Ok(e) = serde_json::from_str::<CrawlEntry>(line) {
                    cache.insert(key(e.domain.as_deref(), &e.host), (e.files, e.secrets));
                }
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            cache,
            writer: Some(Mutex::new(BufWriter::new(file))),
        })
    }

    /// How many hosts are already present in the crawl resume cache.
    pub fn cached_count(&self) -> usize {
        self.cache.len()
    }

    /// Cached `(files, secrets)` for `host` (single-domain / legacy lookup) if it was crawled in a
    /// previous run. Thin wrapper over [`Self::cached_keyed`] with no domain.
    pub fn cached(&self, host: &str) -> Option<(Vec<FileEntry>, Vec<SecretFinding>)> {
        self.cached_keyed(None, host)
    }

    /// Cached `(files, secrets)` for a `(domain, host)` pair; `None` domain is the legacy host-only
    /// lookup.
    pub fn cached_keyed(
        &self,
        domain: Option<&str>,
        host: &str,
    ) -> Option<(Vec<FileEntry>, Vec<SecretFinding>)> {
        self.cache.get(&key(domain, host)).cloned()
    }

    /// Append a host's crawled files + extracted secrets to the checkpoint (single-domain / legacy
    /// keying).
    pub fn record(&self, host: &str, files: &[FileEntry], secrets: &[SecretFinding]) {
        self.record_keyed(None, host, files, secrets);
    }

    /// Append a `(domain, host)` host's crawled files + extracted secrets to the checkpoint and
    /// flush. `None` domain writes a legacy host-only record. No-op when disabled. Best-effort: a
    /// write error is swallowed so a checkpoint-disk problem never aborts a scan.
    pub fn record_keyed(
        &self,
        domain: Option<&str>,
        host: &str,
        files: &[FileEntry],
        secrets: &[SecretFinding],
    ) {
        let Some(m) = &self.writer else {
            return;
        };
        let entry = CrawlEntry {
            host: host.to_string(),
            files: files.to_vec(),
            secrets: secrets.to_vec(),
            domain: domain.map(str::to_string),
        };
        if let Ok(line) = serde_json::to_string(&entry) {
            if let Ok(mut w) = m.lock() {
                let _ = writeln!(w, "{line}");
                let _ = w.flush();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmp(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("sm_resume_{tag}_{nanos}.ndjson"))
    }

    fn share(host: &str, name: &str) -> Share {
        Share {
            computer: host.into(),
            name: name.into(),
            path: None,
            remark: None,
            acls: vec![],
        }
    }

    #[test]
    fn disabled_is_noop() {
        let c = Checkpoint::disabled();
        assert_eq!(c.cached_count(), 0);
        assert!(c.cached_shares("FS01").is_none());
        c.record("FS01", &[share("FS01", "data")]); // must not panic, writes nothing
        assert!(c.cached_shares("FS01").is_none());
    }

    #[test]
    fn record_then_reopen_resumes() {
        let p = tmp("rt");
        {
            let c = Checkpoint::open(&p).unwrap();
            c.record("FS01", &[share("FS01", "data"), share("FS01", "pub")]);
            c.record("FS02", &[]); // enumerated, zero shares -> still "done"
        }
        let c2 = Checkpoint::open(&p).unwrap();
        assert_eq!(c2.cached_count(), 2);
        assert_eq!(c2.cached_shares("FS01").unwrap().len(), 2);
        assert_eq!(c2.cached_shares("FS02").unwrap().len(), 0);
        assert!(c2.cached_shares("FS03").is_none());
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn malformed_lines_are_skipped() {
        let p = tmp("bad");
        std::fs::write(
            &p,
            "not json\n{\"host\":\"FS01\",\"shares\":[]}\n\n{partial",
        )
        .unwrap();
        let c = Checkpoint::open(&p).unwrap();
        assert_eq!(c.cached_count(), 1);
        assert!(c.cached_shares("FS01").is_some());
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn reopen_overwrites_duplicate_host_with_latest() {
        let p = tmp("dup");
        {
            let c = Checkpoint::open(&p).unwrap();
            c.record("FS01", &[share("FS01", "old")]);
            c.record("FS01", &[share("FS01", "a"), share("FS01", "b")]);
        }
        let c2 = Checkpoint::open(&p).unwrap();
        // Last record for a host wins (HashMap insert); one logical host.
        assert_eq!(c2.cached_count(), 1);
        assert_eq!(c2.cached_shares("FS01").unwrap().len(), 2);
        std::fs::remove_file(&p).ok();
    }

    fn file_entry(host: &str, share: &str, name: &str) -> FileEntry {
        FileEntry {
            computer: host.into(),
            share_name: share.into(),
            unc_path: format!("\\\\{host}\\{share}\\{name}"),
            relative_path: name.into(),
            is_dir: false,
            size: 12,
            created: None,
            modified: None,
            accessed: None,
            interesting: true,
            interest_reason: Some("Config".into()),
            owner: None,
            group: None,
            ntfs_acls: Vec::new(),
            // Raw bytes present in memory (as a live crawl would have them) — must NOT survive the
            // round-trip through the checkpoint (`content` is `#[serde(skip)]`).
            content: Some(b"secret-bytes".to_vec()),
        }
    }

    fn secret(host: &str, kind: &str, value: &str, decrypted: bool) -> SecretFinding {
        SecretFinding {
            computer: host.into(),
            share_name: "share".into(),
            relative_path: "f".into(),
            unc_path: format!("\\\\{host}\\share\\f"),
            kind: kind.into(),
            username: Some("alice".into()),
            secret: Some(value.into()),
            note: None,
            decrypted,
        }
    }

    #[test]
    fn crawl_path_appends_suffix() {
        let p = crawl_path(Path::new("scan.ndjson"));
        assert_eq!(p.to_string_lossy(), "scan.ndjson.crawl");
    }

    #[test]
    fn crawl_disabled_is_noop() {
        let c = CrawlCheckpoint::disabled();
        assert_eq!(c.cached_count(), 0);
        assert!(c.cached("FS01").is_none());
        c.record("FS01", &[file_entry("FS01", "s", "a.cfg")], &[]); // must not panic / write
        assert!(c.cached("FS01").is_none());
    }

    #[test]
    fn crawl_record_then_reopen_resumes_files_and_secrets() {
        let p = tmp("crawl");
        {
            let c = CrawlCheckpoint::open(&p).unwrap();
            c.record(
                "FS01",
                &[file_entry("FS01", "Finance", "web.config")],
                &[secret("FS01", "connection-string", "P@ss", true)],
            );
            c.record("FS02", &[], &[]); // crawled, nothing found -> still "done"
        }
        let c2 = CrawlCheckpoint::open(&p).unwrap();
        assert_eq!(c2.cached_count(), 2);
        let (files, secrets) = c2.cached("FS01").unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].relative_path, "web.config");
        // Content is deliberately not persisted; secrets are.
        assert!(
            files[0].content.is_none(),
            "file content must not survive the checkpoint"
        );
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].secret.as_deref(), Some("P@ss"));
        assert!(secrets[0].decrypted);
        let (f2, s2) = c2.cached("FS02").unwrap();
        assert!(f2.is_empty() && s2.is_empty());
        assert!(c2.cached("FS03").is_none());
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn crawl_malformed_lines_are_skipped() {
        let p = tmp("crawlbad");
        std::fs::write(
            &p,
            "not json\n{\"host\":\"FS01\",\"files\":[],\"secrets\":[]}\n\n{partial",
        )
        .unwrap();
        let c = CrawlCheckpoint::open(&p).unwrap();
        assert_eq!(c.cached_count(), 1);
        assert!(c.cached("FS01").is_some());
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn legacy_host_only_record_matches_none_domain_lookup() {
        let p = tmp("legacy");
        // A pre-sharding checkpoint line: host + shares, no domain field.
        std::fs::write(&p, "{\"host\":\"FS01\",\"shares\":[]}\n").unwrap();
        let c = Checkpoint::open(&p).unwrap();
        assert_eq!(c.cached_count(), 1);
        // Both the legacy call and the explicit None-domain keyed call still find it.
        assert!(c.cached_shares("FS01").is_some());
        assert!(c.cached_shares_keyed(None, "FS01").is_some());
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn none_domain_record_is_byte_for_byte_legacy() {
        let p = tmp("legacywrite");
        {
            let c = Checkpoint::open(&p).unwrap();
            c.record_keyed(None, "FS01", &[]); // == legacy record("FS01", &[])
        }
        let written = std::fs::read_to_string(&p).unwrap();
        // No `domain` key is emitted for a single-domain record.
        assert_eq!(written.trim(), "{\"host\":\"FS01\",\"shares\":[]}");
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn same_host_in_two_domains_is_distinct() {
        let p = tmp("twodom");
        {
            let c = Checkpoint::open(&p).unwrap();
            c.record_keyed(Some("alpha.local"), "FS01", &[share("FS01", "a")]);
            c.record_keyed(
                Some("beta.local"),
                "FS01",
                &[share("FS01", "b"), share("FS01", "c")],
            );
        }
        let c2 = Checkpoint::open(&p).unwrap();
        // Two distinct entries for the same bare host under two domains.
        assert_eq!(c2.cached_count(), 2);
        assert_eq!(
            c2.cached_shares_keyed(Some("alpha.local"), "FS01")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            c2.cached_shares_keyed(Some("beta.local"), "FS01")
                .unwrap()
                .len(),
            2
        );
        // A legacy (None-domain) lookup for the same bare host collides with neither.
        assert!(c2.cached_shares("FS01").is_none());
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn domain_key_is_ascii_case_folded() {
        let p = tmp("casefold");
        {
            let c = Checkpoint::open(&p).unwrap();
            c.record_keyed(Some("ALPHA.Local"), "FS01", &[share("FS01", "a")]);
        }
        let c2 = Checkpoint::open(&p).unwrap();
        // Recorded with mixed case; found with any ASCII casing of domain and host.
        assert!(c2
            .cached_shares_keyed(Some("alpha.local"), "fs01")
            .is_some());
        assert!(c2
            .cached_shares_keyed(Some("Alpha.LOCAL"), "FS01")
            .is_some());
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn crawl_same_host_in_two_domains_is_distinct() {
        let p = tmp("crawl2dom");
        {
            let c = CrawlCheckpoint::open(&p).unwrap();
            c.record_keyed(
                Some("alpha.local"),
                "FS01",
                &[file_entry("FS01", "s", "a.cfg")],
                &[],
            );
            c.record_keyed(Some("beta.local"), "FS01", &[], &[]);
        }
        let c2 = CrawlCheckpoint::open(&p).unwrap();
        assert_eq!(c2.cached_count(), 2);
        assert!(c2.cached_keyed(Some("alpha.local"), "FS01").is_some());
        assert!(c2.cached_keyed(Some("beta.local"), "FS01").is_some());
        // Legacy host-only lookup does not collide with either domain-keyed entry.
        assert!(c2.cached("FS01").is_none());
        std::fs::remove_file(&p).ok();
    }
}
