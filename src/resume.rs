//! Scan resume: checkpoint per-host enumeration so an interrupted scan can skip the hosts it
//! already enumerated when it is re-run. The connect + authenticate + `NetrShareEnum` step is the
//! slow, lockout-sensitive part of a large scan, so skipping completed hosts saves both time and
//! authentication attempts.
//!
//! The checkpoint is newline-delimited JSON — one record per host, appended as each host finishes
//! enumerating and flushed immediately, so a crash mid-scan still leaves a usable checkpoint. On
//! open, existing records load as the resume cache.
//!
//! Scope: the **enumeration** phase only. Crawl and secret results are intentionally not cached —
//! the in-session file bytes that feed the secret engine are deliberately never serialized, so a
//! resumed run re-crawls every host (correct, just not skipped). Crawl-phase resume is future work
//! and must checkpoint extracted secrets, not file content, to stay correct.

use crate::model::Share;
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
                    cache.insert(e.host, e.shares);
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

    /// Cached shares for `host` if it was enumerated in a previous run (even if it had none).
    pub fn cached_shares(&self, host: &str) -> Option<Vec<Share>> {
        self.cache.get(host).cloned()
    }

    /// Append a host's enumerated shares to the checkpoint and flush. No-op when disabled.
    /// Best-effort: a write error is swallowed so a checkpoint-disk problem never aborts a scan.
    pub fn record(&self, host: &str, shares: &[Share]) {
        let Some(m) = &self.writer else {
            return;
        };
        let entry = Entry {
            host: host.to_string(),
            shares: shares.to_vec(),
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
}
