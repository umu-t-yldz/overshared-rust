//! Scan a local directory tree with the sm-secrets Registry and print any findings.
//!
//! Usage: `secretscan <dir>`
//!
//! This exercises the full parser pipeline against real files (the same `Registry` the share
//! crawler will feed from remote reads). It reads only files a parser is interested in.

use sm_secrets::{FileCtx, Registry};
use std::fs;
use std::path::Path;

const MAX_FILE: u64 = 4 * 1024 * 1024;

fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: secretscan <dir>");
        std::process::exit(2);
    });
    let registry = Registry::with_defaults();
    println!("scanning {dir} with {} parsers", registry.len());

    let mut scanned = 0usize;
    let mut hits = 0usize;
    walk(Path::new(&dir), &registry, &mut scanned, &mut hits);
    println!("\n-- {scanned} candidate file(s) scanned, {hits} secret(s) found --");
}

fn walk(dir: &Path, registry: &Registry, scanned: &mut usize, hits: &mut usize) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk(&path, registry, scanned, hits);
            continue;
        }
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };
        if !registry.wants_path(name, &path.to_string_lossy()) || meta.len() > MAX_FILE {
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(_) => continue,
        };
        *scanned += 1;
        let ctx = FileCtx {
            name,
            path: &path.to_string_lossy(),
            bytes: &bytes,
        };
        for f in registry.parse_file(&ctx) {
            *hits += 1;
            let tag = if f.decrypted {
                "PLAINTEXT"
            } else {
                "ENCODED  "
            };
            println!(
                "[{tag}] {:<22} {} | user={} secret={} note={}",
                f.kind,
                path.display(),
                f.username.as_deref().unwrap_or("-"),
                f.secret.as_deref().unwrap_or("-"),
                f.note.as_deref().unwrap_or("-"),
            );
        }
    }
}
