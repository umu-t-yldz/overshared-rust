//! Content-rule hunting over crawled files (roadmap M-v2.2 A1), using the `sm-secrets` rule engine.
//!
//! Runs the [`RuleSet`] (built-in defaults plus an optional user TOML file) beside the typed secret
//! parsers. Unlike the secret scan — which only reads files a parser declares interest in —
//! metadata-only rules (name/extension/path) match without reading, and content/entropy rules read
//! a file's bytes only when some content rule's metadata gate matches it (and it is within the size
//! cap), so broad hunting stays bounded. Captured in-session bytes (pure-Rust / pass-the-hash
//! crawl) are used when present; otherwise the file is read from its recorded UNC/local path.

use crate::model::{ContentMatch, FileEntry};
use rayon::prelude::*;
use sm_secrets::rules::RuleSet;
use std::fs;

/// Default per-file read cap for content-rule scanning (4 MiB), matching the secret scanner.
pub const DEFAULT_MAX_RULE_FILE: u64 = 4 * 1024 * 1024;

fn base_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn scan_one(rs: &RuleSet, f: &FileEntry, max_file: u64) -> Vec<ContentMatch> {
    if f.is_dir {
        return Vec::new();
    }
    let name = base_name(&f.unc_path);
    let is_doc = sm_secrets::documents::is_document(name);

    // Resolve bytes: prefer in-session content; else read from disk when a content rule wants this
    // file OR it is an extractable document, within the size cap; else no bytes (metadata rules
    // still fire).
    let from_disk;
    let bytes: &[u8] = match f.content.as_deref() {
        Some(b) => b,
        None => {
            if f.size <= max_file && (is_doc || rs.wants_bytes(name, &f.unc_path)) {
                from_disk = fs::read(&f.unc_path).unwrap_or_default();
                &from_disk
            } else {
                &[]
            }
        }
    };

    // For a document, metadata rules match on the real name while content rules run over the
    // EXTRACTED text (scanning the raw binary as text would be noise); otherwise scan the bytes.
    let mut matches = if is_doc {
        // Metadata / extension-only rules match the document's real name; content & entropy rules
        // run over the EXTRACTED text with the container extension gate relaxed (scan_document).
        let mut m = rs.scan(name, &f.unc_path, &[]);
        if let Some(text) = sm_secrets::documents::extract_text(name, bytes) {
            m.extend(rs.scan_document(name, &f.unc_path, text.as_bytes()));
        }
        m
    } else {
        rs.scan(name, &f.unc_path, bytes)
    };

    // A document can hit the same rule via both its name and its extracted text; keep one per rule.
    let mut seen = std::collections::BTreeSet::new();
    matches.retain(|m| seen.insert(m.rule_id.clone()));

    matches
        .into_iter()
        .map(|m| ContentMatch {
            computer: f.computer.clone(),
            share_name: f.share_name.clone(),
            relative_path: f.relative_path.clone(),
            unc_path: f.unc_path.clone(),
            rule_id: m.rule_id,
            severity: m.severity.to_string(),
            reason: m.reason,
        })
        .collect()
}

/// Scan every crawled file against the ruleset, in parallel. Call inside a `pool.install(...)` to
/// use a configured rayon pool.
pub fn scan_files(files: &[FileEntry], rs: &RuleSet, max_file: u64) -> Vec<ContentMatch> {
    files
        .par_iter()
        .flat_map(|f| scan_one(rs, f, max_file))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, content: Option<&[u8]>) -> FileEntry {
        FileEntry {
            computer: "HOST".into(),
            share_name: "share".into(),
            unc_path: format!("\\\\HOST\\share\\{name}"),
            relative_path: name.into(),
            is_dir: false,
            size: content.map(|b| b.len() as u64).unwrap_or(10),
            created: None,
            modified: None,
            accessed: None,
            interesting: false,
            interest_reason: None,
            owner: None,
            group: None,
            ntfs_acls: Vec::new(),
            content: content.map(|b| b.to_vec()),
        }
    }

    #[test]
    fn metadata_rule_fires_without_bytes() {
        // A .pfx with no captured content and an unreadable path still matches the name/ext rule.
        let rs = RuleSet::builtin();
        let f = entry("server.pfx", None);
        let m = scan_one(&rs, &f, DEFAULT_MAX_RULE_FILE);
        assert!(m.iter().any(|m| m.rule_id == "private-key-file"));
    }

    #[test]
    fn content_rule_fires_on_in_session_bytes() {
        let rs = RuleSet::builtin();
        let f = entry(
            "deploy.env",
            Some(b"API=ok\nKEY=-----BEGIN RSA PRIVATE KEY-----"),
        );
        let m = scan_one(&rs, &f, DEFAULT_MAX_RULE_FILE);
        assert!(m.iter().any(|m| m.rule_id == "private-key-block"));
        assert!(m
            .iter()
            .all(|m| m.computer == "HOST" && m.share_name == "share"));
    }

    #[test]
    fn directories_are_skipped() {
        let rs = RuleSet::builtin();
        let mut f = entry("secret.pfx", None);
        f.is_dir = true;
        assert!(scan_one(&rs, &f, DEFAULT_MAX_RULE_FILE).is_empty());
    }

    #[test]
    fn content_rule_fires_on_extracted_pdf_text() {
        // A tiny uncompressed PDF whose text contains a private-key marker — the content rule must
        // fire on the EXTRACTED text, not the raw bytes.
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n4 0 obj\n<< /Length 60 >>\nstream\n");
        pdf.extend_from_slice(b"BT (-----BEGIN RSA PRIVATE KEY----- leaked) Tj ET");
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF");
        let rs = RuleSet::builtin();
        let f = entry("leak.pdf", Some(&pdf));
        let m = scan_one(&rs, &f, DEFAULT_MAX_RULE_FILE);
        assert!(
            m.iter().any(|m| m.rule_id == "private-key-block"),
            "expected private-key rule from PDF text, got {m:?}"
        );
    }

    #[test]
    fn scan_files_runs_over_a_set() {
        let rs = RuleSet::builtin();
        let files = vec![
            entry("a.kdbx", None),
            entry("readme.md", Some(b"nothing to see")),
        ];
        let m = scan_files(&files, &rs, DEFAULT_MAX_RULE_FILE);
        assert!(m.iter().any(|m| m.rule_id == "password-manager-db"));
    }
}
