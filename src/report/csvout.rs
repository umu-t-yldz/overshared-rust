//! CSV output. Rows are flattened so each file is a simple table.
//!
//! Every field that originates from scanned data (share names, identities, file paths, recovered
//! secret text, …) is passed through [`crate::util::csv_sanitize`] so a value beginning with a
//! spreadsheet formula trigger (`= + - @`) cannot execute when an operator opens the CSV in Excel
//! or Sheets. Tool-generated columns (booleans, counts, our own enum labels) are safe by
//! construction and are written as-is.

use crate::insights::Insights;
use crate::model::{
    Computer, ContentMatch, FileEntry, Finding, SecretFinding, Share, ShareProfile,
};
use crate::util::csv_sanitize;
use serde::Serialize;
use std::borrow::Cow;
use std::path::Path;

#[derive(Serialize)]
struct ComputerRow<'a> {
    name: Cow<'a, str>,
    dns_hostname: Cow<'a, str>,
    operating_system: Cow<'a, str>,
    reachable_445: bool,
}

#[derive(Serialize)]
struct AclRow<'a> {
    computer: Cow<'a, str>,
    share_name: Cow<'a, str>,
    share_path: Cow<'a, str>,
    share_remark: Cow<'a, str>,
    identity: Cow<'a, str>,
    permissions: Cow<'a, str>,
    access_type: String,
}

#[derive(Serialize)]
struct FindingRow<'a> {
    computer: Cow<'a, str>,
    share_name: Cow<'a, str>,
    share_path: Cow<'a, str>,
    identity: Cow<'a, str>,
    permissions: Cow<'a, str>,
    risk: String,
    reason: Cow<'a, str>,
}

pub fn write_computers(path: &Path, computers: &[Computer]) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_path(path)?;
    for c in computers {
        w.serialize(ComputerRow {
            name: csv_sanitize(&c.name),
            dns_hostname: csv_sanitize(c.dns_hostname.as_deref().unwrap_or("")),
            operating_system: csv_sanitize(c.operating_system.as_deref().unwrap_or("")),
            reachable_445: c.reachable_445,
        })?;
    }
    w.flush()?;
    Ok(())
}

pub fn write_acls(path: &Path, shares: &[Share]) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_path(path)?;
    for share in shares {
        if share.acls.is_empty() {
            // Still record the share's existence with an empty ACL row.
            w.serialize(AclRow {
                computer: csv_sanitize(&share.computer),
                share_name: csv_sanitize(&share.name),
                share_path: csv_sanitize(share.path.as_deref().unwrap_or("")),
                share_remark: csv_sanitize(share.remark.as_deref().unwrap_or("")),
                identity: Cow::Borrowed(""),
                permissions: Cow::Borrowed(""),
                access_type: String::new(),
            })?;
            continue;
        }
        for acl in &share.acls {
            w.serialize(AclRow {
                computer: csv_sanitize(&acl.computer),
                share_name: csv_sanitize(&acl.share_name),
                share_path: csv_sanitize(acl.share_path.as_deref().unwrap_or("")),
                share_remark: csv_sanitize(acl.share_remark.as_deref().unwrap_or("")),
                identity: csv_sanitize(&acl.identity),
                permissions: csv_sanitize(&acl.permissions),
                access_type: acl.access_type.to_string(),
            })?;
        }
    }
    w.flush()?;
    Ok(())
}

#[derive(Serialize)]
struct FileRow<'a> {
    computer: Cow<'a, str>,
    share_name: Cow<'a, str>,
    relative_path: Cow<'a, str>,
    is_dir: bool,
    size: u64,
    created: &'a str,
    modified: &'a str,
    accessed: &'a str,
    interesting: bool,
    interest_reason: Cow<'a, str>,
}

fn file_row(f: &FileEntry) -> FileRow<'_> {
    FileRow {
        computer: csv_sanitize(&f.computer),
        share_name: csv_sanitize(&f.share_name),
        relative_path: csv_sanitize(&f.relative_path),
        is_dir: f.is_dir,
        size: f.size,
        created: f.created.as_deref().unwrap_or(""),
        modified: f.modified.as_deref().unwrap_or(""),
        accessed: f.accessed.as_deref().unwrap_or(""),
        interesting: f.interesting,
        interest_reason: csv_sanitize(f.interest_reason.as_deref().unwrap_or("")),
    }
}

/// File row with the NTFS owner/group columns appended (`--file-acls` crawls only).
#[derive(Serialize)]
struct FileRowAcl<'a> {
    computer: Cow<'a, str>,
    share_name: Cow<'a, str>,
    relative_path: Cow<'a, str>,
    is_dir: bool,
    size: u64,
    created: &'a str,
    modified: &'a str,
    accessed: &'a str,
    interesting: bool,
    interest_reason: Cow<'a, str>,
    owner: Cow<'a, str>,
    group: Cow<'a, str>,
}

fn file_row_acl(f: &FileEntry) -> FileRowAcl<'_> {
    FileRowAcl {
        computer: csv_sanitize(&f.computer),
        share_name: csv_sanitize(&f.share_name),
        relative_path: csv_sanitize(&f.relative_path),
        is_dir: f.is_dir,
        size: f.size,
        created: f.created.as_deref().unwrap_or(""),
        modified: f.modified.as_deref().unwrap_or(""),
        accessed: f.accessed.as_deref().unwrap_or(""),
        interesting: f.interesting,
        interest_reason: csv_sanitize(f.interest_reason.as_deref().unwrap_or("")),
        owner: csv_sanitize(f.owner.as_deref().unwrap_or("")),
        group: csv_sanitize(f.group.as_deref().unwrap_or("")),
    }
}

/// Whether any crawled file carries NTFS owner/group data (i.e. a `--file-acls` run). When false,
/// the file CSVs omit the owner/group columns so default-run output is byte-for-byte unchanged.
fn has_ntfs_owner_group(files: &[FileEntry]) -> bool {
    files.iter().any(|f| f.owner.is_some() || f.group.is_some())
}

/// All files/folders found while crawling. Gains owner/group columns only when a `--file-acls`
/// crawl populated them (otherwise byte-identical to the pre-feature output).
pub fn write_files(path: &Path, files: &[FileEntry]) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_path(path)?;
    if has_ntfs_owner_group(files) {
        for f in files {
            w.serialize(file_row_acl(f))?;
        }
    } else {
        for f in files {
            w.serialize(file_row(f))?;
        }
    }
    w.flush()?;
    Ok(())
}

/// Only the interesting files.
pub fn write_interesting(path: &Path, files: &[FileEntry]) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_path(path)?;
    if has_ntfs_owner_group(files) {
        for f in files.iter().filter(|f| f.interesting) {
            w.serialize(file_row_acl(f))?;
        }
    } else {
        for f in files.iter().filter(|f| f.interesting) {
            w.serialize(file_row(f))?;
        }
    }
    w.flush()?;
    Ok(())
}

#[derive(Serialize)]
struct NtfsAclRow<'a> {
    computer: Cow<'a, str>,
    share_name: Cow<'a, str>,
    relative_path: Cow<'a, str>,
    identity: Cow<'a, str>,
    permissions: Cow<'a, str>,
    access_type: String,
    sid: Cow<'a, str>,
}

/// Long-format per-object NTFS ACLs (`--file-acls`): one row per [`crate::model::NtfsAce`], modeled
/// on [`write_acls`]. Header-only/empty when there are no NTFS ACEs (like `write_secrets`), so a
/// default run produces an empty file and existing artifacts stay byte-identical.
pub fn write_ntfs_acls(path: &Path, files: &[FileEntry]) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_path(path)?;
    for f in files {
        for a in &f.ntfs_acls {
            w.serialize(NtfsAclRow {
                computer: csv_sanitize(&f.computer),
                share_name: csv_sanitize(&f.share_name),
                relative_path: csv_sanitize(&f.relative_path),
                identity: csv_sanitize(&a.identity),
                permissions: csv_sanitize(&a.permissions),
                access_type: a.access_type.to_string(),
                sid: csv_sanitize(a.sid.as_deref().unwrap_or("")),
            })?;
        }
    }
    w.flush()?;
    Ok(())
}

#[derive(Serialize)]
struct SecretRow<'a> {
    computer: Cow<'a, str>,
    share_name: Cow<'a, str>,
    relative_path: Cow<'a, str>,
    kind: Cow<'a, str>,
    username: Cow<'a, str>,
    // The secret value is a recovered credential that an operator copies verbatim to authenticate,
    // so it must be preserved byte-for-byte — it is NOT formula-sanitized (prefixing a `'` would
    // corrupt a password beginning with `=`/`-`/`+`/`@`). The csv crate still RFC-quotes it, and
    // results.json carries the authoritative value. This one cell trades Excel formula-injection
    // hardening for credential fidelity, which is the whole point of the column.
    secret: Cow<'a, str>,
    note: Cow<'a, str>,
    decrypted: bool,
}

/// Recovered secrets/credentials. Note: this file contains plaintext credentials.
pub fn write_secrets(path: &Path, secrets: &[SecretFinding]) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_path(path)?;
    for s in secrets {
        w.serialize(SecretRow {
            computer: csv_sanitize(&s.computer),
            share_name: csv_sanitize(&s.share_name),
            relative_path: csv_sanitize(&s.relative_path),
            kind: csv_sanitize(&s.kind),
            username: csv_sanitize(s.username.as_deref().unwrap_or("")),
            // NOT sanitized — see SecretRow::secret: the credential must stay byte-exact.
            secret: Cow::Borrowed(s.secret.as_deref().unwrap_or("")),
            note: csv_sanitize(s.note.as_deref().unwrap_or("")),
            decrypted: s.decrypted,
        })?;
    }
    w.flush()?;
    Ok(())
}

#[derive(Serialize)]
struct RollupRow<'a> {
    category: &'a str,
    label: Cow<'a, str>,
    count: usize,
}

/// Long-format rollup table: one row per `(category, label, count)` across every "common X" tally.
pub fn write_insights_rollups(path: &Path, ins: &Insights) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_path(path)?;
    let groups: [(&str, &crate::insights::Tally); 13] = [
        ("share-name", &ins.common_share_names),
        ("top-identity", &ins.top_identities),
        ("file-extension", &ins.file_extensions),
        ("interesting-category", &ins.interesting_categories),
        ("secret-kind", &ins.secret_kinds),
        ("risk-category", &ins.risk_categories),
        ("replicated-exposed-share", &ins.replicated_exposed_shares),
        ("folder-group", &ins.folder_groups),
        ("modified-age", &ins.modified_age_buckets),
        ("created-age", &ins.created_age_buckets),
        ("data-exposure", &ins.data_exposure),
        ("host-exposure", &ins.host_exposure),
        ("share-fingerprint", &ins.share_fingerprints),
    ];
    for (category, tally) in groups {
        for (label, count) in tally {
            w.serialize(RollupRow {
                category,
                label: csv_sanitize(label),
                count: *count,
            })?;
        }
    }
    w.flush()?;
    Ok(())
}

#[derive(Serialize)]
struct SummaryRow<'a> {
    metric: &'a str,
    value: usize,
}

/// Key/value scan summary (one metric per row), easy to diff or chart.
pub fn write_insights_summary(path: &Path, ins: &Insights) -> anyhow::Result<()> {
    let s = &ins.summary;
    let rows = [
        ("computers_total", s.computers_total),
        ("computers_reachable", s.computers_reachable),
        ("shares_total", s.shares_total),
        ("shares_non_default", s.shares_non_default),
        ("interesting_files", s.interesting_files),
        ("secrets_total", s.secrets_total),
        ("secrets_plaintext", s.secrets_plaintext),
        ("findings_total", s.findings_total),
        ("findings_excessive_read", s.findings_excessive_read),
        ("findings_excessive_write", s.findings_excessive_write),
        ("findings_high_risk", s.findings_high_risk),
        ("computers_with_findings", s.computers_with_findings),
        ("files_exposed", s.files_exposed),
        ("bytes_exposed", s.bytes_exposed as usize),
    ];
    let mut w = csv::Writer::from_path(path)?;
    for (metric, value) in rows {
        w.serialize(SummaryRow { metric, value })?;
    }
    w.flush()?;
    Ok(())
}

#[derive(Serialize)]
struct ContentMatchRow<'a> {
    computer: Cow<'a, str>,
    share_name: Cow<'a, str>,
    relative_path: Cow<'a, str>,
    rule_id: Cow<'a, str>,
    severity: &'a str,
    reason: Cow<'a, str>,
}

/// Content-rule hits (M-v2.2).
pub fn write_content_matches(path: &Path, matches: &[ContentMatch]) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_path(path)?;
    for m in matches {
        w.serialize(ContentMatchRow {
            computer: csv_sanitize(&m.computer),
            share_name: csv_sanitize(&m.share_name),
            relative_path: csv_sanitize(&m.relative_path),
            rule_id: csv_sanitize(&m.rule_id),
            severity: &m.severity,
            reason: csv_sanitize(&m.reason),
        })?;
    }
    w.flush()?;
    Ok(())
}

#[derive(Serialize)]
struct ReachRow<'a> {
    computer: Cow<'a, str>,
    share_name: Cow<'a, str>,
    share_path: Cow<'a, str>,
    identity: Cow<'a, str>,
    sid: Cow<'a, str>,
    access: &'a str,
    via: &'a str,
    interesting_files: usize,
    secrets: usize,
    content_matches: usize,
    data_exposure: bool,
    role: Cow<'a, str>,
}

/// Share-reachability rows (M-v2.4): which identities reach sensitive shares, via a direct ACE or a
/// broad group. Follows `write_content_matches`: every scanned-data string field is formula-
/// sanitized; the tool-generated access/via tokens, counts and bool are written as-is.
pub fn write_reachability(
    path: &Path,
    reach: &crate::report::reachability::Reachability,
) -> anyhow::Result<()> {
    use crate::report::reachability::{access_token, via_token};
    // No rows → a header-only/empty file, intentionally consistent with write_secrets /
    // write_content_matches (csv::Writer emits the header on first serialize).
    let mut w = csv::Writer::from_path(path)?;
    for row in &reach.rows {
        let s = &row.sensitivity;
        w.serialize(ReachRow {
            computer: csv_sanitize(&row.computer),
            share_name: csv_sanitize(&row.share_name),
            share_path: csv_sanitize(row.share_path.as_deref().unwrap_or("")),
            identity: csv_sanitize(&row.identity),
            sid: csv_sanitize(row.sid.as_deref().unwrap_or("")),
            access: access_token(row),
            via: via_token(row),
            interesting_files: s.interesting_files,
            secrets: s.secrets,
            content_matches: s.content_matches,
            data_exposure: s.data_exposure,
            role: csv_sanitize(s.role.as_deref().unwrap_or("")),
        })?;
    }
    w.flush()?;
    Ok(())
}

#[derive(Serialize)]
struct ShareProfileRow<'a> {
    computer: Cow<'a, str>,
    share_name: Cow<'a, str>,
    purpose: &'a str,
    purpose_label: &'a str,
    confidence: u8,
    secondary_purpose: &'a str,
    legacy_role: &'a str,
    sensitivity: u8,
    band: &'a str,
    content_score: u8,
    exposure_score: u8,
    rationale: Cow<'a, str>,
    enrich_source: Cow<'a, str>,
    enrich_labels: Cow<'a, str>,
    enrich_note: Cow<'a, str>,
}

/// Per-share purpose + sensitivity profiles (share profiler, layer A). One row per
/// [`ShareProfile`]; an empty / 0-byte file when there are no profiles — `csv::Writer` writes the
/// header lazily on the first `serialize`, so with zero profiles nothing (not even a header) is
/// written and existing artifacts stay byte-identical. The `enrich_*` columns are included now
/// (empty for the always-on base) so
/// the header stays stable when an opt-in LLM backend lands. Scanned-data strings (computer, share,
/// rationale — it embeds trustee names — and the enrich fields) are formula-sanitized; our own
/// tool-generated tokens, counts and labels are written as-is.
pub fn write_share_profiles(path: &Path, profiles: &[ShareProfile]) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_path(path)?;
    for p in profiles {
        // Owned joins live for the whole iteration so the sanitized Cow can borrow them.
        let rationale_joined = p.rationale.join("; ");
        let enrich_labels_joined = p
            .enrichment
            .as_ref()
            .map(|e| e.labels.join("; "))
            .unwrap_or_default();
        w.serialize(ShareProfileRow {
            computer: csv_sanitize(&p.computer),
            share_name: csv_sanitize(&p.share_name),
            purpose: &p.purpose,
            purpose_label: &p.purpose_label,
            confidence: p.confidence,
            secondary_purpose: p.secondary_purpose.as_deref().unwrap_or(""),
            legacy_role: p.legacy_role.as_deref().unwrap_or(""),
            sensitivity: p.sensitivity,
            band: &p.band,
            content_score: p.content_score,
            exposure_score: p.exposure_score,
            rationale: csv_sanitize(&rationale_joined),
            enrich_source: csv_sanitize(
                p.enrichment
                    .as_ref()
                    .map(|e| e.source.as_str())
                    .unwrap_or(""),
            ),
            enrich_labels: csv_sanitize(&enrich_labels_joined),
            enrich_note: csv_sanitize(
                p.enrichment
                    .as_ref()
                    .and_then(|e| e.note.as_deref())
                    .unwrap_or(""),
            ),
        })?;
    }
    w.flush()?;
    Ok(())
}

pub fn write_findings(path: &Path, findings: &[Finding]) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_path(path)?;
    for f in findings {
        w.serialize(FindingRow {
            computer: csv_sanitize(&f.computer),
            share_name: csv_sanitize(&f.share_name),
            share_path: csv_sanitize(f.share_path.as_deref().unwrap_or("")),
            identity: csv_sanitize(&f.identity),
            permissions: csv_sanitize(&f.permissions),
            risk: f.risk.to_string(),
            reason: csv_sanitize(&f.reason),
        })?;
    }
    w.flush()?;
    Ok(())
}
