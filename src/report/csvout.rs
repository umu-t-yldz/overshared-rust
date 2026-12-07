//! CSV output. Rows are flattened so each file is a simple table.

use crate::insights::Insights;
use crate::model::{Computer, FileEntry, Finding, SecretFinding, Share};
use serde::Serialize;
use std::path::Path;

#[derive(Serialize)]
struct ComputerRow<'a> {
    name: &'a str,
    dns_hostname: &'a str,
    operating_system: &'a str,
    reachable_445: bool,
}

#[derive(Serialize)]
struct AclRow<'a> {
    computer: &'a str,
    share_name: &'a str,
    share_path: &'a str,
    share_remark: &'a str,
    identity: &'a str,
    permissions: &'a str,
    access_type: String,
}

#[derive(Serialize)]
struct FindingRow<'a> {
    computer: &'a str,
    share_name: &'a str,
    share_path: &'a str,
    identity: &'a str,
    permissions: &'a str,
    risk: String,
    reason: &'a str,
}

pub fn write_computers(path: &Path, computers: &[Computer]) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_path(path)?;
    for c in computers {
        w.serialize(ComputerRow {
            name: &c.name,
            dns_hostname: c.dns_hostname.as_deref().unwrap_or(""),
            operating_system: c.operating_system.as_deref().unwrap_or(""),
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
                computer: &share.computer,
                share_name: &share.name,
                share_path: share.path.as_deref().unwrap_or(""),
                share_remark: share.remark.as_deref().unwrap_or(""),
                identity: "",
                permissions: "",
                access_type: String::new(),
            })?;
            continue;
        }
        for acl in &share.acls {
            w.serialize(AclRow {
                computer: &acl.computer,
                share_name: &acl.share_name,
                share_path: acl.share_path.as_deref().unwrap_or(""),
                share_remark: acl.share_remark.as_deref().unwrap_or(""),
                identity: &acl.identity,
                permissions: &acl.permissions,
                access_type: acl.access_type.to_string(),
            })?;
        }
    }
    w.flush()?;
    Ok(())
}

#[derive(Serialize)]
struct FileRow<'a> {
    computer: &'a str,
    share_name: &'a str,
    relative_path: &'a str,
    is_dir: bool,
    size: u64,
    created: &'a str,
    modified: &'a str,
    accessed: &'a str,
    interesting: bool,
    interest_reason: &'a str,
}

fn file_row(f: &FileEntry) -> FileRow<'_> {
    FileRow {
        computer: &f.computer,
        share_name: &f.share_name,
        relative_path: &f.relative_path,
        is_dir: f.is_dir,
        size: f.size,
        created: f.created.as_deref().unwrap_or(""),
        modified: f.modified.as_deref().unwrap_or(""),
        accessed: f.accessed.as_deref().unwrap_or(""),
        interesting: f.interesting,
        interest_reason: f.interest_reason.as_deref().unwrap_or(""),
    }
}

/// All files/folders found while crawling.
pub fn write_files(path: &Path, files: &[FileEntry]) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_path(path)?;
    for f in files {
        w.serialize(file_row(f))?;
    }
    w.flush()?;
    Ok(())
}

/// Only the interesting files.
pub fn write_interesting(path: &Path, files: &[FileEntry]) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_path(path)?;
    for f in files.iter().filter(|f| f.interesting) {
        w.serialize(file_row(f))?;
    }
    w.flush()?;
    Ok(())
}

#[derive(Serialize)]
struct SecretRow<'a> {
    computer: &'a str,
    share_name: &'a str,
    relative_path: &'a str,
    kind: &'a str,
    username: &'a str,
    secret: &'a str,
    note: &'a str,
    decrypted: bool,
}

/// Recovered secrets/credentials. Note: this file contains plaintext credentials.
pub fn write_secrets(path: &Path, secrets: &[SecretFinding]) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_path(path)?;
    for s in secrets {
        w.serialize(SecretRow {
            computer: &s.computer,
            share_name: &s.share_name,
            relative_path: &s.relative_path,
            kind: &s.kind,
            username: s.username.as_deref().unwrap_or(""),
            secret: s.secret.as_deref().unwrap_or(""),
            note: s.note.as_deref().unwrap_or(""),
            decrypted: s.decrypted,
        })?;
    }
    w.flush()?;
    Ok(())
}

#[derive(Serialize)]
struct RollupRow<'a> {
    category: &'a str,
    label: &'a str,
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
                label,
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

pub fn write_findings(path: &Path, findings: &[Finding]) -> anyhow::Result<()> {
    let mut w = csv::Writer::from_path(path)?;
    for f in findings {
        w.serialize(FindingRow {
            computer: &f.computer,
            share_name: &f.share_name,
            share_path: f.share_path.as_deref().unwrap_or(""),
            identity: &f.identity,
            permissions: &f.permissions,
            risk: f.risk.to_string(),
            reason: &f.reason,
        })?;
    }
    w.flush()?;
    Ok(())
}
