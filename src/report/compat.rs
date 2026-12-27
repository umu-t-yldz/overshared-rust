//! Legacy PowerHuntShares/overShared-compatible CSV export (`--compat phs`).
//!
//! Emits CSVs with the exact filenames and column headers the original PowerShell tool produced,
//! so existing downstream workflows keep working. Columns the Rust pipeline does not (yet)
//! collect are written empty, preserving header/position compatibility. These are written in
//! addition to the clean modern CSVs.

use crate::model::{RiskLevel, ScanResults};
use csv::Writer;
use std::path::Path;

fn basename(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

fn is_sid(s: &str) -> bool {
    s.starts_with("S-1-")
}

/// The 22 columns of the legacy share-ACL schema, shared by the full inventory and the
/// excessive-privilege exports (which are filtered subsets of the same object).
const ACL_HEADER: [&str; 22] = [
    "ComputerName",
    "IpAddress",
    "ShareName",
    "SharePath",
    "ShareDescription",
    "ShareOwner",
    "ShareType",
    "ShareAccess",
    "FileSystemRights",
    "IdentityReference",
    "IdentitySID",
    "AccessControlType",
    "CreationDate",
    "CreationDateYear",
    "LastModifiedDate",
    "LastModifiedDateYear",
    "LastAccessDate",
    "LastAccessDateYear",
    "FileCount",
    "FileList",
    "FileListGroup",
    "AuditSettings",
];

/// Write every legacy CSV into `dir`, prefixed like `<domain>-...` as the PowerShell tool did.
pub fn write_phs(dir: &Path, r: &ScanResults) -> anyhow::Result<()> {
    let prefix = r
        .domain
        .as_deref()
        .filter(|d| !d.is_empty())
        .unwrap_or("overShared");
    let p = |suffix: &str| dir.join(format!("{prefix}-{suffix}"));
    write_acls(&p("Shares-Inventory-All-ACL.csv"), r)?;
    write_interesting(&p("Shares-Interesting-Files.csv"), r)?;
    write_secrets(&p("Shares-Extracted-Secrets.csv"), r)?;
    // Excessive-privilege subsets (same ACL schema), filtered from our findings.
    write_excessive(&p("Shares-Inventory-Excessive-Privileges.csv"), r, None)?;
    write_excessive(
        &p("Shares-Inventory-Excessive-Privileges-Read.csv"),
        r,
        Some(RiskLevel::ExcessiveRead),
    )?;
    write_excessive(
        &p("Shares-Inventory-Excessive-Privileges-Write.csv"),
        r,
        Some(RiskLevel::ExcessiveWrite),
    )?;
    write_excessive(
        &p("Shares-Inventory-Excessive-Privileges-HighRisk.csv"),
        r,
        Some(RiskLevel::HighRisk),
    )?;
    Ok(())
}

/// One excessive-privilege subset in the 22-col ACL schema. `only` filters by risk (None = all).
fn write_excessive(path: &Path, r: &ScanResults, only: Option<RiskLevel>) -> anyhow::Result<()> {
    let mut w = Writer::from_path(path)?;
    w.write_record(ACL_HEADER)?;
    for f in r
        .findings
        .iter()
        .filter(|f| only.is_none_or(|risk| f.risk == risk))
    {
        let (identity, sid) = if is_sid(&f.identity) {
            (f.identity.as_str(), f.identity.as_str())
        } else {
            (f.identity.as_str(), "")
        };
        w.write_record([
            f.computer.as_str(),
            "", // IpAddress
            f.share_name.as_str(),
            f.share_path.as_deref().unwrap_or(""),
            "", // ShareDescription
            "", // ShareOwner
            "", // ShareType
            "", // ShareAccess
            f.permissions.as_str(),
            identity,
            sid,
            "Allow", // excessive privileges are allow-grants by definition
            "",
            "",
            "",
            "",
            "",
            "", // date columns
            "", // FileCount
            "", // FileList
            "", // FileListGroup
            "", // AuditSettings
        ])?;
    }
    w.flush()?;
    Ok(())
}

/// `<domain>-Shares-Inventory-All-ACL.csv` — one row per share ACE.
fn write_acls(path: &Path, r: &ScanResults) -> anyhow::Result<()> {
    let mut w = Writer::from_path(path)?;
    w.write_record(ACL_HEADER)?;
    for share in &r.shares {
        let share_path = share.path.as_deref().unwrap_or("");
        let share_desc = share.remark.as_deref().unwrap_or("");
        for acl in &share.acls {
            let (identity, sid) = if is_sid(&acl.identity) {
                (acl.identity.as_str(), acl.identity.as_str())
            } else {
                (acl.identity.as_str(), "")
            };
            let act = acl.access_type.to_string();
            w.write_record([
                acl.computer.as_str(),
                "", // IpAddress — not resolved
                acl.share_name.as_str(),
                share_path,
                share_desc,
                "", // ShareOwner
                "", // ShareType
                "", // ShareAccess
                acl.permissions.as_str(),
                identity,
                sid,
                act.as_str(),
                "",
                "",
                "",
                "",
                "",
                "", // Creation/LastModified/LastAccess + years
                "", // FileCount
                "", // FileList
                "", // FileListGroup
                "", // AuditSettings
            ])?;
        }
    }
    w.flush()?;
    Ok(())
}

/// `<domain>-Shares-Interesting-Files.csv`.
fn write_interesting(path: &Path, r: &ScanResults) -> anyhow::Result<()> {
    let mut w = Writer::from_path(path)?;
    w.write_record([
        "ComputerName",
        "ShareName",
        "SharePath",
        "UncPath",
        "FileName",
        "Category",
    ])?;
    for f in r.files.iter().filter(|f| f.interesting) {
        let share_path = format!("\\\\{}\\{}", f.computer, f.share_name);
        w.write_record([
            f.computer.as_str(),
            f.share_name.as_str(),
            share_path.as_str(),
            f.unc_path.as_str(),
            basename(&f.unc_path),
            f.interest_reason.as_deref().unwrap_or(""),
        ])?;
    }
    w.flush()?;
    Ok(())
}

/// `<domain>-Shares-Extracted-Secrets.csv`.
fn write_secrets(path: &Path, r: &ScanResults) -> anyhow::Result<()> {
    let mut w = Writer::from_path(path)?;
    w.write_record([
        "ComputerName",
        "ShareName",
        "UncFilePath",
        "FileName",
        "Section",
        "ObjectName",
        "TargetURL",
        "TargetServer",
        "TargetPort",
        "Database",
        "Domain",
        "Username",
        "Password",
        "PasswordEnc",
        "KeyFilePath",
    ])?;
    for s in &r.secrets {
        let (password, password_enc) = if s.decrypted {
            (s.secret.as_deref().unwrap_or(""), "")
        } else {
            ("", s.secret.as_deref().unwrap_or(""))
        };
        w.write_record([
            s.computer.as_str(),
            s.share_name.as_str(),
            s.unc_path.as_str(),
            basename(&s.unc_path),
            s.kind.as_str(),                 // Section ~ the parser/source kind
            s.note.as_deref().unwrap_or(""), // ObjectName ~ our contextual note
            "",                              // TargetURL
            "",                              // TargetServer
            "",                              // TargetPort
            "",                              // Database
            "",                              // Domain
            s.username.as_deref().unwrap_or(""),
            password,
            password_enc,
            "", // KeyFilePath
        ])?;
    }
    w.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AccessType, FileEntry, Finding, SecretFinding, Share, ShareAcl};

    fn sample() -> ScanResults {
        let mut r = ScanResults {
            domain: Some("corp.local".into()),
            ..Default::default()
        };
        r.findings.push(Finding {
            computer: "FS01".into(),
            share_name: "Finance".into(),
            share_path: Some("C:\\Finance".into()),
            identity: "Everyone".into(),
            permissions: "Full Control".into(),
            risk: RiskLevel::ExcessiveWrite,
            reason: "Everyone can write".into(),
        });
        r.shares.push(Share {
            computer: "FS01".into(),
            name: "Finance".into(),
            path: Some("C:\\Finance".into()),
            remark: Some("Finance share".into()),
            acls: vec![ShareAcl {
                computer: "FS01".into(),
                share_name: "Finance".into(),
                share_path: None,
                share_remark: None,
                identity: "Everyone".into(),
                permissions: "Full Control".into(),
                access_type: AccessType::Allow,
                sid: None,
                access_mask: None,
            }],
        });
        r.files.push(FileEntry {
            computer: "FS01".into(),
            share_name: "Finance".into(),
            unc_path: "\\\\FS01\\Finance\\web.config".into(),
            relative_path: "\\web.config".into(),
            is_dir: false,
            size: 10,
            created: None,
            modified: None,
            accessed: None,
            interesting: true,
            interest_reason: Some("web.config".into()),
            owner: None,
            group: None,
            ntfs_acls: Vec::new(),
            content: None,
        });
        r.secrets.push(SecretFinding {
            computer: "FS01".into(),
            share_name: "Finance".into(),
            relative_path: "\\web.config".into(),
            unc_path: "\\\\FS01\\Finance\\web.config".into(),
            kind: "connection-string".into(),
            username: None,
            secret: Some("Password=hunter2".into()),
            note: Some("web.config connectionString".into()),
            decrypted: true,
        });
        r
    }

    #[test]
    fn writes_legacy_headers_and_rows() {
        let dir = std::env::temp_dir().join(format!("smphs_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let r = sample();
        write_phs(&dir, &r).unwrap();

        let acl =
            std::fs::read_to_string(dir.join("corp.local-Shares-Inventory-All-ACL.csv")).unwrap();
        let header = acl.lines().next().unwrap();
        assert!(header.starts_with(
            "ComputerName,IpAddress,ShareName,SharePath,ShareDescription,ShareOwner,ShareType,ShareAccess,FileSystemRights,IdentityReference,IdentitySID,AccessControlType"
        ));
        assert!(
            acl.contains("FS01,,Finance,C:\\Finance,Finance share,,,,Full Control,Everyone,,Allow")
        );

        let secrets =
            std::fs::read_to_string(dir.join("corp.local-Shares-Extracted-Secrets.csv")).unwrap();
        assert!(secrets.lines().next().unwrap().starts_with(
            "ComputerName,ShareName,UncFilePath,FileName,Section,ObjectName,TargetURL,TargetServer,TargetPort,Database,Domain,Username,Password,PasswordEnc,KeyFilePath"
        ));
        assert!(secrets.contains("Password=hunter2"));

        let interesting =
            std::fs::read_to_string(dir.join("corp.local-Shares-Interesting-Files.csv")).unwrap();
        assert!(interesting.contains("web.config"));

        // Excessive-privilege subsets share the ACL header; the Write variant has our finding,
        // the Read variant is header-only.
        let excw = std::fs::read_to_string(
            dir.join("corp.local-Shares-Inventory-Excessive-Privileges-Write.csv"),
        )
        .unwrap();
        assert!(excw
            .lines()
            .next()
            .unwrap()
            .starts_with("ComputerName,IpAddress,ShareName"));
        assert!(excw.contains("FS01,,Finance,C:\\Finance,,,,,Full Control,Everyone,,Allow"));
        let excr = std::fs::read_to_string(
            dir.join("corp.local-Shares-Inventory-Excessive-Privileges-Read.csv"),
        )
        .unwrap();
        assert_eq!(excr.lines().filter(|l| !l.trim().is_empty()).count(), 1); // header only
        let exc_all = std::fs::read_to_string(
            dir.join("corp.local-Shares-Inventory-Excessive-Privileges.csv"),
        )
        .unwrap();
        assert!(exc_all.contains("Everyone"));

        std::fs::remove_dir_all(&dir).ok();
    }
}
