//! Excessive-privilege and high-risk share analysis.
//!
//! Ported from the original overShared rules:
//! * Excessive = an explicit ACE for a broad group (Everyone, Authenticated Users,
//!   BUILTIN\Users, Domain Users, Domain Computers).
//! * Certain share names are excluded from excessive analysis (print$, sysvol, ...).
//! * Certain share names are inherently high risk (c$, admin$, wwwroot, inetpub).

use crate::model::{AccessType, FileEntry, Finding, RiskLevel, SecretFinding, Share};
use crate::util::normalize_identity;
use std::collections::HashSet;

/// Executable / script extensions whose presence in a *writable* share is a planting/tampering
/// risk (an attacker in the write-granted group can trojanize them for anyone who runs them).
const TAMPERABLE_EXTS: &[&str] = &[
    ".exe", ".dll", ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf",
    ".hta", ".msi", ".scr", ".com", ".jar", ".sh", ".py",
];

/// Last path component of a backslash/forward-slash relative path.
pub(crate) fn base_name(rel: &str) -> &str {
    rel.rsplit(['\\', '/']).next().unwrap_or(rel)
}

/// True if a file name ends with a tamperable executable/script extension (ASCII case-folded).
pub(crate) fn is_tamperable(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    TAMPERABLE_EXTS.iter().any(|e| n.ends_with(e))
}

/// Broad trustees that make an ACE "excessive". Compared against the normalised identity.
pub const EXCESSIVE_TRUSTEES: &[&str] = &[
    "everyone",
    "authenticated users",
    "users", // BUILTIN\Users
    "domain users",
    "domain guests",
    "domain computers",
];

/// Share names excluded from excessive-privilege analysis (compared case-insensitively).
pub const EXCLUDED_SHARES: &[&str] = &["print$", "prnproc$", "printer", "netlogon", "sysvol"];

/// Share names considered inherently high risk.
pub const HIGH_RISK_SHARES: &[&str] = &["wwwroot", "inetpub", "c$", "admin$"];

/// Configuration for the analysis stage.
#[derive(Debug, Clone, Default)]
pub struct AnalysisConfig {
    /// Additional trustee names (already lowercased) to treat as excessive.
    pub extra_trustees: Vec<String>,
}

/// Minimum finding severity that should make the process exit non-zero, for CI gating
/// (`--fail-on`). Severity order is read < write < high.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum FailOn {
    /// Never exit non-zero because of findings (default).
    #[default]
    None,
    /// Exit non-zero if any finding exists (excessive-read or worse).
    Read,
    /// Exit non-zero on any excessive-write or high-risk finding.
    Write,
    /// Exit non-zero only on high-risk findings.
    High,
}

impl FailOn {
    /// Whether `findings` contains anything at or above this threshold.
    pub fn is_triggered(self, findings: &[Finding]) -> bool {
        findings.iter().any(|f| self.matches(f.risk))
    }

    fn matches(self, risk: RiskLevel) -> bool {
        match self {
            FailOn::None => false,
            FailOn::Read => true, // every finding is excessive-read or worse
            FailOn::Write => matches!(risk, RiskLevel::ExcessiveWrite | RiskLevel::HighRisk),
            FailOn::High => matches!(risk, RiskLevel::HighRisk),
        }
    }
}

/// Broad/anonymous trustees identified by raw SID (ACLs often surface SIDs, not names):
/// Everyone (S-1-1-0), Authenticated Users (S-1-5-11), Anonymous (S-1-5-7), BUILTIN\Users
/// (S-1-5-32-545), and the domain Users/Guests/Computers groups (RID 513/514/515).
fn is_broad_sid(identity: &str) -> bool {
    let up = identity.trim().to_ascii_uppercase();
    matches!(
        up.as_str(),
        "S-1-1-0" | "S-1-5-11" | "S-1-5-7" | "S-1-5-32-545"
    ) || (up.starts_with("S-1-5-21-")
        && (up.ends_with("-513") || up.ends_with("-514") || up.ends_with("-515")))
}

/// True if a trustee is one of the *built-in* broad/well-known principals: its normalized name is
/// in [`EXCESSIVE_TRUSTEES`], or either the `identity` string or the resolved `sid` is a broad
/// well-known SID ([`is_broad_sid`]). This is the single source of truth for "broad" (the
/// excessive-privilege rules below and the reachability view both route through it).
///
/// Note: this considers only the built-in broad set; it deliberately does **not** consult
/// [`AnalysisConfig::extra_trustees`] (operator-supplied extra names). The reachability view keys
/// Direct-ACE vs. Broad-group off this helper so its classification is independent of scan
/// configuration, while [`is_excessive_trustee`] layers `extra_trustees` on top for the findings.
pub fn is_broad_trustee(identity: &str, sid: Option<&str>) -> bool {
    let norm = normalize_identity(identity);
    EXCESSIVE_TRUSTEES.iter().any(|t| *t == norm)
        || is_broad_sid(identity)
        || sid.is_some_and(is_broad_sid)
}

fn is_excessive_trustee(identity: &str, cfg: &AnalysisConfig) -> bool {
    is_broad_trustee(identity, None) || cfg.extra_trustees.contains(&normalize_identity(identity))
}

/// Share names excluded from excessive-privilege and reachability analysis (SYSVOL, print$, …),
/// compared case-insensitively against [`EXCLUDED_SHARES`].
pub fn is_excluded_share(name: &str) -> bool {
    let lname = name.trim().to_lowercase();
    EXCLUDED_SHARES.iter().any(|s| *s == lname)
}

fn is_high_risk_share(name: &str) -> bool {
    let lname = name.trim().to_lowercase();
    HIGH_RISK_SHARES.iter().any(|s| *s == lname)
}

/// Returns true if the permission string implies write/modify access.
fn is_write(permissions: &str) -> bool {
    let p = permissions.to_lowercase();
    p.contains("full") || p.contains("change") || p.contains("write") || p.contains("modify")
}

/// Analyze all collected shares and produce findings.
pub fn analyze(shares: &[Share], cfg: &AnalysisConfig) -> Vec<Finding> {
    let mut findings = Vec::new();

    for share in shares {
        // High-risk share names are flagged regardless of ACLs.
        if is_high_risk_share(&share.name) {
            findings.push(Finding {
                computer: share.computer.clone(),
                share_name: share.name.clone(),
                share_path: share.path.clone(),
                identity: String::from("(any)"),
                permissions: String::from("(share name)"),
                risk: RiskLevel::HighRisk,
                reason: format!("High-risk share name '{}'", share.name),
            });
        }

        if is_excluded_share(&share.name) {
            continue;
        }

        for acl in &share.acls {
            if acl.access_type != AccessType::Allow {
                continue;
            }
            if !is_excessive_trustee(&acl.identity, cfg) {
                continue;
            }
            let risk = if is_write(&acl.permissions) {
                RiskLevel::ExcessiveWrite
            } else {
                RiskLevel::ExcessiveRead
            };
            findings.push(Finding {
                computer: share.computer.clone(),
                share_name: share.name.clone(),
                share_path: share.path.clone(),
                identity: acl.identity.clone(),
                permissions: acl.permissions.clone(),
                risk,
                reason: format!(
                    "Broad trustee '{}' granted '{}'",
                    acl.identity, acl.permissions
                ),
            });
        }
    }

    findings
}

/// Cross-reference recovered secrets with share ACLs: a credential file sitting in a share that
/// a broad trustee can read is a high-risk exposure (anyone in that group can harvest it). Emits
/// at most one finding per (computer, share) exposed this way.
pub fn analyze_secret_exposure(
    shares: &[Share],
    secrets: &[SecretFinding],
    cfg: &AnalysisConfig,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for sec in secrets {
        let key = (sec.computer.clone(), sec.share_name.to_ascii_lowercase());
        if seen.contains(&key) {
            continue;
        }
        let Some(share) = shares
            .iter()
            .find(|s| s.computer == sec.computer && s.name.eq_ignore_ascii_case(&sec.share_name))
        else {
            continue;
        };
        if is_excluded_share(&share.name) {
            continue;
        }
        let trustee = share
            .acls
            .iter()
            .find(|a| a.access_type == AccessType::Allow && is_excessive_trustee(&a.identity, cfg))
            .map(|a| a.identity.clone());
        if let Some(t) = trustee {
            seen.insert(key);
            out.push(Finding {
                computer: sec.computer.clone(),
                share_name: sec.share_name.clone(),
                share_path: share.path.clone(),
                identity: t.clone(),
                permissions: sec.kind.clone(),
                risk: RiskLevel::HighRisk,
                reason: format!(
                    "Recovered credential ({}) in share readable by broad trustee '{}'",
                    sec.kind, t
                ),
            });
        }
    }
    out
}

/// Cross-reference writable shares with crawled content: a share a broad/excessive trustee can
/// **write** that contains an executable or script is a planting/tampering privesc (anyone in that
/// group can trojanize a binary/script others run). Emits at most one finding per (computer,
/// share), naming the first such file found.
pub fn analyze_writable_exposure(
    shares: &[Share],
    files: &[FileEntry],
    cfg: &AnalysisConfig,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for share in shares {
        if is_excluded_share(&share.name) {
            continue;
        }
        // A broad trustee with write/modify access (Allow).
        let Some(ace) = share.acls.iter().find(|a| {
            a.access_type == AccessType::Allow
                && is_excessive_trustee(&a.identity, cfg)
                && is_write(&a.permissions)
        }) else {
            continue;
        };
        let key = (share.computer.clone(), share.name.to_ascii_lowercase());
        if seen.contains(&key) {
            continue;
        }
        // An executable/script sitting in that share.
        let Some(file) = files.iter().find(|f| {
            !f.is_dir
                && f.computer == share.computer
                && f.share_name.eq_ignore_ascii_case(&share.name)
                && is_tamperable(base_name(&f.relative_path))
        }) else {
            continue;
        };
        seen.insert(key);
        let fname = base_name(&file.relative_path).to_string();
        out.push(Finding {
            computer: share.computer.clone(),
            share_name: share.name.clone(),
            share_path: share.path.clone(),
            identity: ace.identity.clone(),
            permissions: ace.permissions.clone(),
            risk: RiskLevel::HighRisk,
            reason: format!(
                "Broad trustee '{}' can write share containing executable/script '{}' (planting/tampering risk)",
                ace.identity, fname
            ),
        });
    }
    out
}

/// Heuristic fingerprint roles that hold *bulk* sensitive data: broad read access to one of these
/// is a high-value exfiltration target (a whole backup set / database / source tree / mail store /
/// VM disk, not a single stray file).
const SENSITIVE_ROLES: &[&str] = &[
    "Backup repository",
    "Database store",
    "Source code",
    "Email store",
    "Virtualization datastore",
];

/// Cross-reference share fingerprints with ACLs: a share whose heuristic role holds bulk sensitive
/// data and that a broad/excessive trustee can **read** is a high-value data-exposure risk — one
/// group can exfiltrate the lot. Emits at most one finding per (computer, share). Complements the
/// generic excessive-read finding by flagging *what kind* of data is over-exposed.
pub fn analyze_data_exposure(
    shares: &[Share],
    files: &[FileEntry],
    cfg: &AnalysisConfig,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for share in shares {
        if is_excluded_share(&share.name) {
            continue;
        }
        // Any broad/excessive trustee with Allow access (read is enough to exfiltrate).
        let Some(ace) = share
            .acls
            .iter()
            .find(|a| a.access_type == AccessType::Allow && is_excessive_trustee(&a.identity, cfg))
        else {
            continue;
        };
        // Fingerprint from the share name + its crawled (non-dir) file listing.
        let paths: Vec<&str> = files
            .iter()
            .filter(|f| {
                !f.is_dir
                    && f.computer == share.computer
                    && f.share_name.eq_ignore_ascii_case(&share.name)
            })
            .map(|f| f.relative_path.as_str())
            .collect();
        let role = crate::fingerprint::classify_share(&share.name, &paths);
        if !SENSITIVE_ROLES.contains(&role) {
            continue;
        }
        let key = (share.computer.clone(), share.name.to_ascii_lowercase());
        if !seen.insert(key) {
            continue;
        }
        out.push(Finding {
            computer: share.computer.clone(),
            share_name: share.name.clone(),
            share_path: share.path.clone(),
            identity: ace.identity.clone(),
            permissions: ace.permissions.clone(),
            risk: RiskLevel::HighRisk,
            reason: format!(
                "Broad trustee '{}' can read {} share (high-value data exposure)",
                ace.identity, role
            ),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{SecretFinding, ShareAcl};

    fn share_with(name: &str, identity: &str, perms: &str, at: AccessType) -> Share {
        Share {
            computer: "host1".into(),
            name: name.into(),
            path: None,
            remark: None,
            acls: vec![ShareAcl {
                computer: "host1".into(),
                share_name: name.into(),
                share_path: None,
                share_remark: None,
                identity: identity.into(),
                permissions: perms.into(),
                access_type: at,
                sid: None,
                access_mask: None,
            }],
        }
    }

    #[test]
    fn flags_excessive_write() {
        let shares = vec![share_with(
            "data",
            "DEMO\\Domain Users",
            "Full",
            AccessType::Allow,
        )];
        let f = analyze(&shares, &AnalysisConfig::default());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].risk, RiskLevel::ExcessiveWrite);
    }

    #[test]
    fn ignores_excluded_share() {
        let shares = vec![share_with("SYSVOL", "Everyone", "Read", AccessType::Allow)];
        let f = analyze(&shares, &AnalysisConfig::default());
        assert!(f.is_empty());
    }

    #[test]
    fn flags_high_risk_name() {
        let shares = vec![share_with(
            "C$",
            "Administrators",
            "Full",
            AccessType::Allow,
        )];
        let f = analyze(&shares, &AnalysisConfig::default());
        assert!(f.iter().any(|x| x.risk == RiskLevel::HighRisk));
    }

    #[test]
    fn flags_broad_sids() {
        // Everyone by SID (read) and Domain Users by SID (write) are both excessive;
        // the domain admin RID (-512) is not.
        let shares = vec![
            share_with("data", "S-1-1-0", "Read", AccessType::Allow),
            share_with(
                "data2",
                "S-1-5-21-111-222-333-513",
                "Full",
                AccessType::Allow,
            ),
            share_with(
                "data3",
                "S-1-5-21-111-222-333-512",
                "Full",
                AccessType::Allow,
            ),
        ];
        let f = analyze(&shares, &AnalysisConfig::default());
        assert!(f
            .iter()
            .any(|x| x.share_name == "data" && x.risk == RiskLevel::ExcessiveRead));
        assert!(f
            .iter()
            .any(|x| x.share_name == "data2" && x.risk == RiskLevel::ExcessiveWrite));
        assert!(!f.iter().any(|x| x.share_name == "data3"));
    }

    #[test]
    fn ignores_deny_ace() {
        let shares = vec![share_with("data", "Everyone", "Full", AccessType::Deny)];
        let f = analyze(&shares, &AnalysisConfig::default());
        assert!(f.is_empty());
    }

    fn secret_in(computer: &str, share: &str, kind: &str) -> SecretFinding {
        SecretFinding {
            computer: computer.into(),
            share_name: share.into(),
            relative_path: "\\x".into(),
            unc_path: format!("\\\\{computer}\\{share}\\x"),
            kind: kind.into(),
            username: None,
            secret: Some("p".into()),
            note: None,
            decrypted: true,
        }
    }

    #[test]
    fn secret_exposure_flagged_when_readable_by_broad_trustee() {
        let shares = vec![share_with("data", "Everyone", "Read", AccessType::Allow)];
        let secrets = vec![
            secret_in("host1", "data", "netrc"),
            secret_in("host1", "data", "vnc"),
        ];
        let f = analyze_secret_exposure(&shares, &secrets, &AnalysisConfig::default());
        assert_eq!(f.len(), 1); // deduped per share
        assert_eq!(f[0].risk, RiskLevel::HighRisk);
        assert!(f[0].reason.contains("broad trustee"));
    }

    #[test]
    fn secret_exposure_ignored_when_not_broadly_readable() {
        let shares = vec![share_with(
            "data",
            "DOMAIN\\Admins",
            "Full",
            AccessType::Allow,
        )];
        let secrets = vec![secret_in("host1", "data", "netrc")];
        assert!(analyze_secret_exposure(&shares, &secrets, &AnalysisConfig::default()).is_empty());
    }

    fn file_in(share: &str, rel: &str) -> FileEntry {
        FileEntry {
            computer: "host1".into(),
            share_name: share.into(),
            unc_path: format!("\\\\host1\\{share}\\{rel}"),
            relative_path: rel.into(),
            is_dir: false,
            size: 10,
            created: None,
            modified: None,
            accessed: None,
            interesting: false,
            interest_reason: None,
            owner: None,
            group: None,
            ntfs_acls: Vec::new(),
            content: None,
        }
    }

    #[test]
    fn writable_exposure_flags_script_in_writable_share() {
        let shares = vec![share_with(
            "scripts",
            "Everyone",
            "Change",
            AccessType::Allow,
        )];
        let files = vec![
            file_in("scripts", "readme.txt"),
            file_in("scripts", "sub\\deploy.ps1"),
        ];
        let f = analyze_writable_exposure(&shares, &files, &AnalysisConfig::default());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].risk, RiskLevel::HighRisk);
        assert!(f[0].reason.contains("deploy.ps1"));
        assert!(f[0].reason.contains("planting/tampering"));
    }

    #[test]
    fn writable_exposure_ignores_read_only_share() {
        // Everyone has only Read → not a tampering risk even with a script present.
        let shares = vec![share_with("scripts", "Everyone", "Read", AccessType::Allow)];
        let files = vec![file_in("scripts", "deploy.ps1")];
        assert!(analyze_writable_exposure(&shares, &files, &AnalysisConfig::default()).is_empty());
    }

    #[test]
    fn writable_exposure_ignores_share_without_executables() {
        let shares = vec![share_with(
            "docs",
            "Domain Users",
            "Full",
            AccessType::Allow,
        )];
        let files = vec![file_in("docs", "notes.txt"), file_in("docs", "budget.xlsx")];
        assert!(analyze_writable_exposure(&shares, &files, &AnalysisConfig::default()).is_empty());
    }

    fn finding(risk: RiskLevel) -> Finding {
        Finding {
            computer: "h".into(),
            share_name: "s".into(),
            share_path: None,
            identity: "Everyone".into(),
            permissions: "x".into(),
            risk,
            reason: "r".into(),
        }
    }

    #[test]
    fn fail_on_severity_thresholds() {
        use std::slice::from_ref;
        let read = finding(RiskLevel::ExcessiveRead);
        let write = finding(RiskLevel::ExcessiveWrite);
        let high = finding(RiskLevel::HighRisk);

        // None never triggers, even with high-risk findings.
        assert!(!FailOn::None.is_triggered(from_ref(&high)));
        // Read triggers on any finding, not on an empty set.
        assert!(FailOn::Read.is_triggered(from_ref(&read)));
        assert!(!FailOn::Read.is_triggered(&[]));
        // Write needs write-or-high.
        assert!(!FailOn::Write.is_triggered(from_ref(&read)));
        assert!(FailOn::Write.is_triggered(from_ref(&write)));
        assert!(FailOn::Write.is_triggered(from_ref(&high)));
        // High needs high, not read/write.
        assert!(!FailOn::High.is_triggered(&[read, write]));
        assert!(FailOn::High.is_triggered(from_ref(&high)));
    }

    #[test]
    fn writable_exposure_dedupes_per_share() {
        let shares = vec![share_with("scripts", "Everyone", "Full", AccessType::Allow)];
        let files = vec![
            file_in("scripts", "a.exe"),
            file_in("scripts", "b.bat"),
            file_in("scripts", "c.dll"),
        ];
        let f = analyze_writable_exposure(&shares, &files, &AnalysisConfig::default());
        assert_eq!(f.len(), 1); // one finding per share despite three executables
    }

    #[test]
    fn data_exposure_flags_broadly_readable_sensitive_role() {
        // A broadly-readable share fingerprinted as a backup repository (by name) → high-value
        // data exposure, even with only Read access.
        let shares = vec![share_with("Backups", "Everyone", "Read", AccessType::Allow)];
        let f = analyze_data_exposure(&shares, &[], &AnalysisConfig::default());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].risk, RiskLevel::HighRisk);
        assert!(f[0].reason.contains("Backup repository"));
        assert!(f[0].reason.contains("high-value data exposure"));
    }

    #[test]
    fn data_exposure_uses_file_listing_fingerprint() {
        // A blandly-named share whose files make it a database store still qualifies.
        let shares = vec![share_with(
            "vol1",
            "Domain Users",
            "Change",
            AccessType::Allow,
        )];
        let files = vec![
            file_in("vol1", "accounts.mdf"),
            file_in("vol1", "accounts.ldf"),
        ];
        let f = analyze_data_exposure(&shares, &files, &AnalysisConfig::default());
        assert_eq!(f.len(), 1);
        assert!(f[0].reason.contains("Database store"));
    }

    #[test]
    fn data_exposure_ignores_non_broad_and_non_sensitive() {
        // Not broadly readable → skipped.
        let private = vec![share_with(
            "Backups",
            "CORP\\Backup Admins",
            "Read",
            AccessType::Allow,
        )];
        assert!(analyze_data_exposure(&private, &[], &AnalysisConfig::default()).is_empty());
        // Broadly readable but not a bulk-sensitive role (office docs) → skipped.
        let docs = vec![share_with("Finance", "Everyone", "Read", AccessType::Allow)];
        let files = vec![file_in("Finance", "budget.xlsx")];
        assert!(analyze_data_exposure(&docs, &files, &AnalysisConfig::default()).is_empty());
    }
}
