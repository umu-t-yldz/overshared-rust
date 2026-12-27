//! Scan diffing: compare two [`ScanResults`] to surface **share-exposure drift** between runs.
//!
//! Given a previously-saved `results.json` (the *baseline*) and the current scan, this computes
//! what changed from an attack-surface point of view: hosts, shares, ACEs, findings, and recovered
//! secrets that appeared or disappeared. It reuses data the scan already produces — no new
//! collection — and is the engine behind the `--diff <BASELINE>` flag (roadmap C1).
//!
//! The comparison is deliberately *location-keyed*: a secret is matched by where it was found and
//! its kind, never by its value, so the diff artifact never has to carry a cleartext credential to
//! report that "a new `gpp-cpassword` appeared on `\\HOST\Share\file`".

use crate::model::ScanResults;
use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// A host that gained or lost presence in the scan inventory.
pub type HostRef = String;

/// A reference to a share (host + share name).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareRef {
    pub computer: String,
    pub share: String,
}

/// A reference to a single access-control entry on a share.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AclRef {
    pub computer: String,
    pub share: String,
    pub identity: String,
    pub permissions: String,
    /// `Allow` or `Deny`.
    pub access: String,
}

/// A reference to a risk finding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FindingRef {
    pub computer: String,
    pub share: String,
    pub identity: String,
    pub risk: String,
    pub reason: String,
}

/// A reference to a recovered secret — **location and kind only, never the secret value**.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretRef {
    pub computer: String,
    pub share: String,
    pub path: String,
    pub kind: String,
    pub username: Option<String>,
}

/// The computed difference between a baseline scan and the current scan. `added_*` entries are
/// present now but not in the baseline (new exposure / regression); `removed_*` were in the
/// baseline but are gone now (remediated / no longer reachable).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanDiff {
    pub baseline_finished: String,
    pub current_finished: String,
    pub added_hosts: Vec<HostRef>,
    pub removed_hosts: Vec<HostRef>,
    pub added_shares: Vec<ShareRef>,
    pub removed_shares: Vec<ShareRef>,
    pub added_acls: Vec<AclRef>,
    pub removed_acls: Vec<AclRef>,
    pub added_findings: Vec<FindingRef>,
    pub removed_findings: Vec<FindingRef>,
    pub added_secrets: Vec<SecretRef>,
    pub removed_secrets: Vec<SecretRef>,
}

// Comparison keys are *structured tuples* of the identifying fields (not a delimiter-joined
// string), so no in-band separator can ever shift a key boundary — a share/identity/path that
// happens to contain any byte, control characters included, still keys unambiguously.
//
// The maps are set-keyed *by design*: two entries that share a key (e.g. a share with two
// byte-identical ACEs, or two secrets in one file with the same kind+username) collapse to one, so
// the diff reports drift at the granularity of the key, not per-duplicate counts. This keeps the
// drift signal ("an `Everyone:Read` ACE exists" / "a `connection-string` for `svc` exists here")
// stable and is the intended behavior.

/// Keyed difference of two maps: returns `(added, removed)` where `added` are values whose key is
/// only in `current` and `removed` are values whose key is only in `baseline`. Order is the
/// deterministic key order of the input [`BTreeMap`]s.
fn diff_maps<K: Ord, T: Clone>(
    baseline: &BTreeMap<K, T>,
    current: &BTreeMap<K, T>,
) -> (Vec<T>, Vec<T>) {
    let added = current
        .iter()
        .filter(|(k, _)| !baseline.contains_key(*k))
        .map(|(_, v)| v.clone())
        .collect();
    let removed = baseline
        .iter()
        .filter(|(k, _)| !current.contains_key(*k))
        .map(|(_, v)| v.clone())
        .collect();
    (added, removed)
}

fn host_map(r: &ScanResults) -> BTreeMap<String, HostRef> {
    r.computers
        .iter()
        .map(|c| (c.name.clone(), c.name.clone()))
        .collect()
}

fn share_map(r: &ScanResults) -> BTreeMap<(String, String), ShareRef> {
    r.shares
        .iter()
        .map(|s| {
            (
                (s.computer.clone(), s.name.clone()),
                ShareRef {
                    computer: s.computer.clone(),
                    share: s.name.clone(),
                },
            )
        })
        .collect()
}

#[allow(clippy::type_complexity)]
fn acl_map(r: &ScanResults) -> BTreeMap<(String, String, String, String, String), AclRef> {
    let mut m = BTreeMap::new();
    for s in &r.shares {
        for a in &s.acls {
            let access = a.access_type.to_string();
            let key = (
                a.computer.clone(),
                a.share_name.clone(),
                a.identity.clone(),
                a.permissions.clone(),
                access.clone(),
            );
            m.insert(
                key,
                AclRef {
                    computer: a.computer.clone(),
                    share: a.share_name.clone(),
                    identity: a.identity.clone(),
                    permissions: a.permissions.clone(),
                    access,
                },
            );
        }
    }
    m
}

fn finding_map(r: &ScanResults) -> BTreeMap<(String, String, String, String), FindingRef> {
    // Keyed on (host, share, identity, risk) — not the reason text — so a finding is "the same"
    // across runs even if the human-readable reason is reworded; the reason is still carried for
    // display.
    r.findings
        .iter()
        .map(|f| {
            let risk = f.risk.to_string();
            let key = (
                f.computer.clone(),
                f.share_name.clone(),
                f.identity.clone(),
                risk.clone(),
            );
            (
                key,
                FindingRef {
                    computer: f.computer.clone(),
                    share: f.share_name.clone(),
                    identity: f.identity.clone(),
                    risk,
                    reason: f.reason.clone(),
                },
            )
        })
        .collect()
}

#[allow(clippy::type_complexity)]
fn secret_map(r: &ScanResults) -> BTreeMap<(String, String, String, String, String), SecretRef> {
    // Location + kind + username key. The secret VALUE is never part of the key or the ref.
    r.secrets
        .iter()
        .map(|s| {
            let key = (
                s.computer.clone(),
                s.share_name.clone(),
                s.relative_path.clone(),
                s.kind.clone(),
                s.username.clone().unwrap_or_default(),
            );
            (
                key,
                SecretRef {
                    computer: s.computer.clone(),
                    share: s.share_name.clone(),
                    path: s.relative_path.clone(),
                    kind: s.kind.clone(),
                    username: s.username.clone(),
                },
            )
        })
        .collect()
}

/// Load a baseline [`ScanResults`] for diffing from `path` — either a `results.json` file or an
/// output directory containing one.
///
/// **Call this before writing the current scan's output.** If `--diff` points at the same
/// directory as `--output`, writing the report first would overwrite the baseline `results.json`
/// with the current scan, and the diff would compare the current scan against itself. Errors
/// (missing / unparseable baseline) are intended to be downgraded by the caller to a skipped-diff
/// warning, never fatal.
pub fn load_baseline(path: &Path) -> anyhow::Result<ScanResults> {
    let file = if path.is_dir() {
        path.join("results.json")
    } else {
        path.to_path_buf()
    };
    if !file.exists() {
        anyhow::bail!(
            "baseline {} not found (first run? nothing to diff against)",
            file.display()
        );
    }
    let f = std::fs::File::open(&file)
        .with_context(|| format!("opening baseline {}", file.display()))?;
    serde_json::from_reader(std::io::BufReader::new(f))
        .with_context(|| format!("parsing baseline {}", file.display()))
}

/// Compute the share-exposure drift from `baseline` to `current`.
pub fn diff(baseline: &ScanResults, current: &ScanResults) -> ScanDiff {
    let (added_hosts, removed_hosts) = diff_maps(&host_map(baseline), &host_map(current));
    let (added_shares, removed_shares) = diff_maps(&share_map(baseline), &share_map(current));
    let (added_acls, removed_acls) = diff_maps(&acl_map(baseline), &acl_map(current));
    let (added_findings, removed_findings) =
        diff_maps(&finding_map(baseline), &finding_map(current));
    let (added_secrets, removed_secrets) = diff_maps(&secret_map(baseline), &secret_map(current));
    ScanDiff {
        baseline_finished: baseline.finished.clone(),
        current_finished: current.finished.clone(),
        added_hosts,
        removed_hosts,
        added_shares,
        removed_shares,
        added_acls,
        removed_acls,
        added_findings,
        removed_findings,
        added_secrets,
        removed_secrets,
    }
}

impl ScanDiff {
    /// True when nothing changed between the two scans.
    pub fn is_unchanged(&self) -> bool {
        self.added_hosts.is_empty()
            && self.removed_hosts.is_empty()
            && self.added_shares.is_empty()
            && self.removed_shares.is_empty()
            && self.added_acls.is_empty()
            && self.removed_acls.is_empty()
            && self.added_findings.is_empty()
            && self.removed_findings.is_empty()
            && self.added_secrets.is_empty()
            && self.removed_secrets.is_empty()
    }

    /// A one-line `+added/-removed` summary across every category, for the terminal.
    pub fn summary_line(&self) -> String {
        format!(
            "Diff vs baseline: hosts +{}/-{}, shares +{}/-{}, ACEs +{}/-{}, findings +{}/-{}, secrets +{}/-{}",
            self.added_hosts.len(),
            self.removed_hosts.len(),
            self.added_shares.len(),
            self.removed_shares.len(),
            self.added_acls.len(),
            self.removed_acls.len(),
            self.added_findings.len(),
            self.removed_findings.len(),
            self.added_secrets.len(),
            self.removed_secrets.len(),
        )
    }

    /// Render the diff as a flat change-log CSV: one row per change, columns
    /// `change,category,computer,share,detail`. `change` is `added`/`removed`; `detail` carries the
    /// category-specific payload (never a secret value).
    pub fn to_csv(&self) -> String {
        let mut out = String::from("change,category,computer,share,detail\n");
        let mut row = |change: &str, category: &str, computer: &str, share: &str, detail: &str| {
            out.push_str(&format!(
                "{},{},{},{},{}\n",
                csv_field(change),
                csv_field(category),
                csv_field(computer),
                csv_field(share),
                csv_field(detail),
            ));
        };
        for h in &self.added_hosts {
            row("added", "host", h, "", "");
        }
        for h in &self.removed_hosts {
            row("removed", "host", h, "", "");
        }
        for s in &self.added_shares {
            row("added", "share", &s.computer, &s.share, "");
        }
        for s in &self.removed_shares {
            row("removed", "share", &s.computer, &s.share, "");
        }
        for a in &self.added_acls {
            row("added", "acl", &a.computer, &a.share, &acl_detail(a));
        }
        for a in &self.removed_acls {
            row("removed", "acl", &a.computer, &a.share, &acl_detail(a));
        }
        for f in &self.added_findings {
            row(
                "added",
                "finding",
                &f.computer,
                &f.share,
                &finding_detail(f),
            );
        }
        for f in &self.removed_findings {
            row(
                "removed",
                "finding",
                &f.computer,
                &f.share,
                &finding_detail(f),
            );
        }
        for s in &self.added_secrets {
            row("added", "secret", &s.computer, &s.share, &secret_detail(s));
        }
        for s in &self.removed_secrets {
            row(
                "removed",
                "secret",
                &s.computer,
                &s.share,
                &secret_detail(s),
            );
        }
        out
    }
}

fn acl_detail(a: &AclRef) -> String {
    format!("{} | {} | {}", a.identity, a.permissions, a.access)
}

fn finding_detail(f: &FindingRef) -> String {
    format!("{} | {} | {}", f.identity, f.risk, f.reason)
}

fn secret_detail(s: &SecretRef) -> String {
    format!(
        "{} | {} | {}",
        s.path,
        s.kind,
        s.username.as_deref().unwrap_or("")
    )
}

/// Emit a CSV field: first neutralize spreadsheet formula injection (a leading `= + - @` / control
/// char is prefixed with `'` — see [`crate::util::csv_sanitize`]), then apply minimal RFC-4180
/// quoting (quote when the value contains a comma, quote, CR, or LF).
fn csv_field(s: &str) -> String {
    let safe = crate::util::csv_sanitize(s);
    if safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe.into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AccessType, Computer, Finding, RiskLevel, ScanResults, SecretFinding, Share, ShareAcl,
    };

    fn acl(computer: &str, share: &str, identity: &str, perms: &str) -> ShareAcl {
        ShareAcl {
            computer: computer.to_string(),
            share_name: share.to_string(),
            share_path: None,
            share_remark: None,
            identity: identity.to_string(),
            permissions: perms.to_string(),
            access_type: AccessType::Allow,
            sid: None,
            access_mask: None,
        }
    }

    fn share(computer: &str, name: &str, acls: Vec<ShareAcl>) -> Share {
        Share {
            computer: computer.to_string(),
            name: name.to_string(),
            path: None,
            remark: None,
            acls,
        }
    }

    fn finding(computer: &str, share: &str, identity: &str, risk: RiskLevel) -> Finding {
        Finding {
            computer: computer.to_string(),
            share_name: share.to_string(),
            share_path: None,
            identity: identity.to_string(),
            permissions: "Read".to_string(),
            risk,
            reason: "broad trustee".to_string(),
        }
    }

    fn secret(computer: &str, share: &str, path: &str, kind: &str, value: &str) -> SecretFinding {
        SecretFinding {
            computer: computer.to_string(),
            share_name: share.to_string(),
            relative_path: path.to_string(),
            unc_path: format!("\\\\{computer}\\{share}\\{path}"),
            kind: kind.to_string(),
            username: Some("svc".to_string()),
            secret: Some(value.to_string()),
            note: None,
            decrypted: true,
        }
    }

    fn results(computers: Vec<&str>, shares: Vec<Share>) -> ScanResults {
        ScanResults {
            domain: None,
            computers: computers.into_iter().map(Computer::new).collect(),
            shares,
            files: Vec::new(),
            findings: Vec::new(),
            secrets: Vec::new(),
            content_matches: Vec::new(),
            share_profiles: Vec::new(),
            started: "2026-12-25 10:00:00".to_string(),
            finished: "2026-12-25 10:05:00".to_string(),
        }
    }

    #[test]
    fn identical_scans_have_no_drift() {
        let r = results(
            vec!["HOST1"],
            vec![share(
                "HOST1",
                "Data",
                vec![acl("HOST1", "Data", "Everyone", "Read")],
            )],
        );
        let d = diff(&r, &r);
        assert!(d.is_unchanged(), "identical scans must produce no drift");
    }

    #[test]
    fn detects_added_and_removed_shares_and_hosts() {
        let base = results(vec!["HOST1", "HOST2"], vec![share("HOST1", "Data", vec![])]);
        let curr = results(
            vec!["HOST1", "HOST3"],
            vec![
                share("HOST1", "Data", vec![]),
                share("HOST3", "Public", vec![]),
            ],
        );
        let d = diff(&base, &curr);
        assert_eq!(d.added_hosts, vec!["HOST3".to_string()]);
        assert_eq!(d.removed_hosts, vec!["HOST2".to_string()]);
        assert_eq!(d.added_shares.len(), 1);
        assert_eq!(d.added_shares[0].share, "Public");
        assert!(d.removed_shares.is_empty());
    }

    #[test]
    fn detects_acl_change_as_remove_plus_add() {
        // A permission change (Read -> Full) surfaces as one removed ACE and one added ACE.
        let base = results(
            vec!["HOST1"],
            vec![share(
                "HOST1",
                "Data",
                vec![acl("HOST1", "Data", "Everyone", "Read")],
            )],
        );
        let curr = results(
            vec!["HOST1"],
            vec![share(
                "HOST1",
                "Data",
                vec![acl("HOST1", "Data", "Everyone", "Full")],
            )],
        );
        let d = diff(&base, &curr);
        assert_eq!(d.added_acls.len(), 1);
        assert_eq!(d.added_acls[0].permissions, "Full");
        assert_eq!(d.removed_acls.len(), 1);
        assert_eq!(d.removed_acls[0].permissions, "Read");
    }

    #[test]
    fn detects_new_finding_and_new_secret_without_leaking_value() {
        let mut base = results(vec!["HOST1"], vec![share("HOST1", "Data", vec![])]);
        let mut curr = results(vec!["HOST1"], vec![share("HOST1", "Data", vec![])]);
        curr.findings.push(finding(
            "HOST1",
            "Data",
            "Everyone",
            RiskLevel::ExcessiveRead,
        ));
        curr.secrets.push(secret(
            "HOST1",
            "Data",
            "web.config",
            "connection-string",
            "SuperSecretValue123",
        ));
        // keep baseline explicitly empty
        base.findings.clear();
        base.secrets.clear();

        let d = diff(&base, &curr);
        assert_eq!(d.added_findings.len(), 1);
        assert_eq!(d.added_findings[0].identity, "Everyone");
        assert_eq!(d.added_secrets.len(), 1);
        assert_eq!(d.added_secrets[0].kind, "connection-string");
        assert_eq!(d.added_secrets[0].path, "web.config");

        // The secret VALUE must never appear anywhere in the serialized diff or its CSV.
        let json = serde_json::to_string(&d).unwrap();
        assert!(
            !json.contains("SuperSecretValue123"),
            "diff JSON must not contain the secret value"
        );
        assert!(
            !d.to_csv().contains("SuperSecretValue123"),
            "diff CSV must not contain the secret value"
        );
    }

    #[test]
    fn finding_reason_reword_is_not_drift() {
        // Same (host, share, identity, risk) with a reworded reason is the SAME finding.
        let mut base = results(vec!["HOST1"], vec![share("HOST1", "Data", vec![])]);
        let mut curr = results(vec!["HOST1"], vec![share("HOST1", "Data", vec![])]);
        let mut f1 = finding("HOST1", "Data", "Everyone", RiskLevel::ExcessiveRead);
        f1.reason = "old wording".to_string();
        let mut f2 = finding("HOST1", "Data", "Everyone", RiskLevel::ExcessiveRead);
        f2.reason = "new wording".to_string();
        base.findings.push(f1);
        curr.findings.push(f2);
        let d = diff(&base, &curr);
        assert!(
            d.added_findings.is_empty() && d.removed_findings.is_empty(),
            "a reword must not register as finding drift"
        );
    }

    #[test]
    fn csv_neutralizes_formula_injection_from_scanned_data() {
        // A share whose name is attacker-controlled SMB data starting with `=` must not survive
        // into the CSV as a live formula.
        let base = results(vec!["HOST1"], vec![]);
        let curr = results(
            vec!["HOST1"],
            vec![share("HOST1", "=HYPERLINK(\"http://evil\",\"x\")", vec![])],
        );
        let d = diff(&base, &curr);
        let csv = d.to_csv();
        // The dangerous cell is defused with a leading single quote (and quoted for the comma).
        assert!(
            csv.contains("\"'=HYPERLINK(\"\"http://evil\"\",\"\"x\"\")\""),
            "formula-leading share name must be prefixed with ' in the CSV; got: {csv}"
        );
        // The raw, un-prefixed formula must not appear.
        assert!(!csv.contains(",=HYPERLINK"), "raw formula leaked: {csv}");
    }

    #[test]
    fn csv_quotes_fields_with_commas() {
        let d = ScanDiff {
            added_findings: vec![FindingRef {
                computer: "HOST1".to_string(),
                share: "Data".to_string(),
                identity: "DEMO\\Domain Users".to_string(),
                risk: "Excessive Read".to_string(),
                reason: "readable by a broad, unrestricted group".to_string(),
            }],
            ..Default::default()
        };
        let csv = d.to_csv();
        // The reason contains a comma, so the detail field must be quoted.
        assert!(csv.contains(
            "\"DEMO\\Domain Users | Excessive Read | readable by a broad, unrestricted group\""
        ));
    }
}
