//! Post-scan analytics: summary counts and "common X" frequency rollups that mirror the
//! PowerHuntShares insight pages (common share names, excessive-privilege breakdown, secret
//! kinds). Pure functions over [`ScanResults`] so they are cheap and unit-testable.

use crate::model::{RiskLevel, ScanResults};
use std::collections::HashMap;

/// A `(label, count)` pair, used for every frequency rollup.
pub type Tally = Vec<(String, usize)>;

/// Headline counts for the top of a report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    pub computers_total: usize,
    pub computers_reachable: usize,
    pub shares_total: usize,
    pub shares_non_default: usize,
    pub interesting_files: usize,
    pub secrets_total: usize,
    pub secrets_plaintext: usize,
    pub findings_total: usize,
    pub findings_excessive_read: usize,
    pub findings_excessive_write: usize,
    pub findings_high_risk: usize,
    /// Distinct computers that have at least one finding.
    pub computers_with_findings: usize,
    /// Number of crawled files (non-dir) sitting on a share that carries at least one finding —
    /// i.e. data reachable through an excessive-privilege or high-risk exposure.
    pub files_exposed: usize,
    /// Total bytes of those exposed files. The headline "how much data is over-exposed" number.
    pub bytes_exposed: u64,
}

/// Everything the insight section needs, computed once.
#[derive(Debug, Clone, Default)]
pub struct Insights {
    pub summary: Summary,
    pub common_share_names: Tally,
    pub secret_kinds: Tally,
    pub interesting_categories: Tally,
    /// Most common extensions among interesting files (lowercased, no dot).
    pub file_extensions: Tally,
    /// Most frequently granted trustees across allow ACEs (case-folded).
    pub top_identities: Tally,
    /// Findings grouped by a human-readable risk category (credential exposure, writable
    /// executable/script exposure, high-risk share name, excessive read/write), for triage.
    pub risk_categories: Tally,
    /// Share names flagged across **multiple** hosts (label = share name, count = distinct hosts),
    /// highlighting a systemic misconfiguration — one bad share template deployed fleet-wide.
    /// Only names present on 2+ hosts are listed.
    pub replicated_exposed_shares: Tally,
    /// Shares clustered by an identical file-listing fingerprint (PowerHuntShares "folder groups"):
    /// the same content deployed across hosts/shares even under different names, so a reviewer can
    /// triage one representative per group. Label = `sample · N file(s) · M host(s) [fp]`, count =
    /// shares in the group. Only groups of 2+ shares are listed.
    pub folder_groups: Tally,
    /// Histogram of crawled files by last-modified age (fixed chronological buckets, empty buckets
    /// dropped), surfacing stale/abandoned shares (old untouched data) vs. actively-used ones.
    /// Empty when no file has a parseable mtime; `(unknown)` counts files with none/unparseable.
    pub modified_age_buckets: Tally,
    /// Histogram of crawled files by creation age (same buckets), showing how old the data on a
    /// share is. Empty when no file has a parseable creation time.
    pub created_age_buckets: Tally,
    /// Shares that carry a finding, ranked by how much data they expose. Label =
    /// `\\host\share · <human size>`, count = number of (non-dir) files on that share. Only shares
    /// that both have a finding **and** have crawled files are listed; a pure parity view of
    /// "where the over-exposed data actually is".
    pub data_exposure: Tally,
    /// Peer comparison at the host level: each computer that carries at least one finding, ranked
    /// by the number of **distinct** shares flagged on it (label = host, count = flagged shares).
    /// Surfaces the outlier machines — "which boxes to remediate first" — against their peers.
    pub host_exposure: Tally,
    /// Heuristic asset fingerprints: shares grouped by the role guessed from their name + file
    /// listing (web app, database store, backup repository, …), label = role, count = shares.
    /// `Unknown`-classified shares are omitted. See [`crate::fingerprint`].
    pub share_fingerprints: Tally,
    /// Computers grouped by their source AD domain (multi-domain `--domains-file` runs, M-v2.5),
    /// label = domain, count = computers. Populated whenever the run is multi-domain — i.e. any
    /// computer carries a `Some(domain)` tag (even if only one domain yielded computers); a
    /// single-domain or host-list scan tags every computer `None`, so it stays empty and existing
    /// output is unchanged.
    pub domain_rollup: Tally,
}

/// Classify a finding into a stable, human-readable triage category. HighRisk findings are split
/// by the distinctive marker each analysis rule writes into its `reason`, so credential- and
/// writable-exposure findings stand apart from generic high-risk share names.
fn finding_category(f: &crate::model::Finding) -> &'static str {
    match f.risk {
        RiskLevel::HighRisk => {
            let r = f.reason.as_str();
            if r.contains("Recovered credential") {
                "Credential exposure"
            } else if r.contains("planting/tampering") {
                "Writable executable/script exposure"
            } else if r.contains("high-value data exposure") {
                "High-value data exposure"
            } else if r.starts_with("High-risk share name") {
                "High-risk share name"
            } else {
                "High risk (other)"
            }
        }
        RiskLevel::ExcessiveWrite => "Excessive write",
        RiskLevel::ExcessiveRead => "Excessive read",
    }
}

/// Lowercase file extension (without the dot), or `None` if the name has none.
fn extension_of(name: &str) -> Option<String> {
    let base = name.rsplit(['\\', '/']).next().unwrap_or(name);
    base.rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .filter(|e| !e.is_empty())
}

/// A share whose name ends in `$` is a default/administrative/hidden share (ADMIN$, C$, IPC$, …).
fn is_default_share(name: &str) -> bool {
    name.ends_with('$')
}

/// Deterministic 64-bit FNV-1a hash — a stable fingerprint for a share's file listing (unlike
/// `DefaultHasher`, this is reproducible across runs/builds so the report fingerprint is stable).
fn fnv1a(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Format a byte count as a short human-readable string (binary units, one decimal place above
/// bytes): `512 B`, `1.5 KB`, `3.0 MB`. ASCII-only — Turkish-locale safe.
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    format!("{v:.1} {}", UNITS[u])
}

/// Collapse `(key -> count)` into a `Tally` sorted by count descending, then key ascending.
fn tally_sorted<I: IntoIterator<Item = String>>(items: I) -> Tally {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for k in items {
        *counts.entry(k).or_insert(0) += 1;
    }
    let mut v: Vec<(String, usize)> = counts.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v
}

/// Compute all insights for a completed scan.
pub fn compute(r: &ScanResults) -> Insights {
    let mut s = Summary {
        computers_total: r.computers.len(),
        computers_reachable: r.computers.iter().filter(|c| c.reachable_445).count(),
        shares_total: r.shares.len(),
        shares_non_default: r
            .shares
            .iter()
            .filter(|sh| !is_default_share(&sh.name))
            .count(),
        interesting_files: r.files.iter().filter(|f| f.interesting).count(),
        secrets_total: r.secrets.len(),
        secrets_plaintext: r.secrets.iter().filter(|x| x.decrypted).count(),
        findings_total: r.findings.len(),
        ..Default::default()
    };
    let mut with_findings: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for f in &r.findings {
        match f.risk {
            RiskLevel::ExcessiveRead => s.findings_excessive_read += 1,
            RiskLevel::ExcessiveWrite => s.findings_excessive_write += 1,
            RiskLevel::HighRisk => s.findings_high_risk += 1,
        }
        with_findings.insert(f.computer.as_str());
    }
    s.computers_with_findings = with_findings.len();

    // Common share names are compared case-insensitively (ASCII; Turkish-locale safe — no Unicode
    // casefold) but reported in the casing first seen is not preserved; lowercase is canonical.
    let common_share_names = tally_sorted(r.shares.iter().map(|sh| sh.name.to_ascii_lowercase()));
    let secret_kinds = tally_sorted(r.secrets.iter().map(|x| x.kind.clone()));
    let interesting_categories = tally_sorted(r.files.iter().filter(|f| f.interesting).map(|f| {
        f.interest_reason
            .clone()
            .unwrap_or_else(|| "(unspecified)".to_string())
    }));
    let file_extensions = tally_sorted(
        r.files
            .iter()
            .filter(|f| !f.is_dir)
            .filter_map(|f| extension_of(&f.relative_path)),
    );
    let top_identities = tally_sorted(
        r.shares
            .iter()
            .flat_map(|sh| sh.acls.iter())
            .filter(|a| a.access_type == crate::model::AccessType::Allow)
            .map(|a| a.identity.to_ascii_lowercase()),
    );
    let risk_categories = tally_sorted(r.findings.iter().map(|f| finding_category(f).to_string()));

    // Share names flagged on 2+ distinct hosts: the same misconfigured share deployed fleet-wide.
    let mut by_share: HashMap<String, std::collections::HashSet<&str>> = HashMap::new();
    for f in &r.findings {
        by_share
            .entry(f.share_name.to_ascii_lowercase())
            .or_default()
            .insert(f.computer.as_str());
    }
    let mut replicated_exposed_shares: Tally = by_share
        .into_iter()
        .filter(|(_, hosts)| hosts.len() >= 2)
        .map(|(name, hosts)| (name, hosts.len()))
        .collect();
    replicated_exposed_shares.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let folder_groups = compute_folder_groups(r);
    let today = chrono::Local::now().date_naive();
    let files_only = || r.files.iter().filter(|f| !f.is_dir);
    let modified_age_buckets = age_histogram(files_only().map(|f| f.modified.as_deref()), today);
    let created_age_buckets = age_histogram(files_only().map(|f| f.created.as_deref()), today);

    // Data exposure: files (and bytes) that live on a share carrying at least one finding.
    let exposed: std::collections::HashSet<(&str, &str)> = r
        .findings
        .iter()
        .map(|f| (f.computer.as_str(), f.share_name.as_str()))
        .collect();
    let mut per_exposed: HashMap<(&str, &str), (usize, u64)> = HashMap::new();
    for f in files_only() {
        let key = (f.computer.as_str(), f.share_name.as_str());
        if exposed.contains(&key) {
            let e = per_exposed.entry(key).or_insert((0, 0));
            e.0 += 1;
            e.1 += f.size;
        }
    }
    s.files_exposed = per_exposed.values().map(|(c, _)| *c).sum();
    s.bytes_exposed = per_exposed.values().map(|(_, b)| *b).sum();
    let mut exposure_rows: Vec<(String, usize, u64)> = per_exposed
        .into_iter()
        .map(|((host, share), (count, bytes))| (format!("\\\\{host}\\{share}"), count, bytes))
        .collect();
    // Rank by file count, then total bytes, then path — most-exposed share first.
    exposure_rows.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.0.cmp(&b.0))
    });
    let data_exposure: Tally = exposure_rows
        .into_iter()
        .map(|(path, count, bytes)| (format!("{path} · {}", human_bytes(bytes)), count))
        .collect();

    // Peer comparison: per host, the number of distinct shares carrying a finding.
    let mut per_host: HashMap<&str, std::collections::HashSet<&str>> = HashMap::new();
    for f in &r.findings {
        per_host
            .entry(f.computer.as_str())
            .or_default()
            .insert(f.share_name.as_str());
    }
    let mut host_exposure: Tally = per_host
        .into_iter()
        .map(|(host, shares)| (host.to_string(), shares.len()))
        .collect();
    host_exposure.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    // Heuristic asset fingerprint per share (by name + its crawled file paths), tallied by role.
    let mut files_by_share: HashMap<(&str, &str), Vec<&str>> = HashMap::new();
    for f in files_only() {
        files_by_share
            .entry((f.computer.as_str(), f.share_name.as_str()))
            .or_default()
            .push(f.relative_path.as_str());
    }
    let share_fingerprints = tally_sorted(r.shares.iter().filter_map(|sh| {
        let paths = files_by_share
            .get(&(sh.computer.as_str(), sh.name.as_str()))
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        let role = crate::fingerprint::classify_share(&sh.name, paths);
        (role != crate::fingerprint::UNKNOWN).then(|| role.to_string())
    }));

    // Multi-domain rollup: computers per source AD domain. Populated whenever the run is
    // multi-domain — i.e. at least one computer carries a `Some(domain)` tag — so a `--domains-file`
    // run in which only one domain yielded computers still shows the breakdown. A single-domain /
    // host-list run tags every computer `None`, so this stays empty and the report omits the column
    // entirely — single-domain output is unchanged.
    let domained: Vec<String> = r
        .computers
        .iter()
        .filter_map(|c| c.domain.clone())
        .collect();
    let domain_rollup = if domained.is_empty() {
        Vec::new()
    } else {
        tally_sorted(domained)
    };

    Insights {
        summary: s,
        common_share_names,
        secret_kinds,
        interesting_categories,
        file_extensions,
        top_identities,
        risk_categories,
        replicated_exposed_shares,
        folder_groups,
        modified_age_buckets,
        created_age_buckets,
        data_exposure,
        host_exposure,
        share_fingerprints,
        domain_rollup,
    }
}

/// Fixed-order labels for the last-modified age histogram (index = bucket).
const AGE_LABELS: [&str; 6] = [
    "< 7 days",
    "7–30 days",
    "30–90 days",
    "90–365 days",
    "> 365 days",
    "(unknown)",
];

/// Bucket index (into [`AGE_LABELS`]) for a file age in whole days; `None` days → `(unknown)`.
/// A negative age (mtime in the future vs. the reference) is treated as most-recent.
fn age_bucket_index(days: Option<i64>) -> usize {
    match days {
        Some(n) if n < 7 => 0,
        Some(n) if n < 30 => 1,
        Some(n) if n < 90 => 2,
        Some(n) if n < 365 => 3,
        Some(_) => 4,
        None => 5,
    }
}

/// Age histogram over a sequence of optional `%Y-%m-%d …` timestamp strings, relative to `today`
/// (injected for deterministic testing — only the leading date is parsed). Empty buckets are
/// dropped and chronological order is preserved. Returns empty when nothing has a parseable date
/// (an all-`(unknown)` histogram carries no signal, so its column is hidden).
fn age_histogram<'a>(
    times: impl Iterator<Item = Option<&'a str>>,
    today: chrono::NaiveDate,
) -> Tally {
    let mut counts = [0usize; AGE_LABELS.len()];
    for t in times {
        let days = t
            .and_then(|s| s.get(..10))
            .and_then(|d| chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
            .map(|d| (today - d).num_days());
        counts[age_bucket_index(days)] += 1;
    }
    // Hide the histogram when no file had a parseable date (only the "(unknown)" bucket, or empty).
    if counts[..5].iter().sum::<usize>() == 0 {
        return Vec::new();
    }
    AGE_LABELS
        .iter()
        .zip(counts)
        .filter(|(_, c)| *c > 0)
        .map(|(l, c)| ((*l).to_string(), c))
        .collect()
}

/// Cluster shares by an identical file-listing fingerprint (FNV-1a of their sorted, case-folded
/// relative file paths). Returns one tally entry per group of 2+ shares.
fn compute_folder_groups(r: &ScanResults) -> Tally {
    use std::collections::BTreeSet;

    // (computer, share) -> sorted, de-duplicated set of relative file paths (files only).
    let mut per_share: HashMap<(String, String), BTreeSet<String>> = HashMap::new();
    for f in &r.files {
        if f.is_dir {
            continue;
        }
        per_share
            .entry((f.computer.clone(), f.share_name.clone()))
            .or_default()
            .insert(f.relative_path.to_ascii_lowercase());
    }

    struct Acc {
        shares: usize,
        hosts: BTreeSet<String>,
        files: usize,
        sample: String,
    }
    let mut groups: HashMap<u64, Acc> = HashMap::new();
    for ((computer, share), files) in per_share {
        if files.is_empty() {
            continue;
        }
        let joined = files.into_iter().collect::<Vec<_>>().join("\n");
        let file_count = joined.bytes().filter(|&b| b == b'\n').count() + 1;
        let fp = fnv1a(&joined);
        let acc = groups.entry(fp).or_insert_with(|| Acc {
            shares: 0,
            hosts: BTreeSet::new(),
            files: file_count,
            sample: share.clone(),
        });
        acc.shares += 1;
        acc.hosts.insert(computer);
    }

    let mut out: Tally = groups
        .into_iter()
        .filter(|(_, a)| a.shares >= 2)
        .map(|(fp, a)| {
            (
                format!(
                    "{} · {} file(s) · {} host(s) [{:08x}]",
                    a.sample,
                    a.files,
                    a.hosts.len(),
                    fp as u32
                ),
                a.shares,
            )
        })
        .collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AccessType, Computer, FileEntry, Finding, SecretFinding, Share, ShareAcl};

    fn share(computer: &str, name: &str) -> Share {
        // Each sample share grants Everyone (allow) so identity rollups have data.
        Share {
            computer: computer.into(),
            name: name.into(),
            path: None,
            remark: None,
            acls: vec![ShareAcl {
                computer: computer.into(),
                share_name: name.into(),
                share_path: None,
                share_remark: None,
                identity: "Everyone".into(),
                permissions: "Read".into(),
                access_type: AccessType::Allow,
                sid: None,
                access_mask: None,
            }],
        }
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // clearer field-by-field for this fixture
    fn summary_and_rollups() {
        let mut r = ScanResults::default();
        r.computers = vec![
            {
                let mut c = Computer::new("A");
                c.reachable_445 = true;
                c
            },
            Computer::new("B"), // not reachable
        ];
        r.shares = vec![
            share("A", "Finance"),
            share("B", "finance"), // same name, different case -> folded together
            share("A", "C$"),      // default share
        ];
        r.findings = vec![
            Finding {
                computer: "A".into(),
                share_name: "Finance".into(),
                share_path: None,
                identity: "Everyone".into(),
                permissions: "Read".into(),
                risk: RiskLevel::ExcessiveRead,
                reason: "r".into(),
            },
            Finding {
                computer: "A".into(),
                share_name: "Finance".into(),
                share_path: None,
                identity: "Everyone".into(),
                permissions: "Write".into(),
                risk: RiskLevel::ExcessiveWrite,
                reason: "w".into(),
            },
        ];
        r.secrets = vec![
            SecretFinding {
                computer: "A".into(),
                share_name: "Finance".into(),
                relative_path: "\\a".into(),
                unc_path: "\\\\A\\Finance\\a".into(),
                kind: "gpp-cpassword".into(),
                username: None,
                secret: Some("p".into()),
                note: None,
                decrypted: true,
            },
            SecretFinding {
                computer: "A".into(),
                share_name: "Finance".into(),
                relative_path: "\\b".into(),
                unc_path: "\\\\A\\Finance\\b".into(),
                kind: "gpp-cpassword".into(),
                username: None,
                secret: Some("enc".into()),
                note: None,
                decrypted: false,
            },
        ];

        let i = compute(&r);
        assert_eq!(i.summary.computers_total, 2);
        assert_eq!(i.summary.computers_reachable, 1);
        assert_eq!(i.summary.shares_total, 3);
        assert_eq!(i.summary.shares_non_default, 2); // C$ excluded
        assert_eq!(i.summary.secrets_total, 2);
        assert_eq!(i.summary.secrets_plaintext, 1);
        assert_eq!(i.summary.findings_excessive_read, 1);
        assert_eq!(i.summary.findings_excessive_write, 1);
        assert_eq!(i.summary.computers_with_findings, 1);

        // "finance" appears twice (case-folded), "c$" once.
        assert_eq!(i.common_share_names[0], ("finance".to_string(), 2));
        assert_eq!(i.secret_kinds[0], ("gpp-cpassword".to_string(), 2));
        // Everyone granted (allow) on all three sample shares.
        assert_eq!(i.top_identities[0], ("everyone".to_string(), 3));
    }

    #[test]
    fn extension_of_handles_paths() {
        assert_eq!(
            super::extension_of("sub\\config.INI").as_deref(),
            Some("ini")
        );
        assert_eq!(super::extension_of("noext"), None);
        assert_eq!(super::extension_of("a/b/c.tar.gz").as_deref(), Some("gz"));
        assert_eq!(super::extension_of("trailingdot.").as_deref(), None);
    }

    #[test]
    fn empty_results_do_not_panic() {
        let i = compute(&ScanResults::default());
        assert_eq!(i.summary, Summary::default());
        assert!(i.common_share_names.is_empty());
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn risk_categories_distinguish_high_risk_kinds() {
        let mk = |risk: RiskLevel, reason: &str| Finding {
            computer: "A".into(),
            share_name: "s".into(),
            share_path: None,
            identity: "Everyone".into(),
            permissions: "x".into(),
            risk,
            reason: reason.into(),
        };
        let mut r = ScanResults::default();
        r.findings = vec![
            mk(RiskLevel::HighRisk, "Recovered credential (netrc) in share readable by broad trustee 'Everyone'"),
            mk(RiskLevel::HighRisk, "Broad trustee 'Everyone' can write share containing executable/script 'x.ps1' (planting/tampering risk)"),
            mk(RiskLevel::HighRisk, "High-risk share name 'C$'"),
            mk(RiskLevel::ExcessiveWrite, "Broad trustee 'Everyone' granted 'Full'"),
            mk(RiskLevel::ExcessiveRead, "Broad trustee 'Everyone' granted 'Read'"),
        ];
        let cats: std::collections::HashMap<String, usize> =
            compute(&r).risk_categories.into_iter().collect();
        assert_eq!(cats.get("Credential exposure"), Some(&1));
        assert_eq!(cats.get("Writable executable/script exposure"), Some(&1));
        assert_eq!(cats.get("High-risk share name"), Some(&1));
        assert_eq!(cats.get("Excessive write"), Some(&1));
        assert_eq!(cats.get("Excessive read"), Some(&1));
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn replicated_exposed_shares_counts_distinct_hosts() {
        let mk = |computer: &str, share: &str| Finding {
            computer: computer.into(),
            share_name: share.into(),
            share_path: None,
            identity: "Everyone".into(),
            permissions: "Read".into(),
            risk: RiskLevel::ExcessiveRead,
            reason: "broad".into(),
        };
        let mut r = ScanResults::default();
        r.findings = vec![
            mk("A", "Backups"),
            mk("B", "backups"), // same name (case-folded), 2nd host -> replicated
            mk("A", "Backups"), // same host repeated -> still one distinct host
            mk("C", "Finance"), // single host -> not replicated
        ];
        let ins = compute(&r);
        // Only "backups" qualifies (2 distinct hosts); "finance" is on one host.
        assert_eq!(
            ins.replicated_exposed_shares,
            vec![("backups".to_string(), 2)]
        );
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn folder_groups_cluster_identical_listings() {
        let file = |computer: &str, share: &str, rel: &str| FileEntry {
            computer: computer.into(),
            share_name: share.into(),
            unc_path: format!("\\\\{computer}\\{share}\\{rel}"),
            relative_path: rel.into(),
            is_dir: false,
            size: 1,
            created: None,
            modified: None,
            accessed: None,
            interesting: false,
            interest_reason: None,
            owner: None,
            group: None,
            ntfs_acls: Vec::new(),
            content: None,
        };
        let mut r = ScanResults::default();
        r.files = vec![
            // Two shares (different names, different hosts) with an identical file listing.
            file("A", "Deploy", "setup.exe"),
            file("A", "Deploy", "readme.txt"),
            file("B", "Install", "SETUP.EXE"), // case-folded -> same fingerprint
            file("B", "Install", "readme.txt"),
            // A third share with different content -> its own (singleton) group.
            file("C", "Docs", "policy.pdf"),
        ];
        let fg = compute(&r).folder_groups;
        // One group of 2 shares (Deploy/Install); the singleton Docs is excluded.
        assert_eq!(fg.len(), 1);
        assert_eq!(fg[0].1, 2);
        assert!(fg[0].0.contains("2 file(s)"));
        assert!(fg[0].0.contains("2 host(s)"));
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn modified_age_histogram_buckets_by_date() {
        let today = chrono::NaiveDate::from_ymd_opt(2024, 6, 13).unwrap();
        let mods = [
            Some("2024-06-10 09:00:00"), // 3 days before ref -> < 7
            Some("2024-05-01 00:00:00"), // ~43 days -> 30–90
            Some("2022-01-01 00:00:00"), // > 365
            None,                        // (unknown)
            Some("garbage"),             // unparseable -> (unknown)
        ];
        let b = age_histogram(mods.iter().copied(), today);
        // Chronological order, empty buckets dropped.
        assert_eq!(
            b,
            vec![
                ("< 7 days".to_string(), 1),
                ("30–90 days".to_string(), 1),
                ("> 365 days".to_string(), 1),
                ("(unknown)".to_string(), 2),
            ]
        );
        // No files -> empty. All-unknown (no parseable date) -> also empty (no signal).
        assert!(age_histogram(std::iter::empty(), today).is_empty());
        assert!(age_histogram([None, Some("nope")].iter().copied(), today).is_empty());
    }

    #[test]
    fn human_bytes_scales_through_units() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1024), "1.0 KB");
        assert_eq!(human_bytes(1536), "1.5 KB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(human_bytes(3 * 1024 * 1024 * 1024), "3.0 GB");
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn data_exposure_counts_only_files_on_flagged_shares() {
        let file = |computer: &str, share: &str, rel: &str, size: u64, is_dir: bool| FileEntry {
            computer: computer.into(),
            share_name: share.into(),
            unc_path: format!("\\\\{computer}\\{share}\\{rel}"),
            relative_path: rel.into(),
            is_dir,
            size,
            created: None,
            modified: None,
            accessed: None,
            interesting: false,
            interest_reason: None,
            owner: None,
            group: None,
            ntfs_acls: Vec::new(),
            content: None,
        };
        let finding = |computer: &str, share: &str| Finding {
            computer: computer.into(),
            share_name: share.into(),
            share_path: None,
            identity: "Everyone".into(),
            permissions: "Read".into(),
            risk: RiskLevel::ExcessiveRead,
            reason: "broad".into(),
        };
        let mut r = ScanResults::default();
        // FS1\Finance is flagged; FS2\Safe is not.
        r.findings = vec![finding("FS1", "Finance")];
        r.files = vec![
            file("FS1", "Finance", "q1.xlsx", 2048, false), // counted
            file("FS1", "Finance", "q2.xlsx", 1024, false), // counted
            file("FS1", "Finance", "sub", 0, true),         // dir -> ignored
            file("FS2", "Safe", "notes.txt", 999, false),   // share not flagged -> ignored
        ];
        let ins = compute(&r);
        // Two files, 3 KiB total, only from the flagged share.
        assert_eq!(ins.summary.files_exposed, 2);
        assert_eq!(ins.summary.bytes_exposed, 3072);
        assert_eq!(ins.data_exposure.len(), 1);
        assert_eq!(ins.data_exposure[0].1, 2); // file count
        assert_eq!(
            ins.data_exposure[0].0,
            "\\\\FS1\\Finance · 3.0 KB".to_string()
        );

        // No findings at all -> nothing exposed.
        let mut empty = ScanResults::default();
        empty.files = vec![file("X", "Y", "a", 10, false)];
        let ie = compute(&empty);
        assert_eq!(ie.summary.files_exposed, 0);
        assert_eq!(ie.summary.bytes_exposed, 0);
        assert!(ie.data_exposure.is_empty());
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn host_exposure_ranks_hosts_by_distinct_flagged_shares() {
        let finding = |computer: &str, share: &str| Finding {
            computer: computer.into(),
            share_name: share.into(),
            share_path: None,
            identity: "Everyone".into(),
            permissions: "Read".into(),
            risk: RiskLevel::ExcessiveRead,
            reason: "broad".into(),
        };
        let mut r = ScanResults::default();
        r.findings = vec![
            finding("FS1", "Finance"),
            finding("FS1", "HR"),
            finding("FS1", "Finance"), // same share repeated -> still one distinct
            finding("FS2", "Public"),
        ];
        let he = compute(&r).host_exposure;
        // FS1 has 2 distinct flagged shares, FS2 has 1 -> FS1 ranks first.
        assert_eq!(he, vec![("FS1".to_string(), 2), ("FS2".to_string(), 1)]);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn share_fingerprints_classify_by_name_and_files() {
        let file = |computer: &str, share: &str, rel: &str| FileEntry {
            computer: computer.into(),
            share_name: share.into(),
            unc_path: format!("\\\\{computer}\\{share}\\{rel}"),
            relative_path: rel.into(),
            is_dir: false,
            size: 1,
            created: None,
            modified: None,
            accessed: None,
            interesting: false,
            interest_reason: None,
            owner: None,
            group: None,
            ntfs_acls: Vec::new(),
            content: None,
        };
        let mut r = ScanResults::default();
        r.shares = vec![
            share("A", "wwwroot"), // web, by name alone
            share("A", "DATA"),    // db, by the .mdf file below
            share("B", "random"),  // unclassifiable -> omitted
        ];
        r.files = vec![
            file("A", "DATA", "accounts.mdf"),
            file("B", "random", "notes.txt"),
        ];
        let fp: std::collections::HashMap<String, usize> =
            compute(&r).share_fingerprints.into_iter().collect();
        assert_eq!(fp.get("Web application"), Some(&1));
        assert_eq!(fp.get("Database store"), Some(&1));
        assert!(!fp.contains_key(crate::fingerprint::UNKNOWN));
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn domain_rollup_populated_on_any_multidomain_run() {
        let mk = |name: &str, domain: Option<&str>| {
            let mut c = Computer::new(name);
            c.domain = domain.map(str::to_string);
            c
        };
        // Two domains, with the same bare host name "FS01" appearing in each.
        let mut r = ScanResults::default();
        r.computers = vec![
            mk("FS01", Some("alpha.local")),
            mk("FS02", Some("alpha.local")),
            mk("FS01", Some("beta.local")),
        ];
        let roll = compute(&r).domain_rollup;
        // alpha.local has 2 computers, beta.local 1 -> sorted by count desc then name asc.
        assert_eq!(
            roll,
            vec![
                ("alpha.local".to_string(), 2),
                ("beta.local".to_string(), 1),
            ]
        );

        // A multi-domain run where only ONE domain yielded tagged computers still shows the
        // breakdown (the scan is multi-domain; some domains just produced no computers).
        let mut one_tagged = ScanResults::default();
        one_tagged.computers = vec![
            mk("FS01", Some("alpha.local")),
            mk("FS02", Some("alpha.local")),
        ];
        assert_eq!(
            compute(&one_tagged).domain_rollup,
            vec![("alpha.local".to_string(), 2)]
        );

        // A single-domain / host-list scan tags every computer None -> rollup stays empty (so the
        // report column is omitted and single-domain output is unchanged).
        let mut untagged = ScanResults::default();
        untagged.computers = vec![mk("FS01", None), mk("FS02", None)];
        assert!(compute(&untagged).domain_rollup.is_empty());
    }
}
