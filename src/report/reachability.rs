//! Share-reachability view (roadmap B2) — pure post-processing over an existing [`ScanResults`].
//!
//! Answers one question for the dashboard: **which identities can reach which sensitive share
//! data, and whether via a direct ACE or via a broad well-known group?** It is deliberately
//! *just* post-processing — no new collection, no AD group-membership expansion, and no
//! attack-pathing. "Reachability" here means an `Allow` ACE on a share judged to hold sensitive
//! data, classified by the breadth of the trustee named *on that ACE*:
//!
//! * a narrow principal (a specific user/group) → [`Via::DirectAce`];
//! * a broad well-known group (Everyone, Authenticated Users, Domain Users, …) → [`Via::BroadGroup`].
//!
//! Group membership is **not** expanded: a broad group is flagged by its name/SID alone (via the
//! single-source-of-truth [`crate::analysis::is_broad_trustee`], which uses only the built-in broad
//! set, not operator-supplied `extra_trustees`).
//!
//! A share counts as *sensitive* if any existing signal says so (same case-insensitive keying on
//! `(computer, share_name)` as `analysis.rs`/`insights.rs`): interesting files, recovered secrets,
//! content-rule hits, or a high-value data-exposure finding. Only sensitive shares emit rows, and
//! excluded shares (SYSVOL, print$, …) never do.
//!
//! Read vs. write on each ACE reuses [`crate::report::bloodhound::rights`] — the one mask-aware
//! classifier (access mask when present, else the permission string). Only `Allow` ACEs produce
//! rows; `Deny` ACEs are **not** modeled here (a deliberate choice mirroring `analysis.rs`: this is
//! an exposure *surface* view, not an effective-permissions resolver).

use crate::analysis;
use crate::model::{AccessType, ScanResults, Share, ShareAcl};
use crate::report::bloodhound;
use std::collections::HashMap;

/// How a trustee reaches a sensitive share: a direct ACE for a specific principal, or membership
/// in a broad well-known group named on the ACE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Via {
    /// The ACE names a narrow/specific principal.
    DirectAce,
    /// The ACE names a broad well-known group (Everyone, Domain Users, …).
    BroadGroup,
}

impl Via {
    /// Human-readable label for the dashboard / CSV.
    pub fn label(self) -> &'static str {
        match self {
            Via::DirectAce => "Direct ACE",
            Via::BroadGroup => "Broad group",
        }
    }

    /// Existing badge CSS class to colour this classification (reuses the dashboard palette).
    pub fn css(self) -> &'static str {
        match self {
            Via::DirectAce => "read",
            Via::BroadGroup => "high",
        }
    }

    /// Stable token (`direct-ace` / `broad-group`) for the CSV and the BloodHound edge `via`.
    pub(crate) fn token(self) -> &'static str {
        match self {
            Via::DirectAce => "direct-ace",
            Via::BroadGroup => "broad-group",
        }
    }
}

/// Why a share is considered sensitive, with the per-signal counts used for the summary cell.
#[derive(Debug, Clone, Default)]
pub struct Sensitivity {
    /// Count of interesting (non-dir) files crawled on the share.
    pub interesting_files: usize,
    /// Count of recovered secrets on the share.
    pub secrets: usize,
    /// Count of content-rule hits on the share.
    pub content_matches: usize,
    /// A high-value data-exposure finding fired on the share.
    pub data_exposure: bool,
    /// Heuristic fingerprint role (for display), when the share classified to a known role.
    pub role: Option<String>,
}

impl Sensitivity {
    /// A share is sensitive if any marker is present. (The fingerprint `role` is informational for
    /// the summary only; it deliberately does not gate sensitivity — we key off the findings to
    /// stay consistent with the analysis stage.)
    pub fn is_sensitive(&self) -> bool {
        self.interesting_files > 0
            || self.secrets > 0
            || self.content_matches > 0
            || self.data_exposure
    }

    /// Compact one-line summary, e.g. `3 interesting · 1 secret · 2 content · Database store`.
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.interesting_files > 0 {
            parts.push(format!("{} interesting", self.interesting_files));
        }
        if self.secrets > 0 {
            parts.push(format!("{} secret", self.secrets));
        }
        if self.content_matches > 0 {
            parts.push(format!("{} content", self.content_matches));
        }
        if self.data_exposure {
            parts.push("high-value exposure".to_string());
        }
        if let Some(role) = &self.role {
            parts.push(role.clone());
        }
        parts.join(" · ")
    }
}

/// One `(computer, share, trustee-with-Allow-ACE)` reachability row, emitted only for sensitive
/// shares.
#[derive(Debug, Clone)]
pub struct Reach {
    pub computer: String,
    pub share_name: String,
    pub share_path: Option<String>,
    pub identity: String,
    pub sid: Option<String>,
    pub permissions: String,
    pub can_read: bool,
    pub can_write: bool,
    pub via: Via,
    pub sensitivity: Sensitivity,
}

/// Computed reachability rows for a scan.
#[derive(Debug, Clone, Default)]
pub struct Reachability {
    pub rows: Vec<Reach>,
}

/// Case-insensitive `(computer, share)` key, matching `analysis.rs`: computer compared exactly,
/// share name ASCII-lowercased (Turkish-locale safe).
fn key(computer: &str, share: &str) -> (String, String) {
    (computer.to_string(), share.to_ascii_lowercase())
}

/// Per-share relative-path index keyed by `(computer, share_lc)`, used to fingerprint a share's
/// role without rescanning `r.files` per share.
type PathIndex = HashMap<(String, String), Vec<String>>;

/// Build both share indexes in a single pass over the scan's files (plus the secrets, content-rule
/// and finding vectors):
/// * the sensitivity table keyed by `(computer, share_lc)` — gating markers only; `role` is filled
///   later per-share (it needs the share's name + file listing);
/// * the per-share relative-path index (`PathIndex`) consumed by [`fingerprint::classify_share`],
///   built once here instead of re-filtering `r.files` for every sensitive share.
fn build_indexes(r: &ScanResults) -> (HashMap<(String, String), Sensitivity>, PathIndex) {
    let mut map: HashMap<(String, String), Sensitivity> = HashMap::new();
    let mut paths: PathIndex = HashMap::new();

    for f in &r.files {
        if f.is_dir {
            continue;
        }
        let k = key(&f.computer, &f.share_name);
        paths
            .entry(k.clone())
            .or_default()
            .push(f.relative_path.clone());
        if f.interesting {
            map.entry(k).or_default().interesting_files += 1;
        }
    }
    for s in &r.secrets {
        map.entry(key(&s.computer, &s.share_name))
            .or_default()
            .secrets += 1;
    }
    for c in &r.content_matches {
        map.entry(key(&c.computer, &c.share_name))
            .or_default()
            .content_matches += 1;
    }
    // The marker `analyze_data_exposure` writes into its finding reason (matched like
    // `insights::finding_category`): a broadly-readable bulk-sensitive share.
    for finding in &r.findings {
        if finding.reason.contains("high-value data exposure") {
            map.entry(key(&finding.computer, &finding.share_name))
                .or_default()
                .data_exposure = true;
        }
    }

    (map, paths)
}

/// Precomputed per-share signals for a scan: the sensitivity table and the per-share path index,
/// both built in one pass over the scan (via [`build_indexes`]). Shared by the reachability view
/// (`compute`) and the BloodHound export (`bloodhound::build`), so the O(n) file/secret/content
/// pass runs once per consumer rather than per share.
pub(crate) struct ShareSignals {
    sens: HashMap<(String, String), Sensitivity>,
    paths: PathIndex,
}

impl ShareSignals {
    /// Build the per-share indexes from a scan.
    pub(crate) fn build(r: &ScanResults) -> Self {
        let (sens, paths) = build_indexes(r);
        Self { sens, paths }
    }

    /// Cloned gating counts for a share (`role` always `None` — it is filled separately by
    /// [`ShareSignals::role`], which needs the share's name + file listing). Defaults to all-zero
    /// when the share has no markers.
    pub(crate) fn markers(&self, share: &Share) -> Sensitivity {
        let mut s = self
            .sens
            .get(&key(&share.computer, &share.name))
            .cloned()
            .unwrap_or_default();
        s.role = None;
        s
    }

    /// Heuristic fingerprint role for a share, or `None` when it classifies to
    /// [`fingerprint::UNKNOWN`]. Kept lazy/separate from [`markers`] so `compute` fingerprints only
    /// sensitive shares. Paths come from the one-pass index, not a per-share rescan of `r.files`.
    pub(crate) fn role(&self, share: &Share) -> Option<String> {
        let paths: Vec<&str> = self
            .paths
            .get(&key(&share.computer, &share.name))
            .map(|v| v.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let role = crate::fingerprint::classify_share(&share.name, &paths);
        (role != crate::fingerprint::UNKNOWN).then(|| role.to_string())
    }

    /// A share is a reachability/sensitivity surface if it is not excluded (SYSVOL, print$, …) and
    /// at least one marker fired.
    pub(crate) fn is_sensitive(share: &Share, s: &Sensitivity) -> bool {
        !analysis::is_excluded_share(&share.name) && s.is_sensitive()
    }
}

/// Classify how an `Allow` ACE's trustee reaches the share: broad well-known group (by name or SID)
/// vs. a specific principal. The single source of truth for both the reachability view and the
/// BloodHound edge `via` property.
pub(crate) fn via_for(acl: &ShareAcl) -> Via {
    if analysis::is_broad_trustee(&acl.identity, acl.sid.as_deref()) {
        Via::BroadGroup
    } else {
        Via::DirectAce
    }
}

/// Build the reachability view from a scan. One row per `(computer, share, Allow-ACE trustee)` on a
/// sensitive, non-excluded share. See the module docs for the model.
pub fn compute(r: &ScanResults) -> Reachability {
    let signals = ShareSignals::build(r);
    let mut rows: Vec<Reach> = Vec::new();

    for share in &r.shares {
        // SYSVOL / print$ / … never appear (even if fingerprinted sensitive); and a share with no
        // markers is skipped — `is_sensitive` folds both checks.
        let mut sensitivity = signals.markers(share);
        if !ShareSignals::is_sensitive(share, &sensitivity) {
            continue;
        }
        // Fingerprint role for the summary cell (display only — does not gate sensitivity), lazily
        // so only sensitive shares are fingerprinted.
        sensitivity.role = signals.role(share);

        for acl in &share.acls {
            // Only Allow ACEs are a reachability surface; Deny is not modeled (see module docs).
            if acl.access_type != AccessType::Allow {
                continue;
            }
            let (can_read, can_write) = bloodhound::rights(acl);
            // An Allow ACE granting neither read nor write (e.g. only READ_CONTROL / WRITE_DAC /
            // WRITE_OWNER / DELETE — surfaced as permission "Custom") is not reach; skip it.
            if !can_read && !can_write {
                continue;
            }
            rows.push(Reach {
                computer: share.computer.clone(),
                share_name: share.name.clone(),
                share_path: share.path.clone(),
                identity: acl.identity.clone(),
                sid: acl.sid.clone(),
                permissions: acl.permissions.clone(),
                can_read,
                can_write,
                via: via_for(acl),
                sensitivity: sensitivity.clone(),
            });
        }
    }

    Reachability {
        rows: dedup_and_sort(rows),
    }
}

/// Fold a trustee's several Allow ACEs on one share into a single most-permissive row: one row per
/// `(computer, share_lc, normalized-identity, via)`, with `can_read`/`can_write` OR-ed (unioned)
/// across those ACEs. The dedup KEY normalizes the identity via [`crate::util::normalize_identity`]
/// (matching the analysis pipeline, so `Everyone`/`EVERYONE` collapse) while the row keeps the
/// first-seen original `identity`/`permissions` for display. Then sort deterministically: broad
/// groups first, then write access, then computer/share/identity.
fn dedup_and_sort(rows: Vec<Reach>) -> Vec<Reach> {
    let mut index: HashMap<(String, String, String, Via), usize> = HashMap::new();
    let mut out: Vec<Reach> = Vec::new();
    for row in rows {
        let k = (
            row.computer.clone(),
            row.share_name.to_ascii_lowercase(),
            crate::util::normalize_identity(&row.identity),
            row.via,
        );
        if let Some(&i) = index.get(&k) {
            // Union capabilities so a Read ACE + a Full-Control ACE fold to one Read+Write row.
            out[i].can_read |= row.can_read;
            out[i].can_write |= row.can_write;
        } else {
            index.insert(k, out.len());
            out.push(row);
        }
    }

    let broad_rank = |v: Via| match v {
        Via::BroadGroup => 0u8,
        Via::DirectAce => 1,
    };
    out.sort_by(|a, b| {
        broad_rank(a.via)
            .cmp(&broad_rank(b.via))
            .then(b.can_write.cmp(&a.can_write)) // write (true) before read-only (false)
            .then(a.computer.cmp(&b.computer))
            .then(a.share_name.cmp(&b.share_name))
            .then(a.identity.cmp(&b.identity))
    });
    out
}

/// CSV `access` token for a row: `read+write` when it grants write, else `read`.
pub(crate) fn access_token(r: &Reach) -> &'static str {
    if r.can_write {
        "read+write"
    } else {
        "read"
    }
}

/// CSV `via` token for a row.
pub(crate) fn via_token(r: &Reach) -> &'static str {
    r.via.token()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AccessType, ContentMatch, FileEntry, Finding, RiskLevel, Share, ShareAcl};

    fn acl(
        identity: &str,
        perms: &str,
        at: AccessType,
        sid: Option<&str>,
        mask: Option<u32>,
    ) -> ShareAcl {
        ShareAcl {
            computer: "FS01".into(),
            share_name: "Data".into(),
            share_path: None,
            share_remark: None,
            identity: identity.into(),
            permissions: perms.into(),
            access_type: at,
            sid: sid.map(|s| s.into()),
            access_mask: mask,
        }
    }

    fn share(name: &str, acls: Vec<ShareAcl>) -> Share {
        Share {
            computer: "FS01".into(),
            name: name.into(),
            path: Some("C:\\Data".into()),
            remark: None,
            acls,
        }
    }

    fn interesting_file(share: &str) -> FileEntry {
        FileEntry {
            computer: "FS01".into(),
            share_name: share.into(),
            unc_path: format!("\\\\FS01\\{share}\\secret.pfx"),
            relative_path: "\\secret.pfx".into(),
            is_dir: false,
            size: 10,
            created: None,
            modified: None,
            accessed: None,
            interesting: true,
            interest_reason: Some("Certificate / key".into()),
            owner: None,
            group: None,
            ntfs_acls: Vec::new(),
            content: None,
        }
    }

    fn secret(share: &str) -> crate::model::SecretFinding {
        crate::model::SecretFinding {
            computer: "FS01".into(),
            share_name: share.into(),
            relative_path: "\\c.xml".into(),
            unc_path: format!("\\\\FS01\\{share}\\c.xml"),
            kind: "gpp-cpassword".into(),
            username: None,
            secret: Some("p".into()),
            note: None,
            decrypted: true,
        }
    }

    fn content(share: &str) -> ContentMatch {
        ContentMatch {
            computer: "FS01".into(),
            share_name: share.into(),
            relative_path: "\\n.txt".into(),
            unc_path: format!("\\\\FS01\\{share}\\n.txt"),
            rule_id: "password-assignment".into(),
            severity: "medium".into(),
            reason: "contains 'password='".into(),
        }
    }

    fn data_exposure_finding(share: &str) -> Finding {
        Finding {
            computer: "FS01".into(),
            share_name: share.into(),
            share_path: None,
            identity: "Everyone".into(),
            permissions: "Read".into(),
            risk: RiskLevel::HighRisk,
            reason: "Broad trustee 'Everyone' can read Backup repository share (high-value data exposure)".into(),
        }
    }

    fn results(shares: Vec<Share>) -> ScanResults {
        ScanResults {
            shares,
            ..Default::default()
        }
    }

    #[test]
    fn broad_vs_direct_classification() {
        let mut r = results(vec![share(
            "Data",
            vec![
                acl("Everyone", "Read", AccessType::Allow, None, None),
                acl("DEMO\\Alice", "Read", AccessType::Allow, None, None),
            ],
        )]);
        r.files.push(interesting_file("Data"));
        let reach = compute(&r);
        assert_eq!(reach.rows.len(), 2);
        assert!(reach
            .rows
            .iter()
            .any(|x| x.identity == "Everyone" && x.via == Via::BroadGroup));
        assert!(reach
            .rows
            .iter()
            .any(|x| x.identity == "DEMO\\Alice" && x.via == Via::DirectAce));
    }

    #[test]
    fn broad_group_by_sid_on_ace() {
        // Trustee name is unresolved but the ACE carries a Domain Users SID → broad.
        let mut r = results(vec![share(
            "Data",
            vec![acl(
                "S-1-5-21-1-2-3-513",
                "Read",
                AccessType::Allow,
                Some("S-1-5-21-1-2-3-513"),
                None,
            )],
        )]);
        r.files.push(interesting_file("Data"));
        let reach = compute(&r);
        assert_eq!(reach.rows.len(), 1);
        assert_eq!(reach.rows[0].via, Via::BroadGroup);
    }

    #[test]
    fn sensitivity_gating() {
        // Broad ACE but no sensitive markers → no rows.
        let r = results(vec![share(
            "Data",
            vec![acl("Everyone", "Read", AccessType::Allow, None, None)],
        )]);
        assert!(compute(&r).rows.is_empty());

        // Each marker independently makes the share appear.
        let mut r_files = r.clone();
        r_files.files.push(interesting_file("Data"));
        assert_eq!(compute(&r_files).rows.len(), 1);

        let mut r_sec = r.clone();
        r_sec.secrets.push(secret("Data"));
        assert_eq!(compute(&r_sec).rows.len(), 1);

        let mut r_cont = r.clone();
        r_cont.content_matches.push(content("Data"));
        assert_eq!(compute(&r_cont).rows.len(), 1);

        let mut r_de = r.clone();
        r_de.findings.push(data_exposure_finding("Data"));
        assert_eq!(compute(&r_de).rows.len(), 1);
        assert!(compute(&r_de).rows[0].sensitivity.data_exposure);
    }

    #[test]
    fn only_allow_aces() {
        let mut r = results(vec![share(
            "Data",
            vec![acl(
                "Everyone",
                "Full Control",
                AccessType::Deny,
                None,
                None,
            )],
        )]);
        r.files.push(interesting_file("Data"));
        assert!(compute(&r).rows.is_empty());
    }

    #[test]
    fn read_vs_write_uses_mask() {
        // Pure backend surfaces a non-standard write mask as "Custom"; classification must come
        // from the mask, so can_write is true even though the permission string says "Custom".
        let write_bit = 0x0000_0002; // FILE_WRITE_DATA
        let mut r = results(vec![share(
            "Data",
            vec![acl(
                "DEMO\\Alice",
                "Custom",
                AccessType::Allow,
                None,
                Some(write_bit),
            )],
        )]);
        r.files.push(interesting_file("Data"));
        let reach = compute(&r);
        assert_eq!(reach.rows.len(), 1);
        assert!(
            reach.rows[0].can_write,
            "write mask bit must yield can_write"
        );
    }

    #[test]
    fn excluded_shares_skipped() {
        // A sensitive SYSVOL must never surface.
        let mut r = results(vec![share(
            "SYSVOL",
            vec![acl("Everyone", "Read", AccessType::Allow, None, None)],
        )]);
        r.files.push(interesting_file("SYSVOL"));
        assert!(compute(&r).rows.is_empty());
    }

    #[test]
    fn deterministic_order_and_empty() {
        // Empty scan → empty.
        assert!(compute(&ScanResults::default()).rows.is_empty());

        // Broad groups precede direct ACEs regardless of input order.
        let mut r = results(vec![share(
            "Data",
            vec![
                acl("DEMO\\Alice", "Read", AccessType::Allow, None, None),
                acl("Everyone", "Read", AccessType::Allow, None, None),
            ],
        )]);
        r.files.push(interesting_file("Data"));
        let reach = compute(&r);
        assert_eq!(reach.rows[0].via, Via::BroadGroup);
        assert_eq!(reach.rows[1].via, Via::DirectAce);
    }

    #[test]
    fn dedup_unions_capabilities_and_is_case_insensitive() {
        // One trustee with a Read ACE and a Full-Control ACE on the same share folds to a single
        // most-permissive Read+Write row; identity case does not split the row ("Everyone" /
        // "EVERYONE" normalize to one key).
        let mut r = results(vec![share(
            "Data",
            vec![
                acl("Everyone", "Read", AccessType::Allow, None, None),
                acl("EVERYONE", "Full Control", AccessType::Allow, None, None),
            ],
        )]);
        r.files.push(interesting_file("Data"));
        let reach = compute(&r);
        assert_eq!(
            reach.rows.len(),
            1,
            "case-folded trustee collapses to one row"
        );
        assert!(reach.rows[0].can_read, "union keeps read");
        assert!(
            reach.rows[0].can_write,
            "union adds write from the Full-Control ACE"
        );
        assert_eq!(
            reach.rows[0].identity, "Everyone",
            "first-seen original identity is displayed"
        );
    }

    #[test]
    fn allow_ace_without_data_access_is_not_reach() {
        // An Allow ACE whose mask carries only a non-data control bit (READ_CONTROL, 0x00020000)
        // grants neither read nor write → it is not reach and must emit no row.
        let read_control = 0x0002_0000;
        let mut r = results(vec![share(
            "Data",
            vec![acl(
                "DEMO\\Alice",
                "Custom",
                AccessType::Allow,
                None,
                Some(read_control),
            )],
        )]);
        r.files.push(interesting_file("Data"));
        assert!(
            compute(&r).rows.is_empty(),
            "control-only Allow ACE is not labeled Read"
        );
    }

    #[test]
    fn summary_lists_markers_and_role() {
        let mut r = results(vec![share(
            "Database",
            vec![acl("Everyone", "Read", AccessType::Allow, None, None)],
        )]);
        r.files.push(interesting_file("Database"));
        r.secrets.push(secret("Database"));
        r.content_matches.push(content("Database"));
        let reach = compute(&r);
        let s = reach.rows[0].sensitivity.summary();
        assert!(s.contains("1 interesting"));
        assert!(s.contains("1 secret"));
        assert!(s.contains("1 content"));
        assert!(s.contains("Database store"), "role in summary: {s}");
    }
}
