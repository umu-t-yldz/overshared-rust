//! Self-contained, interactive HTML dashboard (single file, no external assets).
//!
//! Top bar + summary cards + insight rollups, then a tabbed data explorer (Findings, Shares &
//! ACLs, Interesting files, Secrets) with client-side search and click-to-sort columns. All
//! styling and the small vanilla-JS behaviour are inlined so the report opens anywhere offline.

use crate::insights::{Insights, Tally};
use crate::model::{RiskLevel, ScanResults};
use std::fmt::Write as _;
use std::path::Path;

pub(crate) fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Render one frequency rollup as a labelled bar list (top 8). Empty tallies render nothing.
fn tally_table(title: &str, t: &Tally) -> String {
    if t.is_empty() {
        return String::new();
    }
    let max = t.iter().map(|x| x.1).max().unwrap_or(1).max(1);
    let mut rows = String::new();
    for (label, n) in t.iter().take(8) {
        let pct = ((n * 100) / max).max(3);
        let _ = write!(
            rows,
            "<tr><td class=\"lbl\" title=\"{full}\">{full}</td><td class=\"ct\">{n}</td>\
             <td class=\"barc\"><span class=\"bar\"><i style=\"width:{pct}%\"></i></span></td></tr>",
            full = esc(label),
            n = n,
            pct = pct,
        );
    }
    format!(
        "<div class=\"ins-col\"><h3>{}</h3><table class=\"ins\"><tbody>{}</tbody></table></div>",
        esc(title),
        rows
    )
}

/// Build the whole Insights section (returns empty string if there is nothing to show).
fn render_insights(i: &Insights) -> String {
    let cols = format!(
        "{}{}{}{}{}{}{}{}{}{}{}{}{}{}",
        tally_table("Computers by domain", &i.domain_rollup),
        tally_table("Risk categories", &i.risk_categories),
        tally_table("Hosts by exposed shares", &i.host_exposure),
        tally_table("Data exposed (readable shares)", &i.data_exposure),
        tally_table("Share fingerprints (role)", &i.share_fingerprints),
        tally_table("Replicated exposed shares", &i.replicated_exposed_shares),
        tally_table("Folder groups (same content)", &i.folder_groups),
        tally_table("Files by last-modified age", &i.modified_age_buckets),
        tally_table("Files by created age", &i.created_age_buckets),
        tally_table("Common share names", &i.common_share_names),
        tally_table("Top granted trustees", &i.top_identities),
        tally_table("Interesting file extensions", &i.file_extensions),
        tally_table("Interesting file categories", &i.interesting_categories),
        tally_table("Recovered secret kinds", &i.secret_kinds),
    );
    if cols.is_empty() {
        String::new()
    } else {
        format!("<div class=\"ins-grid\">{cols}</div>")
    }
}

/// ShareGraph-lite: group findings by trustee and show, for each over-exposed identity, the
/// computer\share paths it reaches and the worst risk — the "who can get to what" view. Returns
/// empty if there is nothing worth graphing. `(any)` (high-risk share-name findings) is skipped.
fn render_exposure(findings: &[crate::model::Finding]) -> String {
    use std::collections::BTreeMap;
    let mut by: BTreeMap<&str, Vec<&crate::model::Finding>> = BTreeMap::new();
    for f in findings {
        if f.identity == "(any)" {
            continue;
        }
        by.entry(f.identity.as_str()).or_default().push(f);
    }
    if by.is_empty() {
        return String::new();
    }
    let rank = |r: RiskLevel| match r {
        RiskLevel::HighRisk => (0u8, "high", "High risk"),
        RiskLevel::ExcessiveWrite => (1, "write", "Write"),
        RiskLevel::ExcessiveRead => (2, "read", "Read"),
    };
    // Order trustees by reach (most shares first), then name.
    let mut groups: Vec<(&str, Vec<&crate::model::Finding>)> = by.into_iter().collect();
    groups.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(b.0)));

    let mut items = String::new();
    for (ident, fs) in &groups {
        let worst = fs.iter().map(|f| rank(f.risk).0).min().unwrap_or(2);
        let (_, wcls, wlbl) = match worst {
            0 => (0u8, "high", "High risk"),
            1 => (1, "write", "Write"),
            _ => (2, "read", "Read"),
        };
        let mut lis = String::new();
        for f in fs {
            let (_, cls, _) = rank(f.risk);
            let _ = write!(
                lis,
                "<li><span class=\"badge {}\">{}</span> {}\\{}</li>",
                cls,
                esc(&f.permissions),
                esc(&f.computer),
                esc(&f.share_name),
            );
        }
        let _ = write!(
            items,
            "<details class=\"expo-item\"><summary><span class=\"badge {}\">{}</span> \
             <b>{}</b> &mdash; {} share(s)</summary><ul>{}</ul></details>",
            wcls,
            wlbl,
            esc(ident),
            fs.len(),
            lis,
        );
    }
    format!("<h2>Exposure by trustee</h2><div class=\"expo\">{items}</div>")
}

/// Remediation guidance: prioritised recommended actions derived from the risk-category rollup.
/// Returns empty when there are no findings to remediate.
fn render_remediation(ins: &Insights) -> String {
    let recs = super::remediation::recommendations(ins);
    if recs.is_empty() {
        return String::new();
    }
    let sev_cls = |s: u8| match s {
        0 | 1 => "high",
        2 | 3 => "write",
        _ => "read",
    };
    let mut items = String::new();
    for r in &recs {
        let _ = write!(
            items,
            "<div class=\"rem-item\"><div class=\"rem-head\"><span class=\"badge {}\">{}</span> \
             <b>{}</b></div><p>{}</p></div>",
            sev_cls(r.severity),
            r.count,
            esc(&r.category),
            esc(r.action),
        );
    }
    format!("<h2>Remediation guidance</h2><div class=\"rem\">{items}</div>")
}

/// Render the reachability `<tbody>` rows (M-v2.4): one row per `(computer, share, Allow-ACE
/// trustee)` on a sensitive share. Columns: Computer · Share · Identity · Access · Via · Sensitive
/// data. Reuses the existing badge classes; the generic `smTab`/`smFilter`/sort JS handles the tab.
fn render_reachability(reach: &super::reachability::Reachability) -> String {
    let mut rows = String::new();
    for row in &reach.rows {
        let (access_badge, access_lbl) = if row.can_write {
            ("write", "Read+Write")
        } else {
            ("read", "Read")
        };
        let _ = write!(
            rows,
            "<tr><td>{}</td><td>{}</td><td>{}</td>\
             <td><span class=\"badge {}\">{}</span></td>\
             <td><span class=\"badge {}\">{}</span></td><td>{}</td></tr>",
            esc(&row.computer),
            esc(&row.share_name),
            esc(&row.identity),
            access_badge,
            access_lbl,
            row.via.css(),
            esc(row.via.label()),
            esc(&row.sensitivity.summary()),
        );
    }
    rows
}

/// Render the Scan Diff tab (roadmap C1 dashboard surface): the share-exposure drift between the
/// `--diff` baseline and the current scan, as one change-log table. Returns `(tab-button,
/// tab-panel)`; `None` (no baseline supplied) yields two empty strings so the report is
/// byte-for-byte unchanged when no diff was requested. The panel is structurally incapable of
/// leaking a secret VALUE: [`crate::diff::SecretRef`] carries only location + kind, and this
/// renderer never touches `r.secrets`.
fn render_scan_diff(diff: Option<&crate::diff::ScanDiff>) -> (String, String) {
    let Some(d) = diff else {
        return (String::new(), String::new());
    };

    let total = d.added_hosts.len()
        + d.removed_hosts.len()
        + d.added_shares.len()
        + d.removed_shares.len()
        + d.added_acls.len()
        + d.removed_acls.len()
        + d.added_findings.len()
        + d.removed_findings.len()
        + d.added_secrets.len()
        + d.removed_secrets.len();

    // The button carries its own leading "\n    " so a `Some` renders as a clean new tab button and
    // a `None` (empty string) adds nothing where it is injected.
    let btn = format!(
        "\n    <button class=\"tabbtn\" id=\"btn-diff\" onclick=\"smTab('diff')\">Scan Diff ({total})</button>"
    );

    // One change-log <tr>. A tiny struct (not a long argument list) keeps clippy::too_many_arguments
    // quiet. `computer`/`share`/`subject` are raw text escaped here; `detail` is caller-built inner
    // HTML (already escaped, may carry a fixed badge). Badge class literals are chosen by match and
    // never interpolate data into an attribute.
    struct Row<'a> {
        added: bool,
        category: &'a str,
        computer: &'a str,
        share: &'a str,
        subject: &'a str,
        subject_mono: bool,
        detail: &'a str,
    }
    fn render_row(out: &mut String, r: &Row) {
        let change = if r.added {
            "<span class=\"badge write\">added</span>"
        } else {
            "<span class=\"badge plain\">removed</span>"
        };
        let subject_cls = if r.subject_mono {
            " class=\"mono\""
        } else {
            ""
        };
        let _ = write!(
            out,
            "<tr><td>{change}</td><td>{cat}</td><td>{computer}</td><td>{share}</td>\
             <td{subject_cls}>{subject}</td><td>{detail}</td></tr>",
            change = change,
            cat = esc(r.category),
            computer = esc(r.computer),
            share = esc(r.share),
            subject_cls = subject_cls,
            subject = esc(r.subject),
            detail = r.detail,
        );
    }
    // Findings order most-severe-first; this rank matches the Findings tab's own ordering.
    fn finding_rank(risk: &str) -> u8 {
        match risk {
            "High Risk" => 0,
            "Excessive Write" => 1,
            "Excessive Read" => 2,
            _ => 3,
        }
    }
    fn finding_badge(risk: &str) -> &'static str {
        match risk {
            "High Risk" => "high",
            "Excessive Write" => "write",
            "Excessive Read" => "read",
            _ => "enc",
        }
    }

    let mut rows = String::new();
    for h in &d.added_hosts {
        render_row(
            &mut rows,
            &Row {
                added: true,
                category: "Host",
                computer: h,
                share: "",
                subject: "",
                subject_mono: false,
                detail: "",
            },
        );
    }
    for h in &d.removed_hosts {
        render_row(
            &mut rows,
            &Row {
                added: false,
                category: "Host",
                computer: h,
                share: "",
                subject: "",
                subject_mono: false,
                detail: "",
            },
        );
    }
    for s in &d.added_shares {
        render_row(
            &mut rows,
            &Row {
                added: true,
                category: "Share",
                computer: &s.computer,
                share: &s.share,
                subject: "",
                subject_mono: false,
                detail: "",
            },
        );
    }
    for s in &d.removed_shares {
        render_row(
            &mut rows,
            &Row {
                added: false,
                category: "Share",
                computer: &s.computer,
                share: &s.share,
                subject: "",
                subject_mono: false,
                detail: "",
            },
        );
    }
    let acl_detail = |a: &crate::diff::AclRef| {
        let cls = if a.access == "Deny" { "enc" } else { "plain" };
        format!(
            "{} <span class=\"badge {}\">{}</span>",
            esc(&a.permissions),
            cls,
            esc(&a.access)
        )
    };
    for a in &d.added_acls {
        let detail = acl_detail(a);
        render_row(
            &mut rows,
            &Row {
                added: true,
                category: "ACE",
                computer: &a.computer,
                share: &a.share,
                subject: &a.identity,
                subject_mono: false,
                detail: &detail,
            },
        );
    }
    for a in &d.removed_acls {
        let detail = acl_detail(a);
        render_row(
            &mut rows,
            &Row {
                added: false,
                category: "ACE",
                computer: &a.computer,
                share: &a.share,
                subject: &a.identity,
                subject_mono: false,
                detail: &detail,
            },
        );
    }
    let finding_detail = |f: &crate::diff::FindingRef| {
        format!(
            "<span class=\"badge {}\">{}</span> {}",
            finding_badge(&f.risk),
            esc(&f.risk),
            esc(&f.reason)
        )
    };
    let mut added_findings: Vec<&crate::diff::FindingRef> = d.added_findings.iter().collect();
    added_findings.sort_by_key(|f| finding_rank(&f.risk));
    for f in added_findings {
        let detail = finding_detail(f);
        render_row(
            &mut rows,
            &Row {
                added: true,
                category: "Finding",
                computer: &f.computer,
                share: &f.share,
                subject: &f.identity,
                subject_mono: false,
                detail: &detail,
            },
        );
    }
    let mut removed_findings: Vec<&crate::diff::FindingRef> = d.removed_findings.iter().collect();
    removed_findings.sort_by_key(|f| finding_rank(&f.risk));
    for f in removed_findings {
        let detail = finding_detail(f);
        render_row(
            &mut rows,
            &Row {
                added: false,
                category: "Finding",
                computer: &f.computer,
                share: &f.share,
                subject: &f.identity,
                subject_mono: false,
                detail: &detail,
            },
        );
    }
    for s in &d.added_secrets {
        let detail = esc(&s.kind);
        render_row(
            &mut rows,
            &Row {
                added: true,
                category: "Secret",
                computer: &s.computer,
                share: &s.share,
                subject: &s.path,
                subject_mono: true,
                detail: &detail,
            },
        );
    }
    for s in &d.removed_secrets {
        let detail = esc(&s.kind);
        render_row(
            &mut rows,
            &Row {
                added: false,
                category: "Secret",
                computer: &s.computer,
                share: &s.share,
                subject: &s.path,
                subject_mono: true,
                detail: &detail,
            },
        );
    }

    let counts = format!(
        "Hosts <span class=\"badge write\">+{}</span> <span class=\"badge plain\">-{}</span> \
         &middot; Shares <span class=\"badge write\">+{}</span> <span class=\"badge plain\">-{}</span> \
         &middot; ACEs <span class=\"badge write\">+{}</span> <span class=\"badge plain\">-{}</span> \
         &middot; Findings <span class=\"badge write\">+{}</span> <span class=\"badge plain\">-{}</span> \
         &middot; Secrets <span class=\"badge write\">+{}</span> <span class=\"badge plain\">-{}</span>",
        d.added_hosts.len(),
        d.removed_hosts.len(),
        d.added_shares.len(),
        d.removed_shares.len(),
        d.added_acls.len(),
        d.removed_acls.len(),
        d.added_findings.len(),
        d.removed_findings.len(),
        d.added_secrets.len(),
        d.removed_secrets.len(),
    );

    let body = body_or_empty(rows, 6);
    // Leading "\n\n  " mirrors the blank-line + two-space indent between tab panels, so a `Some`
    // renders exactly like a hand-written panel and a `None` (empty string) changes nothing.
    let panel = format!(
        "\n\n  <div class=\"tabsec\" id=\"tab-diff\">\n    \
         <p class=\"ghint\">Baseline finished {bf} &rarr; current finished {cf}. A permission change appears as a removed + added ACE pair.</p>\n    \
         <p class=\"ghint\">{counts}</p>\n    \
         <input class=\"search\" id=\"f-diff\" onkeyup=\"smFilter('diff')\" placeholder=\"Filter scan diff...\">\n    \
         <table class=\"data\"><thead><tr><th>Change</th><th>Category</th><th>Computer</th><th>Share</th><th>Subject</th><th>Detail</th></tr></thead>\n    <tbody>{body}</tbody></table>\n  </div>",
        bf = esc(&d.baseline_finished),
        cf = esc(&d.current_finished),
        counts = counts,
        body = body,
    );

    (btn, panel)
}

/// Render the File ACLs tab (`--file-acls`): per-object NTFS DACLs across the crawled files, as one
/// table mirroring the Shares & ACLs tab's allow/deny badge styling. Returns `(tab-button,
/// tab-panel)`; when no file carries NTFS ACEs it yields two empty strings so the report is
/// byte-for-byte unchanged on a default (no `--file-acls`) run. The leading whitespace in each
/// string matches the hand-written tab markup so a populated tab slots in cleanly.
fn render_file_acls(files: &[crate::model::FileEntry]) -> (String, String) {
    let n: usize = files.iter().map(|f| f.ntfs_acls.len()).sum();
    if n == 0 {
        return (String::new(), String::new());
    }
    let mut rows = String::new();
    for f in files {
        for a in &f.ntfs_acls {
            let cls = if a.access_type == crate::model::AccessType::Deny {
                "enc"
            } else {
                "plain"
            };
            let _ = write!(
                rows,
                "<tr><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td><span class=\"badge {}\">{}</span></td></tr>",
                esc(&f.computer),
                esc(&f.share_name),
                esc(&f.relative_path),
                esc(&a.identity),
                esc(&a.permissions),
                cls,
                a.access_type,
            );
        }
    }
    let btn = format!(
        "\n    <button class=\"tabbtn\" id=\"btn-fileacls\" onclick=\"smTab('fileacls')\">File ACLs ({n})</button>"
    );
    let body = body_or_empty(rows, 6);
    let panel = format!(
        "\n\n  <div class=\"tabsec\" id=\"tab-fileacls\">\n    \
         <input class=\"search\" id=\"f-fileacls\" onkeyup=\"smFilter('fileacls')\" placeholder=\"Filter file ACLs...\">\n    \
         <table class=\"data\"><thead><tr><th>Computer</th><th>Share</th><th>Path</th><th>Identity</th><th>Permissions</th><th>Access</th></tr></thead>\n    <tbody>{body}</tbody></table>\n  </div>",
        body = body,
    );
    (btn, panel)
}

/// Render the Share Profiles tab (share profiler, layer A): the deterministic per-share purpose +
/// sensitivity profiles, as one table. Returns `(tab-button, tab-panel)`; empty input yields two
/// empty strings so the report is byte-for-byte unchanged when a scan produced no profiles (mirrors
/// [`render_file_acls`] / [`render_scan_diff`]). Rows are sorted by sensitivity descending, then
/// computer, then share — `r.share_profiles` itself stays in `r.shares` order for diff-friendly
/// CSV/JSON. The sensitivity cell leads with the numeric score so the existing `parseFloat` column
/// sort works, and reuses existing badge classes so no CSS is added. `esc()` wraps every dynamic
/// string.
/// Render the Share Profiles tab (button + panel).
///
/// BYTE-STABILITY INVARIANT: when every profile has `enrichment == None` (the always-on
/// deterministic base, i.e. the default build), the emitted markup is byte-identical to before the
/// opt-in LLM backend landed. The optional enrichment is shown by APPENDING into the existing "Why"
/// cell ONLY when `p.enrichment.is_some()` — no new column is added, so the header/colspan never
/// change unconditionally.
fn render_share_profiles(profiles: &[crate::model::ShareProfile]) -> (String, String) {
    let n = profiles.len();
    if n == 0 {
        return (String::new(), String::new());
    }
    // Map a band to an existing badge class (no new CSS).
    let band_badge = |band: &str| match band {
        "critical" => "high",
        "high" => "write",
        "medium" => "read",
        "low" => "enc",
        _ => "plain", // minimal (and any unknown)
    };
    let mut sorted: Vec<&crate::model::ShareProfile> = profiles.iter().collect();
    sorted.sort_by(|a, b| {
        b.sensitivity
            .cmp(&a.sensitivity)
            .then(a.computer.cmp(&b.computer))
            .then(a.share_name.cmp(&b.share_name))
    });
    let mut rows = String::new();
    for p in sorted {
        let purpose = if let Some(sec) = &p.secondary_purpose {
            // Render the secondary with its human label (not the raw kebab token); CSV/JSON keep
            // the token.
            format!(
                "{} (+{})",
                esc(&p.purpose_label),
                esc(crate::share_profile::purpose_label(sec))
            )
        } else {
            esc(&p.purpose_label)
        };
        // Base "Why" is the deterministic rationale. When (and only when) an opt-in enricher
        // attached labels/a note, append them into this same cell — no extra column, so the default
        // (enrichment == None) markup is byte-identical to before. Reuses the existing `badge enc`
        // CSS class (no new styling).
        let mut why = esc(&p.rationale.join("; "));
        if let Some(enr) = &p.enrichment {
            why.push_str("<br><span class=\"badge enc\">llm</span> ");
            why.push_str(&esc(&enr.labels.join(", ")));
            if let Some(note) = &enr.note {
                why.push_str(" &mdash; ");
                why.push_str(&esc(note));
            }
        }
        let _ = write!(
            rows,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
             <td><span class=\"badge {}\">{}</span> {}</td><td>{}</td><td>{}</td></tr>",
            esc(&p.computer),
            esc(&p.share_name),
            purpose,
            p.confidence,
            band_badge(&p.band),
            p.sensitivity,
            esc(&p.band),
            p.exposure_score,
            why,
        );
    }
    let btn = format!(
        "\n    <button class=\"tabbtn\" id=\"btn-profiles\" onclick=\"smTab('profiles')\">Share Profiles ({n})</button>"
    );
    let body = body_or_empty(rows, 7);
    let panel = format!(
        "\n\n  <div class=\"tabsec\" id=\"tab-profiles\">\n    \
         <input class=\"search\" id=\"f-profiles\" onkeyup=\"smFilter('profiles')\" placeholder=\"Filter share profiles...\">\n    \
         <table class=\"data\"><thead><tr><th>Computer</th><th>Share</th><th>Purpose</th><th>Confidence</th><th>Sensitivity</th><th>Exposure</th><th>Why</th></tr></thead>\n    <tbody>{body}</tbody></table>\n  </div>",
        body = body,
    );
    (btn, panel)
}

/// A `<tbody>` row set, or a centered empty-state row spanning `cols` columns.
fn body_or_empty(rows: String, cols: usize) -> String {
    if rows.is_empty() {
        format!("<tr><td colspan=\"{cols}\" class=\"empty\">Nothing to show</td></tr>")
    } else {
        rows
    }
}

/// Render the share-exposure posture banner (score + grade + top drivers) for the top of the
/// report. See [`crate::posture`].
fn render_posture(ps: &crate::posture::PostureScore, ins: &Insights) -> String {
    let head = esc(&crate::posture::headline(ps, ins));
    let drivers = if ps.drivers.is_empty() {
        "No excessive-exposure findings.".to_string()
    } else {
        ps.drivers
            .iter()
            .map(|d| format!("{} (+{})", esc(&d.category), d.points))
            .collect::<Vec<_>>()
            .join(" &middot; ")
    };
    format!(
        "<div class=\"posture\"><div class=\"grade grade-{g}\">{g}</div>\
         <div class=\"pbody\">\
         <div class=\"pscore\">Share-exposure score: {score}/100 &middot; Grade {g}</div>\
         <div class=\"phead\">{head}</div>\
         <div class=\"pdrivers\">{drivers}</div></div></div>",
        g = ps.grade,
        score = ps.score,
    )
}

pub fn write_report(
    path: &Path,
    r: &ScanResults,
    ins: &Insights,
    diff: Option<&crate::diff::ScanDiff>,
) -> anyhow::Result<()> {
    let s = &ins.summary;

    // --- Findings table (most severe first: High > Write > Read) ---
    let severity_rank = |risk: RiskLevel| match risk {
        RiskLevel::HighRisk => 0,
        RiskLevel::ExcessiveWrite => 1,
        RiskLevel::ExcessiveRead => 2,
    };
    let mut sorted_findings: Vec<&_> = r.findings.iter().collect();
    sorted_findings.sort_by_key(|f| severity_rank(f.risk));
    let mut findings_rows = String::new();
    for f in sorted_findings {
        let badge = match f.risk {
            RiskLevel::ExcessiveRead => "read",
            RiskLevel::ExcessiveWrite => "write",
            RiskLevel::HighRisk => "high",
        };
        let _ = write!(
            findings_rows,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><span class=\"badge {}\">{}</span></td><td>{}</td></tr>",
            esc(&f.computer), esc(&f.share_name), esc(&f.identity), esc(&f.permissions),
            badge, esc(&f.risk.to_string()), esc(&f.reason),
        );
    }

    // --- Shares & ACLs table (one row per ACE; shares with no ACE still listed) ---
    let mut acl_rows = String::new();
    for share in &r.shares {
        let path_s = share.path.as_deref().unwrap_or("");
        let remark = share.remark.as_deref().unwrap_or("");
        if share.acls.is_empty() {
            let _ =
                write!(
                acl_rows,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td></td><td></td><td></td></tr>",
                esc(&share.computer), esc(&share.name), esc(path_s), esc(remark),
            );
            continue;
        }
        for a in &share.acls {
            let acls_cls = if a.access_type == crate::model::AccessType::Deny {
                "enc"
            } else {
                "plain"
            };
            let _ = write!(
                acl_rows,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><span class=\"badge {}\">{}</span></td></tr>",
                esc(&a.computer), esc(&a.share_name), esc(path_s), esc(remark),
                esc(&a.identity), esc(&a.permissions), acls_cls, a.access_type,
            );
        }
    }

    // --- Interesting files table (owner/group columns appear only on a --file-acls run, so the
    // default report stays byte-for-byte identical). Gated on ALL files (not just interesting ones)
    // to match csvout::has_ntfs_owner_group, so the HTML interesting table and interesting-files.csv
    // always agree on whether the Owner/Group columns appear. ---
    let show_file_owner = r
        .files
        .iter()
        .any(|f| f.owner.is_some() || f.group.is_some());
    let files_extra_th = if show_file_owner {
        "<th>Owner</th><th>Group</th>"
    } else {
        ""
    };
    let mut file_rows = String::new();
    for f in r.files.iter().filter(|f| f.interesting) {
        if show_file_owner {
            let _ = write!(
                file_rows,
                "<tr><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&f.computer),
                esc(&f.share_name),
                esc(&f.unc_path),
                f.size,
                esc(f.interest_reason.as_deref().unwrap_or("")),
                esc(f.owner.as_deref().unwrap_or("")),
                esc(f.group.as_deref().unwrap_or("")),
            );
        } else {
            let _ = write!(
                file_rows,
                "<tr><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td></tr>",
                esc(&f.computer),
                esc(&f.share_name),
                esc(&f.unc_path),
                f.size,
                esc(f.interest_reason.as_deref().unwrap_or("")),
            );
        }
    }

    // --- Computers table ---
    let mut computer_rows = String::new();
    for c in &r.computers {
        let online = if c.reachable_445 { "yes" } else { "no" };
        let cls = if c.reachable_445 { "plain" } else { "enc" };
        let _ = write!(
            computer_rows,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td><span class=\"badge {}\">{}</span></td></tr>",
            esc(&c.name),
            esc(c.dns_hostname.as_deref().unwrap_or("")),
            esc(c.operating_system.as_deref().unwrap_or("")),
            cls,
            online,
        );
    }

    // --- Secrets table ---
    let mut secret_rows = String::new();
    for sec in &r.secrets {
        let (cls, status) = if sec.decrypted {
            ("plain", "plaintext")
        } else {
            ("enc", "encoded")
        };
        let _ = write!(
            secret_rows,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td><span class=\"badge {}\">{}</span></td></tr>",
            esc(&sec.computer), esc(&sec.share_name), esc(&sec.relative_path), esc(&sec.kind),
            esc(sec.username.as_deref().unwrap_or("")), esc(sec.secret.as_deref().unwrap_or("")),
            cls, status,
        );
    }

    // --- Content-rule matches table ---
    let mut content_rows = String::new();
    for m in &r.content_matches {
        let badge = match m.severity.as_str() {
            "high" => "sev-high",
            "medium" => "sev-medium",
            "low" => "sev-low",
            _ => "sev-info",
        };
        let _ = write!(
            content_rows,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><span class=\"badge {}\">{}</span></td><td>{}</td></tr>",
            esc(&m.computer), esc(&m.share_name), esc(&m.relative_path), esc(&m.rule_id),
            badge, esc(&m.severity), esc(&m.reason),
        );
    }

    let findings_rows = body_or_empty(findings_rows, 6);
    let acl_rows = body_or_empty(acl_rows, 7);
    let file_rows = body_or_empty(file_rows, if show_file_owner { 7 } else { 5 });
    let secret_rows = body_or_empty(secret_rows, 7);
    let content_rows = body_or_empty(content_rows, 6);
    let n_content = r.content_matches.len();
    // File ACLs tab (--file-acls): empty strings when no per-object ACLs were collected, so the
    // report is byte-for-byte unchanged on a default run (mirrors the Scan Diff tab's pattern).
    let (fileacls_btn, fileacls_panel) = render_file_acls(&r.files);
    // Share Profiles tab (share profiler, layer A): empty strings when the scan produced no
    // profiles, so the report is byte-for-byte unchanged in that case (mirrors the File ACLs tab).
    let (profiles_btn, profiles_panel) = render_share_profiles(&r.share_profiles);
    // --- Reachability table (M-v2.4): who reaches sensitive shares, direct ACE vs broad group ---
    let reach = super::reachability::compute(r);
    let n_reach = reach.rows.len();
    let reach_rows = body_or_empty(render_reachability(&reach), 6);
    let computer_rows = body_or_empty(computer_rows, 4);
    let posture_block = render_posture(&crate::posture::score(ins), ins);
    let insights_block = render_insights(ins);
    let exposure_block = render_exposure(&r.findings);
    let remediation_block = render_remediation(ins);
    let graph_block = super::graph::render_sharegraph(&r.findings);
    let domain = esc(r.domain.as_deref().unwrap_or("(host list)"));
    // Scan Diff tab (roadmap C1 surface): empty strings when no `--diff` baseline was supplied, so
    // the generated HTML is byte-for-byte unchanged in that case.
    let (diff_btn, diff_panel) = render_scan_diff(diff);

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>overShared Report</title>
<style>
  body {{ margin:0; font-family:"Segoe UI",Lucida,Grande,sans-serif; color:#333; background:#f4f6f8; }}
  .topbar {{ background:#07142A; height:50px; display:flex; align-items:center; padding:0 18px; color:#fff; }}
  .topbar .mark {{ font-weight:700; font-size:16px; letter-spacing:1px; }}
  .topbar .mark .accent {{ color:#F56A00; }}
  .topbar .domain {{ margin-left:16px; font-size:12px; color:#9fb0c0; }}
  .wrap {{ max-width:1180px; margin:24px auto; padding:0 18px; }}
  .cards {{ display:flex; gap:14px; flex-wrap:wrap; margin-bottom:22px; }}
  .card {{ background:#fff; border:1px solid #e2e6ea; border-radius:8px; padding:16px 20px; min-width:120px; flex:1; }}
  .card .n {{ font-size:28px; font-weight:700; }}
  .card .l {{ font-size:12px; color:#777; text-transform:uppercase; letter-spacing:.5px; }}
  .card.high .n {{ color:#CE112D; }}
  .card.write .n {{ color:#E8640C; }}
  .card.read .n {{ color:#C9A227; }}
  .card.secrets .n {{ color:#2E7D32; }}
  .posture {{ display:flex; align-items:center; gap:20px; background:#fff; border:1px solid #e2e6ea; border-radius:8px; padding:16px 22px; margin-bottom:22px; border-left:6px solid #F56A00; }}
  .posture .grade {{ font-size:38px; font-weight:800; width:62px; height:62px; display:flex; align-items:center; justify-content:center; border-radius:10px; color:#fff; flex:0 0 auto; }}
  .posture .pbody {{ flex:1; }}
  .posture .pscore {{ font-size:15px; font-weight:700; color:#07142A; }}
  .posture .phead {{ font-size:13px; color:#444; margin:4px 0 6px; }}
  .posture .pdrivers {{ font-size:12px; color:#666; }}
  .grade-A {{ background:#2E7D32; }}
  .grade-B {{ background:#6AA84F; }}
  .grade-C {{ background:#C9A227; }}
  .grade-D {{ background:#E8640C; }}
  .grade-F {{ background:#CE112D; }}
  h2 {{ color:#07142A; font-size:16px; margin:4px 0 10px; }}
  .ins-grid {{ display:flex; gap:14px; flex-wrap:wrap; margin-bottom:8px; }}
  .ins-col {{ background:#fff; border:1px solid #e2e6ea; border-radius:8px; padding:12px 16px; flex:1; min-width:260px; }}
  .ins-col h3 {{ margin:0 0 6px; font-size:13px; color:#07142A; }}
  table.ins {{ border:0; width:100%; }}
  table.ins td {{ border:0; padding:4px 6px; font-size:12px; vertical-align:middle; }}
  table.ins td.ct {{ text-align:right; color:#555; width:34px; }}
  table.ins td.lbl {{ max-width:150px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }}
  .bar {{ display:block; background:#eef1f3; border-radius:6px; height:8px; width:90px; }}
  .bar > i {{ display:block; background:#F56A00; height:8px; border-radius:6px; min-width:3px; }}
  .tabs {{ display:flex; gap:4px; margin:20px 0 0; border-bottom:2px solid #07142A; flex-wrap:wrap; }}
  .tabbtn {{ background:#e2e6ea; border:0; padding:8px 16px; cursor:pointer; font-size:13px; border-radius:6px 6px 0 0; color:#333; }}
  .tabbtn.active {{ background:#07142A; color:#fff; }}
  .tabsec {{ display:none; margin-top:14px; }}
  .tabsec.active {{ display:block; }}
  .search {{ margin:0 0 10px; padding:7px 10px; width:280px; border:1px solid #cfd6dc; border-radius:6px; font-size:13px; }}
  table.data {{ width:100%; border-collapse:collapse; background:#fff; border:1px solid #e2e6ea; border-radius:8px; overflow:hidden; }}
  table.data th, table.data td {{ text-align:left; padding:9px 12px; font-size:13px; border-bottom:1px solid #eef1f3; }}
  table.data th {{ background:#07142A; color:#fff; font-weight:600; cursor:pointer; user-select:none; white-space:nowrap; }}
  table.data th:hover {{ background:#0c2143; }}
  td.empty {{ text-align:center; color:#888; }}
  .badge {{ padding:2px 8px; border-radius:10px; color:#fff; font-size:11px; }}
  .badge.high {{ background:#CE112D; }}
  .badge.write {{ background:#E8640C; }}
  .badge.read {{ background:#C9A227; }}
  .badge.plain {{ background:#2E7D32; }}
  .badge.enc {{ background:#6B7280; }}
  .badge.sev-high {{ background:#CE112D; }}
  .badge.sev-medium {{ background:#E8640C; }}
  .badge.sev-low {{ background:#C9A227; }}
  .badge.sev-info {{ background:#6B7280; }}
  td.mono {{ font-family:Consolas,"Courier New",monospace; font-size:12px; word-break:break-all; }}
  .expo {{ display:flex; flex-direction:column; gap:6px; margin-bottom:8px; }}
  .expo-item {{ background:#fff; border:1px solid #e2e6ea; border-radius:8px; padding:8px 14px; }}
  .expo-item summary {{ cursor:pointer; font-size:13px; color:#07142A; }}
  .expo-item ul {{ margin:8px 0 2px; padding-left:18px; }}
  .expo-item li {{ font-size:12px; color:#444; padding:2px 0; list-style:none; }}
  .expo-item li .badge {{ margin-right:6px; }}
  .rem {{ display:flex; flex-direction:column; gap:8px; margin-bottom:10px; }}
  .rem-item {{ background:#fff; border:1px solid #e2e6ea; border-left:4px solid #F56A00; border-radius:8px; padding:10px 14px; }}
  .rem-head {{ font-size:13px; color:#07142A; }}
  .rem-head .badge {{ margin-right:8px; }}
  .rem-item p {{ margin:6px 0 0; font-size:12px; color:#444; line-height:1.5; }}
  .graph-wrap {{ background:#fff; border:1px solid #e2e6ea; border-radius:8px; padding:10px; margin-bottom:6px; overflow-x:auto; }}
  svg.sharegraph {{ width:100%; height:auto; display:block; }}
  svg.sharegraph text.gl {{ font-family:"Segoe UI",sans-serif; font-size:9px; fill:#45505c; }}
  svg.sharegraph .gn:hover text.gl {{ fill:#07142A; font-weight:700; }}
  svg.sharegraph .gn:hover circle {{ stroke:#07142A; }}
  .glegend {{ display:flex; gap:14px; flex-wrap:wrap; padding:8px 4px 2px; font-size:12px; color:#555; }}
  .glegend span {{ display:flex; align-items:center; gap:5px; }}
  .glegend i {{ display:inline-block; width:11px; height:11px; border-radius:50%; }}
  .ghint {{ color:#8a97a3; font-size:12px; margin:0 0 14px; }}
  footer {{ max-width:1180px; margin:20px auto; padding:0 18px; color:#9aa5ad; font-size:12px; }}
</style>
</head>
<body>
<div class="topbar">
  <span class="mark">over<span class="accent">Shared</span></span>
  <span class="domain">{domain}</span>
</div>
<div class="wrap">
  {posture_block}

  <div class="cards">
    <div class="card"><div class="n">{c_total}</div><div class="l">Computers</div></div>
    <div class="card"><div class="n">{c_reach}</div><div class="l">445 Open</div></div>
    <div class="card"><div class="n">{sh_total}</div><div class="l">Shares</div></div>
    <div class="card"><div class="n">{sh_nd}</div><div class="l">Non-default</div></div>
    <div class="card"><div class="n">{n_int}</div><div class="l">Interesting Files</div></div>
    <div class="card secrets"><div class="n">{n_sec}</div><div class="l">Secrets ({n_sec_pl} plain)</div></div>
    <div class="card read"><div class="n">{n_read}</div><div class="l">Excessive Read</div></div>
    <div class="card write"><div class="n">{n_write}</div><div class="l">Excessive Write</div></div>
    <div class="card high"><div class="n">{n_high}</div><div class="l">High Risk</div></div>
    <div class="card"><div class="n">{data_exposed_h}</div><div class="l">Data Exposed ({n_exposed} files)</div></div>
  </div>

  {insights_block}

  {graph_block}

  {exposure_block}

  {remediation_block}

  <div class="tabs">
    <button class="tabbtn active" id="btn-findings" onclick="smTab('findings')">Findings ({n_find})</button>
    <button class="tabbtn" id="btn-acls" onclick="smTab('acls')">Shares &amp; ACLs</button>
    <button class="tabbtn" id="btn-files" onclick="smTab('files')">Interesting Files ({n_int})</button>
    <button class="tabbtn" id="btn-secrets" onclick="smTab('secrets')">Secrets ({n_sec})</button>
    <button class="tabbtn" id="btn-content" onclick="smTab('content')">Content Rules ({n_content})</button>
    <button class="tabbtn" id="btn-reach" onclick="smTab('reach')">Reachability ({n_reach})</button>
    <button class="tabbtn" id="btn-computers" onclick="smTab('computers')">Computers ({c_total})</button>{diff_btn}{fileacls_btn}{profiles_btn}
  </div>

  <div class="tabsec active" id="tab-findings">
    <input class="search" id="f-findings" onkeyup="smFilter('findings')" placeholder="Filter findings...">
    <table class="data"><thead><tr><th>Computer</th><th>Share</th><th>Identity</th><th>Permissions</th><th>Risk</th><th>Reason</th></tr></thead>
    <tbody>{findings_rows}</tbody></table>
  </div>

  <div class="tabsec" id="tab-acls">
    <input class="search" id="f-acls" onkeyup="smFilter('acls')" placeholder="Filter shares / ACLs...">
    <table class="data"><thead><tr><th>Computer</th><th>Share</th><th>Path</th><th>Remark</th><th>Identity</th><th>Permissions</th><th>Access</th></tr></thead>
    <tbody>{acl_rows}</tbody></table>
  </div>

  <div class="tabsec" id="tab-files">
    <input class="search" id="f-files" onkeyup="smFilter('files')" placeholder="Filter files...">
    <table class="data"><thead><tr><th>Computer</th><th>Share</th><th>UNC Path</th><th>Size</th><th>Reason</th>{files_extra_th}</tr></thead>
    <tbody>{file_rows}</tbody></table>
  </div>

  <div class="tabsec" id="tab-secrets">
    <input class="search" id="f-secrets" onkeyup="smFilter('secrets')" placeholder="Filter secrets...">
    <table class="data"><thead><tr><th>Computer</th><th>Share</th><th>File</th><th>Kind</th><th>Username</th><th>Secret</th><th>Status</th></tr></thead>
    <tbody>{secret_rows}</tbody></table>
  </div>

  <div class="tabsec" id="tab-content">
    <input class="search" id="f-content" onkeyup="smFilter('content')" placeholder="Filter content-rule matches...">
    <table class="data"><thead><tr><th>Computer</th><th>Share</th><th>File</th><th>Rule</th><th>Severity</th><th>Reason</th></tr></thead>
    <tbody>{content_rows}</tbody></table>
  </div>

  <div class="tabsec" id="tab-reach">
    <input class="search" id="f-reach" onkeyup="smFilter('reach')" placeholder="Filter reachability...">
    <table class="data"><thead><tr><th>Computer</th><th>Share</th><th>Identity</th><th>Access</th><th>Via</th><th>Sensitive data</th></tr></thead>
    <tbody>{reach_rows}</tbody></table>
  </div>

  <div class="tabsec" id="tab-computers">
    <input class="search" id="f-computers" onkeyup="smFilter('computers')" placeholder="Filter computers...">
    <table class="data"><thead><tr><th>Name</th><th>DNS Hostname</th><th>Operating System</th><th>445 Open</th></tr></thead>
    <tbody>{computer_rows}</tbody></table>
  </div>{diff_panel}{fileacls_panel}{profiles_panel}
</div>
<footer>Generated by overShared &middot; scan started {started} &middot; finished {finished}</footer>
<script>
function smTab(name) {{
  var secs = document.getElementsByClassName('tabsec');
  for (var i=0;i<secs.length;i++) secs[i].classList.remove('active');
  var btns = document.getElementsByClassName('tabbtn');
  for (var j=0;j<btns.length;j++) btns[j].classList.remove('active');
  document.getElementById('tab-'+name).classList.add('active');
  document.getElementById('btn-'+name).classList.add('active');
}}
function smFilter(name) {{
  var q = document.getElementById('f-'+name).value.toLowerCase();
  var rows = document.querySelectorAll('#tab-'+name+' tbody tr');
  rows.forEach(function(r) {{ r.style.display = r.textContent.toLowerCase().indexOf(q) > -1 ? '' : 'none'; }});
}}
document.querySelectorAll('table.data th').forEach(function(th) {{
  th.addEventListener('click', function() {{
    var tbl = th.closest('table'), tb = tbl.tBodies[0];
    var idx = Array.prototype.indexOf.call(th.parentNode.children, th);
    var asc = !(th.dataset.asc === 'true'); th.dataset.asc = asc;
    var rows = Array.prototype.slice.call(tb.rows).filter(function(r) {{ return !r.querySelector('td.empty'); }});
    rows.sort(function(a, b) {{
      var x = a.cells[idx].textContent.trim(), y = b.cells[idx].textContent.trim();
      var nx = parseFloat(x), ny = parseFloat(y);
      var c = (!isNaN(nx) && !isNaN(ny) && x !== '' && y !== '') ? nx - ny : x.localeCompare(y);
      return asc ? c : -c;
    }});
    rows.forEach(function(r) {{ tb.appendChild(r); }});
  }});
}});
</script>
</body>
</html>
"#,
        domain = domain,
        c_total = s.computers_total,
        c_reach = s.computers_reachable,
        sh_total = s.shares_total,
        sh_nd = s.shares_non_default,
        n_int = s.interesting_files,
        n_sec = s.secrets_total,
        n_sec_pl = s.secrets_plaintext,
        n_read = s.findings_excessive_read,
        n_write = s.findings_excessive_write,
        n_high = s.findings_high_risk,
        data_exposed_h = esc(&crate::insights::human_bytes(s.bytes_exposed)),
        n_exposed = s.files_exposed,
        n_find = s.findings_total,
        posture_block = posture_block,
        insights_block = insights_block,
        graph_block = graph_block,
        exposure_block = exposure_block,
        remediation_block = remediation_block,
        findings_rows = findings_rows,
        acl_rows = acl_rows,
        file_rows = file_rows,
        files_extra_th = files_extra_th,
        fileacls_btn = fileacls_btn,
        fileacls_panel = fileacls_panel,
        profiles_btn = profiles_btn,
        profiles_panel = profiles_panel,
        secret_rows = secret_rows,
        content_rows = content_rows,
        n_content = n_content,
        reach_rows = reach_rows,
        n_reach = n_reach,
        computer_rows = computer_rows,
        diff_btn = diff_btn,
        diff_panel = diff_panel,
        started = esc(&r.started),
        finished = esc(&r.finished),
    );

    std::fs::write(path, html)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Finding;

    fn fnd(computer: &str, share: &str, identity: &str, perms: &str, risk: RiskLevel) -> Finding {
        Finding {
            computer: computer.into(),
            share_name: share.into(),
            share_path: None,
            identity: identity.into(),
            permissions: perms.into(),
            risk,
            reason: String::new(),
        }
    }

    #[test]
    fn exposure_groups_by_trustee_and_takes_worst_risk() {
        let findings = vec![
            fnd("fs1", "data", "Everyone", "Read", RiskLevel::ExcessiveRead),
            fnd(
                "fs2",
                "share",
                "Everyone",
                "Full",
                RiskLevel::ExcessiveWrite,
            ),
            fnd(
                "fs1",
                "pub",
                "DEMO\\Domain Users",
                "Read",
                RiskLevel::ExcessiveRead,
            ),
            fnd("fs3", "c$", "(any)", "(share name)", RiskLevel::HighRisk), // skipped
        ];
        let html = render_exposure(&findings);
        // Everyone appears once, reaching two shares, worst risk = Write.
        assert_eq!(html.matches("<b>Everyone</b>").count(), 1);
        assert!(html.contains("2 share(s)"));
        assert!(html.contains("fs1\\data") && html.contains("fs2\\share"));
        // Everyone (2 shares) is ordered before Domain Users (1 share).
        let e = html.find("Everyone").unwrap();
        let d = html.find("Domain Users").unwrap();
        assert!(e < d);
        // The (any) high-risk-name finding is not graphed.
        assert!(!html.contains("(any)"));
    }

    #[test]
    fn exposure_empty_when_no_named_trustees() {
        let findings = vec![fnd(
            "fs3",
            "c$",
            "(any)",
            "(share name)",
            RiskLevel::HighRisk,
        )];
        assert!(render_exposure(&findings).is_empty());
    }

    #[test]
    fn scan_diff_absent_renders_nothing() {
        let (btn, panel) = render_scan_diff(None);
        assert!(btn.is_empty() && panel.is_empty());
    }

    #[test]
    fn scan_diff_renders_counts_and_rows() {
        use crate::diff::{AclRef, FindingRef, ScanDiff, ShareRef};
        let d = ScanDiff {
            removed_hosts: vec!["OLDHOST".into()],
            added_shares: vec![ShareRef {
                computer: "FS01".into(),
                share: "New".into(),
            }],
            added_acls: vec![AclRef {
                computer: "FS01".into(),
                share: "New".into(),
                identity: "Everyone".into(),
                permissions: "Read".into(),
                access: "Allow".into(),
            }],
            added_findings: vec![FindingRef {
                computer: "FS01".into(),
                share: "New".into(),
                identity: "Everyone".into(),
                risk: "High Risk".into(),
                reason: "broad".into(),
            }],
            ..Default::default()
        };
        let (btn, panel) = render_scan_diff(Some(&d));
        assert!(btn.contains("Scan Diff (4)"), "button count: {btn}");
        assert!(panel.contains("id=\"tab-diff\""));
        assert!(panel.contains("id=\"f-diff\""));
        assert!(panel.contains("badge write\">added"));
        assert!(panel.contains("badge plain\">removed"));
        assert!(panel.contains("badge high"));
    }

    #[test]
    fn scan_diff_escapes_dynamic_strings() {
        use crate::diff::{AclRef, ScanDiff, ShareRef};
        let d = ScanDiff {
            added_shares: vec![ShareRef {
                computer: "FS01".into(),
                share: "<script>alert(1)</script>".into(),
            }],
            added_acls: vec![AclRef {
                computer: "FS01".into(),
                share: "data".into(),
                identity: "a\"b&c".into(),
                permissions: "Read".into(),
                access: "Allow".into(),
            }],
            ..Default::default()
        };
        let (_btn, panel) = render_scan_diff(Some(&d));
        assert!(panel.contains("&lt;script&gt;"), "share name escaped");
        assert!(panel.contains("a&quot;b&amp;c"), "identity escaped");
        assert!(!panel.contains("<script>alert"), "no raw script injected");
    }

    #[test]
    fn scan_diff_secret_rows_carry_location_and_kind_only() {
        use crate::diff::{ScanDiff, SecretRef};
        let d = ScanDiff {
            added_secrets: vec![SecretRef {
                computer: "FS01".into(),
                share: "Finance".into(),
                path: "\\conf\\app.config".into(),
                kind: "connection-string".into(),
                username: Some("svc_sql".into()),
            }],
            ..Default::default()
        };
        let (_btn, panel) = render_scan_diff(Some(&d));
        assert!(panel.contains("app.config"), "secret path present");
        assert!(panel.contains("connection-string"), "secret kind present");
        assert!(
            !panel.contains("svc_sql"),
            "username must not leak into the diff panel"
        );
    }

    #[test]
    fn scan_diff_findings_ordered_by_risk() {
        use crate::diff::{FindingRef, ScanDiff};
        let mk = |risk: &str| FindingRef {
            computer: "FS01".into(),
            share: "Finance".into(),
            identity: "Everyone".into(),
            risk: risk.into(),
            reason: "broad".into(),
        };
        let d = ScanDiff {
            added_findings: vec![mk("Excessive Read"), mk("High Risk")],
            ..Default::default()
        };
        let (_btn, panel) = render_scan_diff(Some(&d));
        let hi = panel.find("High Risk").expect("high risk present");
        let rd = panel
            .find("Excessive Read")
            .expect("excessive read present");
        assert!(hi < rd, "high-risk finding must sort before excessive-read");
    }
}
