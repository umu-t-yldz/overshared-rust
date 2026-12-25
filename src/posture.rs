//! Share-exposure posture scoring (roadmap D1).
//!
//! Rolls the scan's risk findings into a single **share-exposure score** (0–100, where *higher
//! means more exposed / worse*) plus an A–F grade and a per-driver breakdown, and renders a
//! prioritized, remediation-focused **executive summary**.
//!
//! The score is derived from [`Insights::risk_categories`] — the same clean categorization the
//! remediation guidance uses — so it never double-counts (a credential-exposure finding is a
//! credential driver, not also a generic high-risk one) and always lines up with the recommended
//! actions. It is a *relative* attack-surface indicator for SMB shares, deliberately scoped to
//! share exposure, not a domain-wide risk measure.
//!
//! The summary is rendered two ways from the same inputs: [`exec_summary`] (Markdown) and its
//! standalone, print/email-friendly HTML twin [`exec_summary_html`]. Both are counts-and-guidance
//! only — no recovered secret value ever reaches either (they take `&PostureScore` + `&Insights`).

use crate::insights::{human_bytes, Insights};
use std::fmt::Write;

/// A computed posture score: 0–100 (higher = worse), an A–F grade, and the findings categories
/// that drive it (most impactful first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostureScore {
    pub score: u8,
    pub grade: char,
    pub drivers: Vec<Driver>,
}

/// One scoring driver: a risk category, how many findings fall under it, and the points it
/// contributes to the total.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Driver {
    pub category: String,
    pub count: usize,
    pub points: u8,
}

/// Scoring weight for a risk category: `(base, per_extra, cap)`. The first finding in a category
/// contributes `base` points; each additional one adds `per_extra`, saturating at `cap`. Weights
/// are tuned so a *single* exposed plaintext credential alone lands at least a grade D, while broad
/// read exposure contributes meaningfully but cannot by itself dominate a credential leak. Returns
/// `None` for a category that does not feed the score.
fn weight_for(category: &str) -> Option<(u8, u8, u8)> {
    Some(match category {
        "Credential exposure" => (45, 5, 65),
        "Writable executable/script exposure" => (22, 3, 32),
        "High-value data exposure" => (18, 3, 28),
        "High-risk share name" => (8, 2, 16),
        "High risk (other)" => (8, 2, 16),
        "Excessive write" => (10, 1, 18),
        "Excessive read" => (6, 1, 14),
        _ => return None,
    })
}

/// Map a 0–100 score to an A–F letter grade (A = least exposed, F = most).
fn grade_for(score: u8) -> char {
    match score {
        0..=9 => 'A',
        10..=24 => 'B',
        25..=44 => 'C',
        45..=69 => 'D',
        _ => 'F',
    }
}

/// Compute the share-exposure posture score from a scan's insights.
pub fn score(ins: &Insights) -> PostureScore {
    let mut drivers: Vec<Driver> = Vec::new();
    let mut raw: u32 = 0;
    for (category, count) in &ins.risk_categories {
        if *count == 0 {
            continue;
        }
        if let Some((base, per, cap)) = weight_for(category) {
            let pts =
                (u32::from(base) + u32::from(per) * (*count as u32 - 1)).min(u32::from(cap)) as u8;
            raw += u32::from(pts);
            drivers.push(Driver {
                category: category.clone(),
                count: *count,
                points: pts,
            });
        }
    }
    let score = raw.min(100) as u8;
    drivers.sort_by(|a, b| {
        b.points
            .cmp(&a.points)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.category.cmp(&b.category))
    });
    PostureScore {
        score,
        grade: grade_for(score),
        drivers,
    }
}

/// One-line headline describing the dominant exposure, used at the top of the exec summary and
/// (trimmed) on the console.
pub fn headline(ps: &PostureScore, ins: &Insights) -> String {
    let s = &ins.summary;
    if s.secrets_plaintext > 0 {
        format!(
            "{} plaintext credential(s) were recovered from broadly-accessible shares — treat them as compromised.",
            s.secrets_plaintext
        )
    } else if let Some(top) = ps.drivers.first() {
        match top.category.as_str() {
            "Writable executable/script exposure" => {
                "Executables/scripts sit on broadly-writable shares — a binary-planting foothold."
                    .to_string()
            }
            "High-value data exposure" => format!(
                "{} of bulk-sensitive data is readable by broad trustees across {} file(s).",
                human_bytes(s.bytes_exposed),
                s.files_exposed
            ),
            "High-risk share name" => {
                "Administrative / high-risk shares are reachable beyond admins.".to_string()
            }
            "Excessive write" => {
                "Shares are writable by broad trustees (Everyone / Domain Users).".to_string()
            }
            "Excessive read" => {
                "Shares are readable by broad trustees (Everyone / Domain Users).".to_string()
            }
            _ => "Share exposure findings are present; review the drivers below.".to_string(),
        }
    } else {
        "No excessive share exposure was detected in this scan.".to_string()
    }
}

/// Render the one-line trend clause (`▲ +N vs last scan (worse)` / `▼ N vs last scan (improved)` /
/// `→ unchanged vs last scan`) for a score delta, or empty when no baseline was diffed.
fn trend_clause(trend: Option<i16>) -> String {
    match trend {
        Some(d) if d > 0 => format!("▲ +{d} vs last scan (worse)"),
        // Print the magnitude: the ▼ and "(improved)" already convey the direction, so `-7` would
        // read as a redundant double-negative.
        Some(d) if d < 0 => format!("▼ {} vs last scan (improved)", d.abs()),
        Some(_) => "→ unchanged vs last scan".to_string(),
        None => String::new(),
    }
}

/// A compact one-line console banner, e.g. `Share-exposure score: 52/100 (grade D) ▲ +7 vs last scan (worse)`.
pub fn console_line(ps: &PostureScore, trend: Option<i16>) -> String {
    let t = trend_clause(trend);
    if t.is_empty() {
        format!(
            "Share-exposure score: {}/100 (grade {})",
            ps.score, ps.grade
        )
    } else {
        format!(
            "Share-exposure score: {}/100 (grade {}) {t}",
            ps.score, ps.grade
        )
    }
}

/// Render the full executive summary as Markdown: score + grade (+ trend), the headline, the
/// scoring drivers, the scan at a glance, and the prioritized remediation steps (reusing
/// [`crate::report::remediation`]).
pub fn exec_summary(ps: &PostureScore, ins: &Insights, trend: Option<i16>) -> String {
    let s = &ins.summary;
    let mut out = String::new();
    out.push_str("# overShared — Executive Summary\n\n");

    let t = trend_clause(trend);
    let trend_suffix = if t.is_empty() {
        String::new()
    } else {
        format!("  \n_{t}_")
    };
    let _ = writeln!(
        out,
        "**Share-exposure score: {}/100 — Grade {}**{}\n",
        ps.score, ps.grade, trend_suffix
    );
    let _ = writeln!(out, "{}\n", headline(ps, ins));

    if ps.drivers.is_empty() {
        out.push_str("## What drives the score\n\nNo excessive-exposure findings.\n\n");
    } else {
        out.push_str("## What drives the score\n\n");
        for d in &ps.drivers {
            let _ = writeln!(
                out,
                "- **{}** — {} finding(s) (+{} pts)",
                d.category, d.count, d.points
            );
        }
        out.push('\n');
    }

    out.push_str("## Scan at a glance\n\n");
    let _ = writeln!(
        out,
        "- Hosts: {} scanned, {} reachable on 445",
        s.computers_total, s.computers_reachable
    );
    let _ = writeln!(
        out,
        "- Shares: {} total ({} non-default)",
        s.shares_total, s.shares_non_default
    );
    let _ = writeln!(
        out,
        "- Findings: {} ({} high-risk, {} excessive-write, {} excessive-read) across {} host(s)",
        s.findings_total,
        s.findings_high_risk,
        s.findings_excessive_write,
        s.findings_excessive_read,
        s.computers_with_findings
    );
    let _ = writeln!(
        out,
        "- Secrets recovered: {} ({} plaintext)",
        s.secrets_total, s.secrets_plaintext
    );
    let _ = writeln!(
        out,
        "- Data over-exposed: {} across {} file(s)\n",
        human_bytes(s.bytes_exposed),
        s.files_exposed
    );

    let recs = crate::report::remediation::recommendations(ins);
    if !recs.is_empty() {
        out.push_str("## Prioritized remediation\n\n");
        for (i, r) in recs.iter().enumerate() {
            let _ = writeln!(
                out,
                "{}. **{}** ({} finding(s)) — {}",
                i + 1,
                r.category,
                r.count,
                r.action
            );
        }
        out.push('\n');
    }

    out
}

/// CSS for the standalone executive-summary page. A plain string (single braces, so it is *not*
/// inside a `format!` literal); the palette and the `.posture` / `.grade-*` / `.cards` / `.card` /
/// `h2` classes are copied from the interactive dashboard, with a one-page `.page`/`.brand`/
/// `.trend*` / `table.drivers` / `ol.rem` / `footer` layout and a print block added on top.
// keep in sync with report/html.rs
const EXEC_CSS: &str = "\
body{margin:0;font-family:\"Segoe UI\",Lucida,Grande,sans-serif;color:#333;background:#f4f6f8}\
.page{max-width:820px;margin:24px auto;padding:0 18px}\
.brand{font-weight:700;font-size:16px;letter-spacing:1px;color:#07142A;display:block;margin-bottom:14px}\
.brand .accent{color:#F56A00}\
.brand .sub{font-weight:400;letter-spacing:0;color:#9aa5ad;margin-left:6px}\
.posture{display:flex;align-items:center;gap:20px;background:#fff;border:1px solid #e2e6ea;border-radius:8px;padding:16px 22px;margin-bottom:22px;border-left:6px solid #F56A00}\
.posture .grade{font-size:38px;font-weight:800;width:62px;height:62px;display:flex;align-items:center;justify-content:center;border-radius:10px;color:#fff;flex:0 0 auto}\
.posture .pbody{flex:1}\
.posture .pscore{font-size:15px;font-weight:700;color:#07142A}\
.posture .phead{font-size:13px;color:#444;margin:4px 0 6px}\
.trend{font-size:13px;font-weight:600}\
.trend-up{color:#CE112D}\
.trend-down{color:#2E7D32}\
.trend-flat{color:#666}\
.grade-A{background:#2E7D32}\
.grade-B{background:#6AA84F}\
.grade-C{background:#C9A227}\
.grade-D{background:#E8640C}\
.grade-F{background:#CE112D}\
h2{color:#07142A;font-size:16px;margin:4px 0 10px}\
table.drivers{width:100%;border-collapse:collapse;margin-bottom:22px}\
table.drivers th,table.drivers td{text-align:left;padding:6px 10px;font-size:13px;border-bottom:1px solid #e2e6ea}\
table.drivers th.num,table.drivers td.num{text-align:right}\
p.none{font-size:13px;color:#555;margin:0 0 22px}\
.cards{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:22px}\
.card{background:#fff;border:1px solid #e2e6ea;border-radius:8px;padding:16px 20px;min-width:120px;flex:1}\
.card .n{font-size:28px;font-weight:700}\
.card .l{font-size:12px;color:#777;text-transform:uppercase;letter-spacing:.5px}\
.card .d{font-size:11px;color:#777}\
ol.rem{padding-left:22px;margin:0 0 18px}\
ol.rem li{margin-bottom:10px}\
ol.rem .ct{color:#777;font-size:12px}\
ol.rem li div{font-size:13px;color:#444;line-height:1.5;margin-top:2px}\
footer{font-size:11px;color:#888}\
@media print{body{background:#fff}.page{max-width:none;margin:0}.posture,.card,ol.rem li,tr{break-inside:avoid;page-break-inside:avoid}.grade{-webkit-print-color-adjust:exact;print-color-adjust:exact;border:2px solid #333}@page{margin:14mm}}\
";

/// Render the executive summary as a single, self-contained HTML page — the print/email-friendly
/// twin of [`exec_summary`]. One file, no JavaScript and no external assets, so it opens and prints
/// anywhere offline: posture score + A–F grade badge, headline, scoring drivers, scan at a glance,
/// prioritized remediation, and the trend vs the last scan. Counts and guidance only — no secret
/// value ever reaches the page (the inputs are `&PostureScore` + `&Insights`, neither of which
/// carries a recovered secret). Every dynamic string is HTML-escaped; all attributes are
/// double-quoted (the escaper does not touch `'`).
pub fn exec_summary_html(ps: &PostureScore, ins: &Insights, trend: Option<i16>) -> String {
    use crate::report::html::esc;
    let s = &ins.summary;

    // Never interpolate an unchecked char into the class attribute: constrain the grade to A–F.
    let g = match ps.grade {
        'A' | 'B' | 'C' | 'D' => ps.grade,
        _ => 'F',
    };

    // Trend row: rendered only when a baseline was diffed. Direction class from the sign; the text
    // reuses `trend_clause` so arrows/wording match the Markdown and console exactly.
    let trend_section = match trend {
        Some(d) => {
            let cls = if d > 0 {
                "trend-up"
            } else if d < 0 {
                "trend-down"
            } else {
                "trend-flat"
            };
            format!(
                "<div class=\"trend {}\">{}</div>",
                cls,
                esc(&trend_clause(trend))
            )
        }
        None => String::new(),
    };

    // Scoring drivers: a table, or an empty-state line when there are no excessive-exposure findings.
    let drivers_section = if ps.drivers.is_empty() {
        "<p class=\"none\">No excessive-exposure findings.</p>".to_string()
    } else {
        let mut rows = String::new();
        for d in &ps.drivers {
            let _ = write!(
                rows,
                "<tr><td>{}</td><td class=\"num\">{}</td><td class=\"num\">+{}</td></tr>",
                esc(&d.category),
                d.count,
                d.points
            );
        }
        format!(
            "<table class=\"drivers\"><thead><tr><th>Category</th>\
             <th class=\"num\">Findings</th><th class=\"num\">Points</th></tr></thead>\
             <tbody>{rows}</tbody></table>"
        )
    };

    // Scan at a glance: six count tiles (numbers formatted directly; no dynamic strings here).
    let mut cards = String::new();
    let _ = write!(
        cards,
        "<div class=\"cards\">\
         <div class=\"card\"><div class=\"n\">{hosts}</div><div class=\"l\">Hosts</div>\
         <div class=\"d\">{reach} reachable on 445</div></div>\
         <div class=\"card\"><div class=\"n\">{shares}</div><div class=\"l\">Shares</div>\
         <div class=\"d\">{non_default} non-default</div></div>\
         <div class=\"card\"><div class=\"n\">{findings}</div><div class=\"l\">Findings</div>\
         <div class=\"d\">{high} high-risk &middot; {write} excessive-write &middot; \
         {read} excessive-read &middot; {hwf} host(s)</div></div>\
         <div class=\"card\"><div class=\"n\">{secrets}</div><div class=\"l\">Secrets recovered</div>\
         <div class=\"d\">{plaintext} plaintext</div></div>\
         <div class=\"card\"><div class=\"n\">{ifiles}</div><div class=\"l\">Interesting files</div></div>\
         <div class=\"card\"><div class=\"n\">{data}</div><div class=\"l\">Data over-exposed</div>\
         <div class=\"d\">across {files} file(s)</div></div>\
         </div>",
        hosts = s.computers_total,
        reach = s.computers_reachable,
        shares = s.shares_total,
        non_default = s.shares_non_default,
        findings = s.findings_total,
        high = s.findings_high_risk,
        write = s.findings_excessive_write,
        read = s.findings_excessive_read,
        hwf = s.computers_with_findings,
        secrets = s.secrets_total,
        plaintext = s.secrets_plaintext,
        ifiles = s.interesting_files,
        data = esc(&human_bytes(s.bytes_exposed)),
        files = s.files_exposed,
    );

    // Prioritized remediation: rendered only when there is something to act on.
    let recs = crate::report::remediation::recommendations(ins);
    let remediation_section = if recs.is_empty() {
        String::new()
    } else {
        let mut items = String::new();
        for r in &recs {
            let _ = write!(
                items,
                "<li><strong>{}</strong> <span class=\"ct\">({} finding(s))</span>\
                 <div>{}</div></li>",
                esc(&r.category),
                r.count,
                esc(r.action)
            );
        }
        format!("<h2>Prioritized remediation</h2><ol class=\"rem\">{items}</ol>")
    };

    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>overShared — Executive Summary</title><style>{css}</style></head>\
         <body><div class=\"page\">\
         <header class=\"brand\">over<span class=\"accent\">Shared</span> \
         <span class=\"sub\">Executive Summary</span></header>\
         <section class=\"posture\"><div class=\"grade grade-{g}\">{g}</div>\
         <div class=\"pbody\">\
         <div class=\"pscore\">Share-exposure score: {score}/100 &middot; Grade {g}</div>\
         {trend}<div class=\"phead\">{head}</div></div></section>\
         <h2>What drives the score</h2>{drivers}\
         <h2>Scan at a glance</h2>{cards}\
         {remediation}\
         <footer>Generated by overShared. Scope: SMB share exposure only. \
         Counts and guidance only; no secret values.</footer>\
         </div></body></html>",
        css = EXEC_CSS,
        g = g,
        score = ps.score,
        trend = trend_section,
        head = esc(&headline(ps, ins)),
        drivers = drivers_section,
        cards = cards,
        remediation = remediation_section,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::insights::{Insights, Summary};

    fn insights_with(cats: &[(&str, usize)]) -> Insights {
        Insights {
            risk_categories: cats.iter().map(|(c, n)| (c.to_string(), *n)).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn clean_scan_scores_zero_grade_a() {
        let ps = score(&Insights::default());
        assert_eq!(ps.score, 0);
        assert_eq!(ps.grade, 'A');
        assert!(ps.drivers.is_empty());
    }

    #[test]
    fn single_credential_exposure_is_at_least_grade_d() {
        let ps = score(&insights_with(&[("Credential exposure", 1)]));
        assert_eq!(ps.score, 45);
        assert_eq!(ps.grade, 'D');
        assert_eq!(ps.drivers[0].category, "Credential exposure");
    }

    #[test]
    fn score_saturates_at_100() {
        let ps = score(&insights_with(&[
            ("Credential exposure", 50),
            ("Writable executable/script exposure", 50),
            ("High-value data exposure", 50),
            ("Excessive read", 50),
            ("Excessive write", 50),
        ]));
        assert_eq!(ps.score, 100);
        assert_eq!(ps.grade, 'F');
    }

    #[test]
    fn drivers_sorted_by_points_desc() {
        let ps = score(&insights_with(&[
            ("Excessive read", 2),
            ("Credential exposure", 1),
        ]));
        // Credential (45) outranks excessive-read (7) regardless of input order.
        assert_eq!(ps.drivers[0].category, "Credential exposure");
        assert!(ps.drivers[0].points > ps.drivers[1].points);
    }

    #[test]
    fn grade_bands() {
        assert_eq!(grade_for(0), 'A');
        assert_eq!(grade_for(9), 'A');
        assert_eq!(grade_for(10), 'B');
        assert_eq!(grade_for(24), 'B');
        assert_eq!(grade_for(25), 'C');
        assert_eq!(grade_for(44), 'C');
        assert_eq!(grade_for(45), 'D');
        assert_eq!(grade_for(69), 'D');
        assert_eq!(grade_for(70), 'F');
        assert_eq!(grade_for(100), 'F');
    }

    #[test]
    fn trend_clause_directions() {
        assert_eq!(trend_clause(Some(7)), "▲ +7 vs last scan (worse)");
        // Improved case shows the magnitude, not a double-negative "-7".
        assert_eq!(trend_clause(Some(-7)), "▼ 7 vs last scan (improved)");
        assert!(!trend_clause(Some(-7)).contains("-7"));
        assert!(trend_clause(Some(0)).contains("unchanged"));
        assert_eq!(trend_clause(None), "");
    }

    #[test]
    fn exec_summary_contains_score_drivers_and_remediation() {
        let mut ins = insights_with(&[("Credential exposure", 1), ("Excessive read", 3)]);
        ins.summary = Summary {
            computers_total: 5,
            computers_reachable: 4,
            shares_total: 11,
            secrets_plaintext: 1,
            ..Default::default()
        };
        let ps = score(&ins);
        let md = exec_summary(&ps, &ins, Some(7));
        assert!(md.contains("Grade D"));
        assert!(md.contains("Share-exposure score"));
        assert!(md.contains("worse")); // trend
        assert!(md.contains("compromised")); // headline (plaintext cred)
        assert!(md.contains("## Prioritized remediation"));
        assert!(md.contains("Rotate")); // remediation action for credential exposure
    }

    #[test]
    fn headline_prefers_plaintext_credentials() {
        let mut ins = insights_with(&[("High-value data exposure", 1)]);
        ins.summary.secrets_plaintext = 2;
        let ps = score(&ins);
        assert!(headline(&ps, &ins).contains("2 plaintext credential"));
    }

    #[test]
    fn exec_summary_html_contains_score_grade_drivers_remediation_trend() {
        let mut ins = insights_with(&[("Credential exposure", 1), ("Excessive read", 3)]);
        ins.summary = Summary {
            secrets_plaintext: 1,
            ..Default::default()
        };
        let ps = score(&ins);
        let html = exec_summary_html(&ps, &ins, Some(7));
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("charset=\"utf-8\""));
        // Credential (45) + Excessive read x3 (6 + 1*2 = 8) = 53; grade D (45..=69).
        assert!(html.contains("Share-exposure score: 53/100"));
        assert!(html.contains("grade-D"));
        assert!(html.contains("Grade D"));
        assert!(html.contains("Credential exposure"));
        assert!(html.contains("Rotate")); // remediation action for credential exposure
        assert!(html.contains("vs last scan (worse)"));
        assert!(html.contains("trend-up"));
        assert!(html.contains("compromised")); // headline (plaintext cred)
        assert!(html.contains("@media print"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
    }

    #[test]
    fn exec_summary_html_omits_trend_without_baseline() {
        let ins = insights_with(&[("Excessive read", 2)]);
        let ps = score(&ins);

        let none = exec_summary_html(&ps, &ins, None);
        assert!(!none.contains("vs last scan"));
        // Assert on the element, not the class name: the CSS always defines `.trend-up` etc.
        assert!(!none.contains("class=\"trend"));

        let down = exec_summary_html(&ps, &ins, Some(-3));
        assert!(down.contains("trend-down"));
        assert!(down.contains("improved"));

        let flat = exec_summary_html(&ps, &ins, Some(0));
        assert!(flat.contains("trend-flat"));
    }

    #[test]
    fn exec_summary_html_escapes_dynamic_text() {
        // An unknown category feeds the remediation list (generic action), where its name is echoed.
        let ins = insights_with(&[("<b>x&y", 2)]);
        let ps = score(&ins);
        let html = exec_summary_html(&ps, &ins, None);
        assert!(html.contains("&lt;b&gt;x&amp;y"));
        assert!(!html.contains("<b>x"));
    }

    #[test]
    fn exec_summary_html_clean_scan() {
        let ins = Insights::default();
        let ps = score(&ins);
        let html = exec_summary_html(&ps, &ins, None);
        assert!(html.contains("grade-A"));
        assert!(html.contains("No excessive-exposure findings."));
        assert!(html.contains("No excessive share exposure was detected in this scan."));
        assert!(!html.contains("Prioritized remediation"));
    }
}
