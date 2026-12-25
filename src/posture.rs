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
}
