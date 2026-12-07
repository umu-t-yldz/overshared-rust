//! Remediation guidance — turn the risk-category rollup into concrete, prioritised recommended
//! actions, mirroring the PowerHuntShares "Remediation" page. Pure: `Insights → Vec<Recommendation>`
//! (keyed off the already-computed `risk_categories` tally), so it is unit-tested with no I/O and
//! rendered as a section in the HTML report.

use crate::insights::Insights;

/// One remediation card: the risk category it addresses, how many findings fall under it, and the
/// recommended action. `severity` orders the cards (0 = most urgent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recommendation {
    pub category: String,
    pub count: usize,
    pub severity: u8,
    pub action: &'static str,
}

/// Map a risk-category label (as produced by `insights::finding_category`) to a recommended action
/// and a severity rank. Unknown labels get a generic action at the lowest urgency.
fn guidance_for(category: &str) -> (u8, &'static str) {
    match category {
        "Credential exposure" => (
            0,
            "Rotate the exposed credential now and treat it as compromised. Remove or relocate the \
             file, restrict the share to least-privilege groups, and review access logs for prior \
             reads.",
        ),
        "Writable executable/script exposure" => (
            1,
            "Remove write access for broad trustees — a writable share holding executables/scripts \
             enables binary planting and share poisoning. Lock writes to least-privilege groups \
             and enable file-integrity monitoring.",
        ),
        "High-value data exposure" => (
            2,
            "Restrict these bulk-sensitive shares (backups, databases, source, mail, VM disks) to \
             the least-privilege owners — broad read access lets one group exfiltrate the entire \
             data set. Review whether the data belongs on an open share at all.",
        ),
        "High-risk share name" => (
            3,
            "Confirm these administrative / sensitive shares (C$, ADMIN$, wwwroot, …) are not \
             reachable by non-administrators. Restrict to admins and disable any that are not \
             required.",
        ),
        "High risk (other)" => (
            3,
            "Review each high-risk finding individually and apply least-privilege access.",
        ),
        "Excessive write" => (
            4,
            "Remove broad trustees (Everyone, Authenticated Users, Domain Users) from the share \
             and NTFS ACLs, then grant write only to the specific groups that need it.",
        ),
        "Excessive read" => (
            5,
            "Remove broad trustees from read access and scope the share to the least-privilege \
             group that requires it; confirm no sensitive data is exposed.",
        ),
        _ => (
            6,
            "Apply least-privilege access and remove broad trustees from this share.",
        ),
    }
}

/// Build the prioritised remediation list from a scan's risk-category rollup. Empty when there are
/// no findings. Ordered by severity (most urgent first), then by descending finding count.
pub fn recommendations(insights: &Insights) -> Vec<Recommendation> {
    let mut recs: Vec<Recommendation> = insights
        .risk_categories
        .iter()
        .map(|(category, count)| {
            let (severity, action) = guidance_for(category);
            Recommendation {
                category: category.clone(),
                count: *count,
                severity,
                action,
            }
        })
        .collect();
    recs.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.category.cmp(&b.category))
    });
    recs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insights_with(cats: &[(&str, usize)]) -> Insights {
        Insights {
            risk_categories: cats.iter().map(|(c, n)| (c.to_string(), *n)).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn empty_when_no_findings() {
        assert!(recommendations(&Insights::default()).is_empty());
    }

    #[test]
    fn orders_by_severity_then_count() {
        let ins = insights_with(&[
            ("Excessive read", 10),
            ("Credential exposure", 1),
            ("Excessive write", 3),
        ]);
        let recs = recommendations(&ins);
        // Credential exposure is most urgent despite the lowest count; read is least urgent.
        assert_eq!(recs[0].category, "Credential exposure");
        assert_eq!(recs[1].category, "Excessive write");
        assert_eq!(recs[2].category, "Excessive read");
        assert!(recs[0].action.contains("Rotate"));
    }

    #[test]
    fn high_value_data_exposure_is_urgent_and_specific() {
        let ins = insights_with(&[("High-value data exposure", 2), ("Excessive read", 9)]);
        let recs = recommendations(&ins);
        assert_eq!(recs[0].category, "High-value data exposure");
        assert_eq!(recs[0].severity, 2);
        assert!(recs[0].action.contains("bulk-sensitive"));
    }

    #[test]
    fn unknown_category_gets_generic_action() {
        let ins = insights_with(&[("Some new category", 2)]);
        let recs = recommendations(&ins);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].severity, 6);
        assert!(recs[0].action.contains("least-privilege"));
    }

    #[test]
    fn same_severity_breaks_by_count_then_name() {
        // Two unknown categories share severity 6 -> higher count first.
        let ins = insights_with(&[("Zeta", 1), ("Alpha", 5)]);
        let recs = recommendations(&ins);
        assert_eq!(recs[0].category, "Alpha");
        assert_eq!(recs[1].category, "Zeta");
    }
}
