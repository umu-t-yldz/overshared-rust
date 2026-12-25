//! Output generation: CSV files and an HTML summary report.

pub mod compat;
pub mod csvout;
pub(crate) mod graph;
pub mod html;
pub mod remediation;

use crate::insights::Insights;
use crate::model::ScanResults;
use std::path::Path;

/// Write every output artifact into `dir` (created if missing). `insights` is computed once by the
/// caller and threaded through (the report, the CSV rollups, and the posture score all share it),
/// so the O(n) insight/fingerprint pass runs only once per scan.
pub fn write_all(dir: &Path, results: &ScanResults, insights: &Insights) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;
    csvout::write_computers(&dir.join("computers.csv"), &results.computers)?;
    csvout::write_acls(&dir.join("share-acls.csv"), &results.shares)?;
    csvout::write_files(&dir.join("share-files.csv"), &results.files)?;
    csvout::write_interesting(&dir.join("interesting-files.csv"), &results.files)?;
    csvout::write_findings(&dir.join("findings.csv"), &results.findings)?;
    csvout::write_secrets(&dir.join("secrets.csv"), &results.secrets)?;
    csvout::write_insights_summary(&dir.join("insights-summary.csv"), insights)?;
    csvout::write_insights_rollups(&dir.join("insights-rollups.csv"), insights)?;
    html::write_report(&dir.join("OverSharedReport.html"), results, insights)?;
    // Full structured dump for programmatic consumers (other tools / agents).
    write_json(&dir.join("results.json"), results)?;
    Ok(())
}

/// Serialize the full [`ScanResults`] as pretty JSON.
fn write_json(path: &Path, results: &ScanResults) -> anyhow::Result<()> {
    let f = std::fs::File::create(path)?;
    serde_json::to_writer_pretty(std::io::BufWriter::new(f), results)?;
    Ok(())
}
