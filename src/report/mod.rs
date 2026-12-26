//! Output generation: CSV files and an HTML summary report.

pub mod bloodhound;
pub mod compat;
pub mod csvout;
pub(crate) mod graph;
pub mod html;
pub mod reachability;
pub mod remediation;

use crate::insights::Insights;
use crate::model::ScanResults;
use std::io::Write;
use std::path::Path;

/// Write every output artifact into `dir` (created if missing). `insights` is computed once by the
/// caller and threaded through (the report, the CSV rollups, and the posture score all share it),
/// so the O(n) insight/fingerprint pass runs only once per scan. `diff` is the precomputed
/// share-exposure drift against the `--diff` baseline (or `None`); it is threaded to the HTML
/// report so the dashboard can render a Scan Diff tab. `write_all` does NOT write the
/// `scan-diff.{json,csv}` artifacts — that stays in `main`.
pub fn write_all(
    dir: &Path,
    results: &ScanResults,
    insights: &Insights,
    diff: Option<&crate::diff::ScanDiff>,
) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;
    csvout::write_computers(&dir.join("computers.csv"), &results.computers)?;
    csvout::write_acls(&dir.join("share-acls.csv"), &results.shares)?;
    csvout::write_files(&dir.join("share-files.csv"), &results.files)?;
    csvout::write_interesting(&dir.join("interesting-files.csv"), &results.files)?;
    csvout::write_findings(&dir.join("findings.csv"), &results.findings)?;
    csvout::write_secrets(&dir.join("secrets.csv"), &results.secrets)?;
    csvout::write_content_matches(&dir.join("content-matches.csv"), &results.content_matches)?;
    csvout::write_reachability(
        &dir.join("reachability.csv"),
        &reachability::compute(results),
    )?;
    csvout::write_insights_summary(&dir.join("insights-summary.csv"), insights)?;
    csvout::write_insights_rollups(&dir.join("insights-rollups.csv"), insights)?;
    html::write_report(&dir.join("OverSharedReport.html"), results, insights, diff)?;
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

/// Write the BloodHound CE OpenGraph export to `<dir>/bloodhound.json` (roadmap B1). Returns the
/// `(nodes, edges)` counts for logging.
pub fn write_bloodhound(dir: &Path, results: &ScanResults) -> anyhow::Result<(usize, usize)> {
    std::fs::create_dir_all(dir)?;
    let g = bloodhound::build(results);
    let path = dir.join("bloodhound.json");
    let f = std::fs::File::create(&path)?;
    let mut w = std::io::BufWriter::new(f);
    serde_json::to_writer_pretty(&mut w, &g)?;
    w.flush()?;
    Ok((g.node_count(), g.edge_count()))
}
