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
    csvout::write_ntfs_acls(&dir.join("file-acls.csv"), &results.files)?;
    csvout::write_findings(&dir.join("findings.csv"), &results.findings)?;
    csvout::write_secrets(&dir.join("secrets.csv"), &results.secrets)?;
    csvout::write_content_matches(&dir.join("content-matches.csv"), &results.content_matches)?;
    csvout::write_reachability(
        &dir.join("reachability.csv"),
        &reachability::compute(results),
    )?;
    csvout::write_share_profiles(&dir.join("share-profiles.csv"), &results.share_profiles)?;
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

/// Write the BloodHound CE OpenGraph export to `<dir>/bloodhound.json` (roadmap B1), plus a
/// companion `<dir>/bloodhound-custom-nodes.json` — the exact `POST /api/v2/custom-nodes` request
/// body that styles overShared's custom node kinds (icons + colors) in BloodHound CE. The styling
/// file is built from static consts only (no scan data), so `bloodhound.json` is unaffected.
/// Returns the graph's `(nodes, edges)` counts for logging. The primary `bloodhound.json` write is
/// fatal, but the companion styling write is best-effort: if it fails, a warning is logged and the
/// function still returns the counts for the successful primary export.
pub fn write_bloodhound(dir: &Path, results: &ScanResults) -> anyhow::Result<(usize, usize)> {
    std::fs::create_dir_all(dir)?;
    let g = bloodhound::build(results);
    let path = dir.join("bloodhound.json");
    let f = std::fs::File::create(&path)?;
    let mut w = std::io::BufWriter::new(f);
    serde_json::to_writer_pretty(&mut w, &g)?;
    w.flush()?;

    // Companion node-styling file (same BufWriter + pretty + flush pattern). This does NOT touch
    // bloodhound.json above, which stays byte-identical. The styling file is best-effort: if its
    // create/serialize/flush fails, log a warning and continue, since the primary export is already
    // on disk and must still be reported.
    let cn_path = dir.join(bloodhound::CUSTOM_NODES_FILE);
    let write_styling = || -> anyhow::Result<()> {
        let styling = bloodhound::custom_nodes();
        let cf = std::fs::File::create(&cn_path)?;
        let mut cw = std::io::BufWriter::new(cf);
        serde_json::to_writer_pretty(&mut cw, &styling)?;
        cw.flush()?;
        Ok(())
    };
    if let Err(e) = write_styling() {
        log::warn!(
            "writing BloodHound node styling {} failed: {e:#}",
            cn_path.display()
        );
    }

    Ok((g.node_count(), g.edge_count()))
}
