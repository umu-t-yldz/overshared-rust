//! End-to-end regression anchor for the reporting pipeline: feed a synthetic `ScanResults`
//! through `report::write_all` (+ the `--compat phs` export) and assert every expected output
//! file is produced and parses (CSV headers present, JSON parses, HTML carries key sections).
//! No network, no credentials — exercises the whole reporting surface hermetically.

use overshared::model::{
    AccessType, Computer, ContentMatch, FileEntry, Finding, RiskLevel, ScanResults, SecretFinding,
    Share, ShareAcl,
};
use overshared::report;

fn sample_results() -> ScanResults {
    let mut a = Computer::new("FS01");
    a.reachable_445 = true;

    let acls = vec![ShareAcl {
        computer: "FS01".into(),
        share_name: "Finance".into(),
        share_path: Some("C:\\Finance".into()),
        share_remark: None,
        identity: "Everyone".into(),
        permissions: "Read".into(),
        access_type: AccessType::Allow,
        sid: None,
        access_mask: None,
    }];
    let share = Share {
        computer: "FS01".into(),
        name: "Finance".into(),
        path: Some("C:\\Finance".into()),
        remark: Some("Finance share".into()),
        acls,
    };

    let file = FileEntry {
        computer: "FS01".into(),
        share_name: "Finance".into(),
        unc_path: "\\\\FS01\\Finance\\server.pfx".into(),
        relative_path: "\\server.pfx".into(),
        is_dir: false,
        size: 2048,
        created: None,
        modified: None,
        accessed: None,
        interesting: true,
        interest_reason: Some("Certificate / key".into()),
        owner: None,
        group: None,
        ntfs_acls: Vec::new(),
        content: None,
    };

    let finding = Finding {
        computer: "FS01".into(),
        share_name: "Finance".into(),
        share_path: Some("C:\\Finance".into()),
        identity: "Everyone".into(),
        permissions: "Read".into(),
        risk: RiskLevel::ExcessiveRead,
        reason: "Broad trustee 'Everyone' granted 'Read'".into(),
    };

    let secret = SecretFinding {
        computer: "FS01".into(),
        share_name: "Finance".into(),
        relative_path: "\\gpp\\Groups.xml".into(),
        unc_path: "\\\\FS01\\Finance\\gpp\\Groups.xml".into(),
        kind: "gpp-cpassword".into(),
        username: Some("svc".into()),
        secret: Some("Local*P4ssword!".into()),
        note: None,
        decrypted: true,
    };

    ScanResults {
        domain: Some("demo.local".into()),
        computers: vec![a],
        shares: vec![share],
        files: vec![file],
        findings: vec![finding],
        secrets: vec![secret],
        content_matches: vec![ContentMatch {
            computer: "FS01".into(),
            share_name: "Finance".into(),
            relative_path: "\\notes.txt".into(),
            unc_path: "\\\\FS01\\Finance\\notes.txt".into(),
            rule_id: "password-assignment".into(),
            severity: "medium".into(),
            reason: "contains 'password='".into(),
        }],
        share_profiles: Vec::new(),
        started: "2026-12-03 10:00:00".into(),
        finished: "2026-12-03 10:00:05".into(),
    }
}

fn unique_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("sm_report_{tag}_{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn write_all_emits_every_modern_output() {
    let dir = unique_dir("modern");
    let r = sample_results();
    let insights = overshared::insights::compute(&r);
    report::write_all(&dir, &r, &insights, None).expect("write_all");

    for f in [
        "computers.csv",
        "share-acls.csv",
        "share-files.csv",
        "interesting-files.csv",
        "findings.csv",
        "secrets.csv",
        "content-matches.csv",
        "reachability.csv",
        "insights-summary.csv",
        "insights-rollups.csv",
        "results.json",
        "OverSharedReport.html",
    ] {
        let p = dir.join(f);
        assert!(p.exists(), "missing output {f}");
        assert!(std::fs::metadata(&p).unwrap().len() > 0, "empty output {f}");
    }

    // results.json must parse and round-trip the key counts.
    let json = std::fs::read_to_string(dir.join("results.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).expect("results.json parses");
    assert_eq!(v["secrets"].as_array().unwrap().len(), 1);
    assert_eq!(v["findings"].as_array().unwrap().len(), 1);

    // The dashboard carries the data and the relationship/secret sections.
    let html = std::fs::read_to_string(dir.join("OverSharedReport.html")).unwrap();
    assert!(
        html.contains("Local*P4ssword!"),
        "decrypted secret in report"
    );
    assert!(
        html.contains("Exposure by trustee"),
        "exposure view present"
    );
    assert!(html.contains("Certificate / key"), "file category present");
    // Content-rule matches surface in the dashboard and results.json.
    assert!(
        html.contains("Content Rules (1)"),
        "content-rules tab present"
    );
    assert!(
        html.contains("password-assignment"),
        "content rule id rendered"
    );
    assert_eq!(v["content_matches"].as_array().unwrap().len(), 1);

    // Reachability view (M-v2.4): sensitive Finance share reached by the broad Everyone ACE.
    assert!(html.contains("Reachability ("), "reachability tab present");
    assert!(
        html.contains("Broad group") && html.contains("Finance"),
        "reachability row for the broadly-reached Finance share present"
    );
    // reachability.csv has a header line plus at least the one record, tagged as a broad group.
    let reach = std::fs::read_to_string(dir.join("reachability.csv")).unwrap();
    assert!(
        reach.lines().count() >= 2,
        "reachability.csv header + record"
    );
    assert!(
        reach.contains("broad-group"),
        "reachability.csv marks the broad-group reach"
    );

    // ShareGraph relationship graph is rendered from the findings.
    assert!(html.contains("Share graph"), "share graph section present");
    assert!(
        html.contains("<svg viewBox=\"0 0 920 560\" class=\"sharegraph\""),
        "sharegraph svg present"
    );
    assert!(html.contains("computer: FS01"), "computer node tooltip");
    assert!(html.contains("share: Finance"), "share node tooltip");
    assert!(html.contains("trustee: Everyone"), "trustee node tooltip");

    // secrets.csv has a header line plus the one record.
    let secrets = std::fs::read_to_string(dir.join("secrets.csv")).unwrap();
    assert!(secrets.lines().count() >= 2);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn csv_preserves_secret_value_but_sanitizes_identity() {
    // Regression: formula-sanitization must NOT touch the recovered credential (an operator copies
    // it verbatim), but MUST defuse a formula-leading identity/share so Excel can't execute it.
    let dir = unique_dir("csvsan");
    let mut r = sample_results();
    // A password that begins with '=' — byte-exact fidelity is required.
    r.secrets[0].secret = Some("=mc2-Secret!".into());
    // An ACE trustee that begins with '=' — must be defused.
    r.shares[0].acls[0].identity = "=cmd|'/c calc'!A1".into();
    let insights = overshared::insights::compute(&r);
    report::write_all(&dir, &r, &insights, None).expect("write_all");

    let secrets = std::fs::read_to_string(dir.join("secrets.csv")).unwrap();
    assert!(
        secrets.contains("=mc2-Secret!") && !secrets.contains("'=mc2-Secret!"),
        "secret value must be byte-exact (no leading quote): {secrets}"
    );

    let acls = std::fs::read_to_string(dir.join("share-acls.csv")).unwrap();
    assert!(
        acls.contains("'=cmd|'/c calc'!A1") || acls.contains("\"'=cmd|'/c calc'!A1\""),
        "formula-leading identity must be prefixed with a quote: {acls}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn write_all_without_diff_has_no_scan_diff_tab() {
    // No `--diff` baseline -> no Scan Diff tab (button, panel, or label) anywhere in the report.
    let dir = unique_dir("nodiff");
    let r = sample_results();
    let insights = overshared::insights::compute(&r);
    report::write_all(&dir, &r, &insights, None).expect("write_all");

    let html = std::fs::read_to_string(dir.join("OverSharedReport.html")).unwrap();
    assert!(!html.contains("id=\"btn-diff\""), "no scan-diff tab button");
    assert!(!html.contains("id=\"tab-diff\""), "no scan-diff panel");
    assert!(!html.contains("Scan Diff"), "no scan-diff label");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn write_all_with_diff_renders_scan_diff_tab() {
    // A baseline that drifts in every category renders a populated Scan Diff tab, and the panel
    // never carries a secret VALUE.
    let dir = unique_dir("withdiff");
    let r = sample_results();

    // Baseline = current, mutated so every category drifts.
    let mut base = sample_results();
    // A host present only in the baseline -> removed host.
    let mut old = Computer::new("OLDHOST");
    old.reachable_445 = true;
    base.computers.push(old);
    // A share present only in the baseline -> removed share.
    base.shares.push(Share {
        computer: "OLDHOST".into(),
        name: "Legacy".into(),
        path: None,
        remark: None,
        acls: vec![],
    });
    // The Finance ACE had broader permissions in the baseline -> a removed + added ACE pair.
    base.shares[0].acls[0].permissions = "Full Control".into();
    // No findings in the baseline -> the current Excessive Read finding is "added".
    base.findings.clear();
    // A secret present only in the baseline -> removed secret (location + kind only in the diff).
    base.secrets.push(SecretFinding {
        computer: "FS01".into(),
        share_name: "Finance".into(),
        relative_path: "\\old\\web.config".into(),
        unc_path: "\\\\FS01\\Finance\\old\\web.config".into(),
        kind: "connection-string".into(),
        username: Some("svc_app".into()),
        secret: Some("Baseline-Only-S3cret!".into()),
        note: None,
        decrypted: true,
    });

    let d = overshared::diff::diff(&base, &r);
    let insights = overshared::insights::compute(&r);
    report::write_all(&dir, &r, &insights, Some(&d)).expect("write_all");

    let html = std::fs::read_to_string(dir.join("OverSharedReport.html")).unwrap();
    for needle in [
        "id=\"btn-diff\"",
        "id=\"tab-diff\"",
        "Scan Diff (",
        "OLDHOST",
        "Legacy",
        "connection-string",
        "web.config",
        "Excessive Read",
    ] {
        assert!(html.contains(needle), "scan-diff tab missing {needle}");
    }
    // The baseline-only secret VALUE lives only in `base` (never written) and the diff carries no
    // secret values, so it must appear nowhere in the report.
    assert!(
        !html.contains("Baseline-Only-S3cret!"),
        "baseline secret value must never reach the report"
    );
    // The diff panel must not carry the current secret's VALUE either (the gpp secret is unchanged,
    // so it is not in the diff at all); it still appears in the Secrets tab elsewhere in the doc.
    let start = html.find("id=\"tab-diff\"").expect("diff panel present");
    let end = html.find("<footer").expect("footer present");
    let panel = &html[start..end];
    assert!(
        !panel.contains("Local*P4ssword!"),
        "diff panel must not contain a secret value"
    );
    assert!(
        html.contains("Local*P4ssword!"),
        "the Secrets tab still shows the secret value"
    );
    // write_all must NOT write the scan-diff.{json,csv} artifacts (that stays in main).
    assert!(
        !dir.join("scan-diff.json").exists(),
        "write_all must not write scan-diff.json"
    );
    assert!(
        !dir.join("scan-diff.csv").exists(),
        "write_all must not write scan-diff.csv"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn write_all_with_unchanged_diff_shows_empty_state() {
    // A baseline identical to the current scan renders the tab with a zero count and an empty-state
    // row in the panel.
    let dir = unique_dir("unchangeddiff");
    let r = sample_results();
    let d = overshared::diff::diff(&r, &r);
    let insights = overshared::insights::compute(&r);
    report::write_all(&dir, &r, &insights, Some(&d)).expect("write_all");

    let html = std::fs::read_to_string(dir.join("OverSharedReport.html")).unwrap();
    assert!(html.contains("id=\"tab-diff\""), "scan-diff tab present");
    assert!(html.contains("Scan Diff (0)"), "zero-drift count");
    let start = html.find("id=\"tab-diff\"").expect("diff panel present");
    let end = html.find("<footer").expect("footer present");
    let panel = &html[start..end];
    assert!(
        panel.contains("Nothing to show"),
        "empty-state row in the diff panel"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn share_profiles_surface_additively_and_redact_secrets() {
    // With share profiles computed, the Share Profiles tab, share-profiles.csv and the
    // results.json key all appear — and none of them carries a secret value.
    use overshared::share_profile::{self, NoopEnricher};
    let dir = unique_dir("profiles");
    let mut r = sample_results();
    r.share_profiles = share_profile::compute(&r, &NoopEnricher);
    assert!(
        !r.share_profiles.is_empty(),
        "the Finance share must produce a profile"
    );
    let insights = overshared::insights::compute(&r);
    report::write_all(&dir, &r, &insights, None).expect("write_all");

    // share-profiles.csv: header + one row carrying the finance purpose and the high band.
    let csv = std::fs::read_to_string(dir.join("share-profiles.csv")).unwrap();
    assert!(csv.lines().count() >= 2, "header + one record: {csv}");
    assert!(csv.contains("finance"), "finance purpose in csv: {csv}");
    assert!(csv.contains("high"), "high band in csv: {csv}");
    assert!(
        !csv.contains("Local*P4ssword!"),
        "secret value must not reach share-profiles.csv"
    );

    // HTML tab present and labelled with the count.
    let html = std::fs::read_to_string(dir.join("OverSharedReport.html")).unwrap();
    assert!(
        html.contains("id=\"tab-profiles\""),
        "profiles panel present"
    );
    assert!(html.contains("Share Profiles (1)"), "profiles tab button");
    // The profiles panel must not carry a secret value.
    let start = html
        .find("id=\"tab-profiles\"")
        .expect("profiles panel present");
    let end = html.find("<footer").expect("footer present");
    let panel = &html[start..end];
    assert!(
        !panel.contains("Local*P4ssword!"),
        "profiles panel must not contain a secret value"
    );

    // results.json gains the share_profiles key with the finance purpose.
    let json = std::fs::read_to_string(dir.join("results.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).expect("results.json parses");
    assert_eq!(v["share_profiles"][0]["purpose"], "finance");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn share_profiles_absent_is_byte_stable() {
    // The negative twin: with no profiles computed, the report has no Share Profiles tab, no
    // share_profiles JSON key, and a 0-byte share-profiles.csv — and the other CSVs are
    // byte-identical whether or not profiles are present on the same input.
    let base = unique_dir("prof_off");
    let with = unique_dir("prof_on");

    let r_off = sample_results();
    let insights_off = overshared::insights::compute(&r_off);
    report::write_all(&base, &r_off, &insights_off, None).expect("write_all off");

    let mut r_on = sample_results();
    r_on.share_profiles =
        overshared::share_profile::compute(&r_on, &overshared::share_profile::NoopEnricher);
    let insights_on = overshared::insights::compute(&r_on);
    report::write_all(&with, &r_on, &insights_on, None).expect("write_all on");

    // Negative-twin assertions on the no-profiles output.
    let html = std::fs::read_to_string(base.join("OverSharedReport.html")).unwrap();
    assert!(
        !html.contains("id=\"btn-profiles\""),
        "no profiles tab button"
    );
    assert!(!html.contains("id=\"tab-profiles\""), "no profiles panel");
    let json = std::fs::read_to_string(base.join("results.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(
        v.get("share_profiles").is_none(),
        "no share_profiles key when empty"
    );
    assert_eq!(
        std::fs::metadata(base.join("share-profiles.csv"))
            .unwrap()
            .len(),
        0,
        "share-profiles.csv is 0 bytes when empty"
    );

    // Byte-stability guard: the unrelated CSVs are identical with vs without profiles.
    for f in [
        "findings.csv",
        "share-acls.csv",
        "insights-rollups.csv",
        "insights-summary.csv",
        "reachability.csv",
    ] {
        let a = std::fs::read(base.join(f)).unwrap();
        let b = std::fs::read(with.join(f)).unwrap();
        assert_eq!(a, b, "{f} must be byte-identical with vs without profiles");
    }

    std::fs::remove_dir_all(&base).ok();
    std::fs::remove_dir_all(&with).ok();
}

#[test]
fn compat_phs_export_emits_legacy_csvs() {
    let dir = unique_dir("phs");
    let r = sample_results();
    report::compat::write_phs(&dir, &r).expect("write_phs");

    // Prefix is the domain.
    for f in [
        "demo.local-Shares-Inventory-All-ACL.csv",
        "demo.local-Shares-Extracted-Secrets.csv",
        "demo.local-Shares-Interesting-Files.csv",
        "demo.local-Shares-Inventory-Excessive-Privileges.csv",
    ] {
        let p = dir.join(f);
        assert!(p.exists(), "missing compat output {f}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn bloodhound_export_carries_sensitivity_signal() {
    // B2 enrichment: the BloodHound OpenGraph share node + access edge carry the sensitivity /
    // reachability signal, and the graph never leaks secret material.
    let dir = unique_dir("bh");
    let (nodes, edges) =
        report::write_bloodhound(&dir, &sample_results()).expect("write_bloodhound");
    assert_eq!(
        (nodes, edges),
        (3, 2),
        "computer + share + trustee nodes; HostsShare + CanRead edges"
    );

    let raw = std::fs::read_to_string(dir.join("bloodhound.json")).unwrap();
    // No-secret-values invariant: counts only, never the recovered material.
    for needle in [
        "Local*P4ssword!",
        "gpp-cpassword",
        "Groups.xml",
        "server.pfx",
        "password=",
    ] {
        assert!(!raw.contains(needle), "graph must not leak {needle}: {raw}");
    }

    let v: serde_json::Value = serde_json::from_str(&raw).expect("bloodhound.json parses");
    let graph = &v["graph"];

    // Share node carries the sensitivity signal (sample finding reason lacks the exposure marker
    // → dataexposure=false; Finance name → "Office documents" role).
    let share = graph["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["kinds"][0] == "OverSharedShare")
        .expect("share node");
    let sp = &share["properties"];
    assert_eq!(sp["sensitive"], true);
    assert_eq!(sp["role"], "Office documents");
    assert_eq!(sp["interestingfiles"], 1);
    assert_eq!(sp["secretcount"], 1);
    assert_eq!(sp["contentmatches"], 1);
    assert_eq!(sp["dataexposure"], false);

    // The CanRead edge from the broad Everyone trustee carries via + sensitive + permission.
    let edge = graph["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "OverSharedCanRead")
        .expect("CanRead edge");
    let ep = &edge["properties"];
    assert_eq!(ep["via"], "broad-group");
    assert_eq!(ep["sensitive"], true);
    assert_eq!(ep["permission"], "Read");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn bloodhound_export_writes_custom_node_styling() {
    // With the OpenGraph export, write_bloodhound also emits the companion custom-node styling file
    // (the POST /api/v2/custom-nodes body), it carries no secret values, and bloodhound.json's shape
    // is unchanged.
    let dir = unique_dir("bhstyle");
    report::write_bloodhound(&dir, &sample_results()).expect("write_bloodhound");

    // The styling file exists and parses as JSON.
    let raw = std::fs::read_to_string(dir.join("bloodhound-custom-nodes.json"))
        .expect("bloodhound-custom-nodes.json written");
    let v: serde_json::Value =
        serde_json::from_str(&raw).expect("bloodhound-custom-nodes.json parses");

    // Entries for the three custom OverShared node kinds, each a font-awesome icon.
    let types = &v["custom_types"];
    for kind in ["OverSharedComputer", "OverSharedShare", "OverSharedTrustee"] {
        assert!(types[kind].is_object(), "styling entry for {kind}");
        assert_eq!(
            types[kind]["icon"]["type"], "font-awesome",
            "{kind} icon.type"
        );
    }

    // Built from consts only: none of the sample scan's secret sentinels can leak into it.
    for needle in [
        "Local*P4ssword!",
        "gpp-cpassword",
        "Groups.xml",
        "server.pfx",
        "password=",
    ] {
        assert!(
            !raw.contains(needle),
            "styling file must not leak {needle}: {raw}"
        );
    }

    // bloodhound.json top-level keys are still exactly `graph` and `metadata` (shape untouched).
    let bh = std::fs::read_to_string(dir.join("bloodhound.json")).unwrap();
    let bv: serde_json::Value = serde_json::from_str(&bh).unwrap();
    let keys: std::collections::BTreeSet<&str> =
        bv.as_object().unwrap().keys().map(|s| s.as_str()).collect();
    assert_eq!(
        keys,
        ["graph", "metadata"].into_iter().collect(),
        "bloodhound.json top-level keys unchanged"
    );

    std::fs::remove_dir_all(&dir).ok();
}
