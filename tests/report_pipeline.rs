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
    report::write_all(&dir, &r, &insights).expect("write_all");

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
    report::write_all(&dir, &r, &insights).expect("write_all");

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
