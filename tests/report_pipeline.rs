//! End-to-end regression anchor for the reporting pipeline: feed a synthetic `ScanResults`
//! through `report::write_all` (+ the `--compat phs` export) and assert every expected output
//! file is produced and parses (CSV headers present, JSON parses, HTML carries key sections).
//! No network, no credentials — exercises the whole reporting surface hermetically.

use sharemapper::model::{
    AccessType, Computer, FileEntry, Finding, RiskLevel, ScanResults, SecretFinding, Share,
    ShareAcl,
};
use sharemapper::report;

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
    report::write_all(&dir, &r).expect("write_all");

    for f in [
        "computers.csv",
        "share-acls.csv",
        "share-files.csv",
        "interesting-files.csv",
        "findings.csv",
        "secrets.csv",
        "insights-summary.csv",
        "insights-rollups.csv",
        "results.json",
        "ShareMapperReport.html",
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
    let html = std::fs::read_to_string(dir.join("ShareMapperReport.html")).unwrap();
    assert!(
        html.contains("Local*P4ssword!"),
        "decrypted secret in report"
    );
    assert!(
        html.contains("Exposure by trustee"),
        "exposure view present"
    );
    assert!(html.contains("Certificate / key"), "file category present");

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
