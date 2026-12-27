//! Generate a full overShared dashboard from synthetic data — no network, no credentials.
//!
//! Useful for eyeballing the HTML report (cards, insights, the ShareGraph relationship graph,
//! the exposure view, and the tabbed data explorer) without running a real scan.
//!
//! Usage: `cargo run -p overshared --example sample_report -- [output-dir]`  (default: ./sample-report)

use overshared::model::{
    AccessType, Computer, FileEntry, Finding, RiskLevel, ScanResults, SecretFinding, Share,
    ShareAcl,
};
use overshared::report;

fn acl(computer: &str, share: &str, identity: &str, perms: &str) -> ShareAcl {
    ShareAcl {
        computer: computer.into(),
        share_name: share.into(),
        share_path: Some(format!("C:\\{share}")),
        share_remark: None,
        identity: identity.into(),
        permissions: perms.into(),
        access_type: AccessType::Allow,
        sid: None,
        access_mask: None,
    }
}

fn finding(
    computer: &str,
    share: &str,
    identity: &str,
    perms: &str,
    risk: RiskLevel,
    reason: &str,
) -> Finding {
    Finding {
        computer: computer.into(),
        share_name: share.into(),
        share_path: Some(format!("C:\\{share}")),
        identity: identity.into(),
        permissions: perms.into(),
        risk,
        reason: reason.into(),
    }
}

fn share(computer: &str, name: &str, acls: Vec<ShareAcl>) -> Share {
    Share {
        computer: computer.into(),
        name: name.into(),
        path: Some(format!("C:\\{name}")),
        remark: None,
        acls,
    }
}

fn main() {
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "sample-report".to_string());

    let mut fs01 = Computer::new("FS01");
    fs01.reachable_445 = true;
    fs01.operating_system = Some("Windows Server 2022".into());
    let mut fs02 = Computer::new("FS02");
    fs02.reachable_445 = true;
    fs02.operating_system = Some("Windows Server 2019".into());

    let shares = vec![
        share(
            "FS01",
            "Finance",
            vec![
                acl("FS01", "Finance", "Everyone", "Read"),
                acl("FS01", "Finance", "DEMO\\Domain Users", "Change"),
            ],
        ),
        share(
            "FS01",
            "Public",
            vec![acl("FS01", "Public", "Authenticated Users", "Full Control")],
        ),
        share(
            "FS02",
            "Backups",
            vec![acl("FS02", "Backups", "BUILTIN\\Users", "Read")],
        ),
        share(
            "FS02",
            "Deploy",
            vec![acl("FS02", "Deploy", "Everyone", "Change")],
        ),
        // Same share name + identical file listing as FS01\Finance: drives the
        // "replicated exposed shares" and "folder groups" insight columns.
        share(
            "FS02",
            "Finance",
            vec![acl("FS02", "Finance", "Everyone", "Read")],
        ),
    ];

    let findings = vec![
        finding("FS01", "Finance", "Everyone", "Read", RiskLevel::ExcessiveRead, "Broad trustee 'Everyone' granted 'Read'"),
        finding("FS01", "Finance", "DEMO\\Domain Users", "Change", RiskLevel::ExcessiveWrite, "Broad trustee 'Domain Users' granted 'Change'"),
        finding("FS01", "Public", "Authenticated Users", "Full Control", RiskLevel::ExcessiveWrite, "Broad trustee 'Authenticated Users' granted write"),
        finding("FS02", "Deploy", "Everyone", "Change", RiskLevel::HighRisk, "Writable share contains an executable/script (planting/tampering risk)"),
        finding("FS02", "Backups", "BUILTIN\\Users", "Read", RiskLevel::ExcessiveRead, "Recovered credential (gpp-cpassword) in share readable by broad trustee 'BUILTIN\\Users'"),
        finding("FS02", "Finance", "Everyone", "Read", RiskLevel::ExcessiveRead, "Broad trustee 'Everyone' granted 'Read'"),
    ];

    let file =
        |computer: &str, share: &str, rel: &str, modified: &str, interesting: Option<&str>| {
            FileEntry {
                computer: computer.into(),
                share_name: share.into(),
                unc_path: format!("\\\\{computer}\\{share}\\{}", rel.trim_start_matches('\\')),
                relative_path: rel.into(),
                is_dir: false,
                size: 4096,
                created: Some("2021-03-15 08:00:00".into()),
                modified: Some(modified.into()),
                accessed: None,
                interesting: interesting.is_some(),
                interest_reason: interesting.map(|s| s.to_string()),
                owner: None,
                group: None,
                ntfs_acls: Vec::new(),
                content: None,
            }
        };
    let files = vec![
        file(
            "FS02",
            "Deploy",
            "\\agent.exe",
            "2026-11-30 10:00:00",
            Some("Executable"),
        ),
        // FS01\Finance and FS02\Finance share an identical listing -> one folder group.
        file(
            "FS01",
            "Finance",
            "\\budget.xlsx",
            "2026-12-01 08:30:00",
            None,
        ),
        file(
            "FS01",
            "Finance",
            "\\notes.txt",
            "2023-02-14 12:00:00",
            None,
        ),
        file(
            "FS02",
            "Finance",
            "\\budget.xlsx",
            "2026-12-01 08:30:00",
            None,
        ),
        file(
            "FS02",
            "Finance",
            "\\notes.txt",
            "2019-05-01 09:00:00",
            None,
        ),
    ];

    let secrets = vec![SecretFinding {
        computer: "FS02".into(),
        share_name: "Backups".into(),
        relative_path: "\\gpp\\Groups.xml".into(),
        unc_path: "\\\\FS02\\Backups\\gpp\\Groups.xml".into(),
        kind: "gpp-cpassword".into(),
        username: Some("svc_backup".into()),
        secret: Some("Local*P4ssword!".into()),
        note: None,
        decrypted: true,
    }];

    let mut results = ScanResults {
        domain: Some("demo.local".into()),
        computers: vec![fs01, fs02],
        shares,
        files,
        findings,
        secrets,
        content_matches: Vec::new(),
        share_profiles: Vec::new(),
        started: "2026-12-07 09:00:00".into(),
        finished: "2026-12-07 09:00:12".into(),
    };
    // Populate the deterministic share profiles so the sample dashboard shows the Share Profiles tab.
    results.share_profiles =
        overshared::share_profile::compute(&results, &overshared::share_profile::NoopEnricher);

    let dir = std::path::Path::new(&out);
    let insights = overshared::insights::compute(&results);
    report::write_all(dir, &results, &insights, None).expect("write report");
    println!(
        "wrote sample dashboard to {}",
        dir.join("OverSharedReport.html").display()
    );
}
