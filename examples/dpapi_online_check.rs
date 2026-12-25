//! Live round-trip check for the MS-BKRP domain-key RESTORE recovery path (roadmap M-v2.3):
//! parse a DPAPI master-key file, hand its domain-backup secret to the DC, and confirm the
//! recovered master key decrypts a DPAPI blob. For authorized testing against a lab DC.
//!
//!   SMB_PASS=<pw> cargo run -p overshared --example dpapi_online_check -- \
//!       <masterkey-file> <blob-hex> <dc-fqdn> <realm> <username>
//!
//! `<dc-fqdn>` is the DC's Kerberos SPN host (used as both the KDC and the sealed-RPC target).

use overshared::dpapi_online::{self, DcAuth};
use sm_secrets::dpapi::{DpapiBlob, MasterKeyFile, Resolver};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn main() {
    env_logger::Builder::from_default_env()
        .filter_level(log::LevelFilter::Info)
        .init();
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 6 {
        eprintln!(
            "usage: SMB_PASS=<pw> dpapi_online_check <mkfile> <blob-hex> <dc-fqdn> <realm> <user>"
        );
        std::process::exit(64);
    }
    let (mkfile, blob_hex, dc, realm, user) = (&a[1], &a[2], &a[3], &a[4], &a[5]);
    let pw = std::env::var("SMB_PASS").expect("set SMB_PASS");

    let mk_raw = std::fs::read(mkfile).expect("read master-key file");
    let mkf = MasterKeyFile::parse(&mk_raw).expect("parse master-key file");
    let dk = mkf
        .domain_key
        .as_ref()
        .expect("master-key file has a DomainKey");
    println!(
        "[*] master-key file GUID {} — DomainKey secret {} bytes",
        mkf.guid,
        dk.secret.len()
    );

    let auth = DcAuth {
        dc: dc.clone(),
        realm: realm.clone(),
        username: user.clone(),
        password: pw,
    };
    let recovered =
        dpapi_online::recover(&auth, &[(mkf.guid.clone(), dk.secret.clone())]).expect("recover");
    if recovered.is_empty() {
        eprintln!("[-] DC returned no master key (RESTORE failed) — see warnings");
        std::process::exit(2);
    }
    let (_, mk) = &recovered[0];
    println!("[+] DC RESTORE recovered a {}-byte master key", mk.len());

    let blob = unhex(blob_hex);
    let parsed = DpapiBlob::parse(&blob).expect("parse blob");
    println!(
        "[*] blob references master-key GUID {}",
        parsed.masterkey_guid()
    );

    let mut r = Resolver::new();
    r.add_resolved(mkf.guid.clone(), mk.clone());
    match r.decrypt_blob(&blob, None) {
        Some(d) => {
            println!(
                "[+] decrypted {} byte(s), signature {}",
                d.plaintext.len(),
                if d.verified { "VERIFIED" } else { "unverified" }
            );
            println!("[+] plaintext = {}", String::from_utf8_lossy(&d.plaintext));
        }
        None => {
            eprintln!("[-] recovered master key did NOT decrypt the blob");
            std::process::exit(3);
        }
    }
}
