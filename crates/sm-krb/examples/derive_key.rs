//! Derive a user's long-term Kerberos key from a password (via the KDC's advertised salt/etype),
//! printing `<etype-id> <hex-key>`. Useful to obtain a key for pass-the-key (`--aes-key`) testing.
//!
//!   cargo run -p sm-krb --example derive_key -- <kdc-host> <realm> <username> <password>

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        eprintln!("usage: derive_key <kdc-host> <realm> <username> <password>");
        std::process::exit(2);
    }
    let (kdc, realm, user, pass) = (&args[1], &args[2], &args[3], &args[4]);
    match sm_krb::derive_user_key(kdc, realm, user, pass) {
        Ok(key) => {
            let hex: String = key.bytes.iter().map(|b| format!("{b:02x}")).collect();
            println!("{} {hex}", key.etype.id());
            eprintln!(
                "[*] etype {} ({} bytes) long-term key for {user}@{realm}",
                key.etype.id(),
                key.bytes.len()
            );
        }
        Err(e) => {
            eprintln!("FAIL: {e}");
            std::process::exit(1);
        }
    }
}
