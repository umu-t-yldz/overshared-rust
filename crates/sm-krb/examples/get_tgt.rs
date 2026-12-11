//! Live AS-REQ → TGT probe against a real KDC.
//!
//!   cargo run -p sm-krb --example get_tgt -- <kdc-host> <realm> <username> <password>
//!
//! Prints the TGT session-key etype + length and the TGT ticket size on success; the KDC error on
//! failure. Used to interop-verify the crypto core (chunk 34) against a live Active Directory KDC.

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        eprintln!("usage: get_tgt <kdc-host> <realm> <username> <password>");
        std::process::exit(2);
    }
    let (kdc, realm, user, pass) = (&args[1], &args[2], &args[3], &args[4]);
    eprintln!("[*] AS-REQ to {kdc} for {user}@{realm} ...");
    match sm_krb::get_tgt(kdc, realm, user, pass) {
        Ok(tgt) => {
            println!("OK: TGT obtained for {}@{}", tgt.client, tgt.realm);
            println!(
                "    session key: etype {} ({} bytes)",
                tgt.session_key.etype.id(),
                tgt.session_key.bytes.len()
            );
            println!("    ticket: {} bytes of DER", tgt.ticket.len());
        }
        Err(e) => {
            println!("FAIL: {e}");
            std::process::exit(1);
        }
    }
}
