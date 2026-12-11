//! Live AS-REQ → TGT (and optional TGS-REQ → service ticket) probe against a real KDC.
//!
//!   cargo run -p sm-krb --example get_tgt -- <kdc-host> <realm> <username> <password> [spn]
//!
//! With a 6th arg like `cifs/host.realm`, it also runs a TGS-REQ for that SPN. Used to
//! interop-verify the crypto core (chunk 34) against a live Active Directory KDC.

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 && args.len() != 6 {
        eprintln!("usage: get_tgt <kdc-host> <realm> <username> <password> [spn]");
        std::process::exit(2);
    }
    let (kdc, realm, user, pass) = (&args[1], &args[2], &args[3], &args[4]);
    eprintln!("[*] AS-REQ to {kdc} for {user}@{realm} ...");
    let tgt = match sm_krb::get_tgt(kdc, realm, user, pass) {
        Ok(tgt) => {
            println!("OK: TGT obtained for {}@{}", tgt.client, tgt.realm);
            println!(
                "    session key: etype {} ({} bytes)",
                tgt.session_key.etype.id(),
                tgt.session_key.bytes.len()
            );
            println!("    ticket: {} bytes of DER", tgt.ticket.len());
            tgt
        }
        Err(e) => {
            println!("FAIL (AS): {e}");
            std::process::exit(1);
        }
    };

    if let Some(spn) = args.get(5) {
        let parts: Vec<&str> = spn.splitn(2, '/').collect();
        eprintln!("[*] TGS-REQ for {spn} ...");
        match sm_krb::get_service_ticket(kdc, &tgt, &parts) {
            Ok(st) => {
                println!("OK: service ticket for {}", st.service);
                println!(
                    "    session key: etype {} ({} bytes)",
                    st.session_key.etype.id(),
                    st.session_key.bytes.len()
                );
                println!("    ticket: {} bytes of DER", st.ticket.len());
                // Kerberoast: the crackable $krb5tgs$ hash extracted from this ticket's enc-part.
                match sm_krb::krb5tgs_hash(&st.ticket, user, realm, spn) {
                    Ok(h) => println!("    krb5tgs: {h}"),
                    Err(e) => println!("    krb5tgs: (extract failed: {e})"),
                }
            }
            Err(e) => {
                println!("FAIL (TGS): {e}");
                std::process::exit(1);
            }
        }
    }
}
