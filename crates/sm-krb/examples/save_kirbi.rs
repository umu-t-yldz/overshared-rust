//! Obtain a TGT from a real KDC (AS-REQ) and write it out as a `.kirbi` (KRB-CRED) for
//! pass-the-ticket — the on-disk form `--ticket` consumes and that Rubeus/mimikatz interoperate
//! with.
//!
//!   cargo run -p sm-krb --example save_kirbi -- <kdc-host> <realm> <username> <password> <out.kirbi>

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 6 {
        eprintln!("usage: save_kirbi <kdc-host> <realm> <username> <password> <out.kirbi>");
        std::process::exit(2);
    }
    let (kdc, realm, user, pass, out) = (&args[1], &args[2], &args[3], &args[4], &args[5]);
    eprintln!("[*] AS-REQ to {kdc} for {user}@{realm} ...");
    let tgt = match sm_krb::get_tgt(kdc, realm, user, pass) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("FAIL (AS): {e}");
            std::process::exit(1);
        }
    };
    let kirbi = sm_krb::build_kirbi(&tgt);
    if let Err(e) = std::fs::write(out, &kirbi) {
        eprintln!("FAIL (write {out}): {e}");
        std::process::exit(1);
    }
    println!(
        "OK: wrote {}-byte .kirbi TGT for {}@{} to {out}",
        kirbi.len(),
        tgt.client,
        tgt.realm
    );
}
