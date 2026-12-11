//! Live end-to-end Kerberos SMB auth: AS-REQ → TGS-REQ for `cifs/<target>` → SPNEGO AP-REQ in
//! SESSION_SETUP → enumerate shares. No password crosses the SMB wire.
//!
//!   SMB_PASS=<pw> cargo run -p sm-smb --example kerb_smb -- <kdc> <realm> <username> <target-fqdn>
//!
//! `<target-fqdn>` must be the SPN host (e.g. ShareMapperWindows.lab.local), reachable by that name
//! and matching the issued `cifs/<target-fqdn>` ticket.

use std::time::Duration;

use sm_smb::{ops, sd, session, srvsvc, transport::Connection};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!("usage: SMB_PASS=<pw> kerb_smb <kdc> <realm> <username> <target-fqdn>");
        std::process::exit(64);
    }
    let (kdc, realm, user, target) = (&args[1], &args[2], &args[3], &args[4]);
    let pw = std::env::var("SMB_PASS").expect("set SMB_PASS");

    // 1) AS-REQ -> TGT, 2) TGS-REQ -> cifs/<target> service ticket.
    eprintln!("[*] AS-REQ to {kdc} for {user}@{realm}");
    let tgt = sm_krb::get_tgt(kdc, realm, user, &pw).expect("get_tgt");
    eprintln!("[*] TGS-REQ for cifs/{target}");
    let st = sm_krb::get_service_ticket(kdc, &tgt, &["cifs", target]).expect("get_service_ticket");
    eprintln!(
        "[*] service ticket: etype {} ({} bytes), {}-byte ticket",
        st.session_key.etype.id(),
        st.session_key.bytes.len(),
        st.ticket.len()
    );

    // 3) Connect + NEGOTIATE + Kerberos SESSION_SETUP (SPNEGO AP-REQ built internally).
    let mut conn = Connection::connect(target, Duration::from_secs(5))
        .await
        .expect("connect");
    let neg = conn.negotiate().await.expect("negotiate");
    eprintln!("[*] negotiated dialect 0x{:04x}", neg.dialect);
    match session::kerberos_login(&mut conn, &tgt, &st).await {
        Ok(()) => println!(
            "KERBEROS AUTH OK session_id=0x{:x} protection={}",
            conn.session_id,
            if conn.cryptor.is_some() {
                "ENCRYPTED"
            } else if conn.signer.is_some() {
                "SIGNED"
            } else {
                "none"
            }
        ),
        Err(e) => {
            eprintln!("KERBEROS AUTH FAIL: {e}");
            std::process::exit(2);
        }
    }

    // 5) Enumerate shares over the Kerberos-authenticated, signed session.
    let unc = format!("\\\\{target}\\IPC$");
    let tree = ops::tree_connect(&mut conn, &unc).await.expect("tree IPC$");
    let cli = srvsvc::SrvsvcClient::open(&mut conn, tree.tree_id)
        .await
        .expect("srvsvc bind");
    let shares = cli.enum_shares(&mut conn).await.expect("enum");
    println!("SHARES ({}):", shares.len());
    for s in &shares {
        print!("  {:<18} type=0x{:08x}", s.netname, s.share_type);
        match cli.share_dacl(&mut conn, &s.netname).await {
            Ok(aces) if !aces.is_empty() => {
                let who: Vec<String> = aces
                    .iter()
                    .map(|a| sd::well_known_name(&a.sid).unwrap_or(&a.sid).to_string())
                    .collect();
                println!("  acl=[{}]", who.join(", "));
            }
            _ => println!(),
        }
    }
    cli.close(&mut conn).await;
    let _ = ops::tree_disconnect(&mut conn, tree.tree_id).await;
}
