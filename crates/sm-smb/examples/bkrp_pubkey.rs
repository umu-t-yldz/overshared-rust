//! Live: query the DC's DPAPI domain backup-key GUID via MS-BKRP (BackuprKey, action
//! RETRIEVE_BACKUP_KEY_GUID) over a sealed `\protected_storage` pipe. Confirms the BackupKey
//! Remote Protocol is reachable over the Kerberos-sealed DCERPC transport.
//!
//!   SMB_PASS=<pw> cargo run -p sm-smb --example bkrp_guid -- <kdc> <realm> <username> <target-fqdn>

use std::time::Duration;

use sm_smb::{bkrp, ops, session, transport::Connection};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!("usage: SMB_PASS=<pw> bkrp_guid <kdc> <realm> <username> <target-fqdn>");
        std::process::exit(64);
    }
    let (kdc, realm, user, target) = (&args[1], &args[2], &args[3], &args[4]);
    let pw = std::env::var("SMB_PASS").expect("set SMB_PASS");

    let tgt = sm_krb::get_tgt(kdc, realm, user, &pw).expect("get_tgt");
    let st_smb = sm_krb::get_service_ticket(kdc, &tgt, &["cifs", target]).expect("st smb");
    let st_rpc = sm_krb::get_service_ticket(kdc, &tgt, &["cifs", target]).expect("st rpc");

    let mut conn = Connection::connect(target, Duration::from_secs(5))
        .await
        .expect("connect");
    conn.negotiate().await.expect("negotiate");
    session::kerberos_login(&mut conn, &tgt, &st_smb)
        .await
        .expect("kerberos SMB login");

    let unc = format!("\\\\{target}\\IPC$");
    let tree = ops::tree_connect(&mut conn, &unc).await.expect("tree IPC$");

    match bkrp::retrieve_backup_pubkey(&mut conn, tree.tree_id, &tgt, &st_rpc).await {
        Ok(der) => {
            let is_der_seq = der.first() == Some(&0x30);
            println!(
                "MS-BKRP OK: domain backup PUBLIC key = {} bytes, DER X.509 cert = {}",
                der.len(),
                is_der_seq
            );
            println!("BackupKey Remote Protocol reachable over the sealed pipe.");
        }
        Err(e) => {
            eprintln!("FAIL: {e}");
            std::process::exit(2);
        }
    }

    // Optional: exercise the RESTORE wire path. A dummy (non-masterkey) blob is expected to be
    // rejected by the server's crypto with a status (NOT an NDR BAD_STUB fault) — that confirms the
    // request marshalling dispatches. A real end-to-end decrypt needs a harvested domain-user
    // master-key blob (deferred). Fresh service ticket so the AP-REQ doesn't replay-collide.
    if std::env::var_os("RESTORE_TEST").is_some() {
        let st2 = sm_krb::get_service_ticket(kdc, &tgt, &["cifs", target]).expect("st restore");
        let dummy = vec![0u8; 32];
        eprintln!(
            "[*] RESTORE dispatch test with a {}-byte dummy blob ...",
            dummy.len()
        );
        match bkrp::restore_secret(&mut conn, tree.tree_id, &tgt, &st2, &dummy).await {
            Ok(out) => println!(
                "RESTORE returned {} bytes (unexpected for a dummy blob)",
                out.len()
            ),
            Err(e) => println!("RESTORE dispatch result: {e}"),
        }
    }

    let _ = ops::tree_disconnect(&mut conn, tree.tree_id).await;
}
