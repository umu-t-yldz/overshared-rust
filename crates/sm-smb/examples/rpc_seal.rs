//! Live proof of DCERPC packet privacy (Kerberos sign + seal over a named pipe):
//! AS-REQ → 2× TGS-REQ for `cifs/<target>` → Kerberos SMB SESSION_SETUP → tree-connect IPC$ →
//! sealed BIND to `\lsarpc` → sealed `LsarOpenPolicy2`. A valid policy handle + status 0 proves the
//! server decrypted our sealed request stub and sealed its reply back.
//!
//!   SMB_PASS=<pw> cargo run -p sm-smb --example rpc_seal -- <kdc> <realm> <username> <target-fqdn>

use std::time::Duration;

use sm_smb::{ops, rpcauth::SealedRpc, session, transport::Connection};

/// lsarpc interface UUID (12345778-1234-abcd-ef00-0123456789ab) v0.0, wire-encoded.
const LSARPC_UUID: [u8; 16] = [
    0x78, 0x57, 0x34, 0x12, 0x34, 0x12, 0xcd, 0xab, 0xef, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
];
const OPNUM_LSAR_OPEN_POLICY2: u16 = 44;
/// MAXIMUM_ALLOWED — let the DA session open the policy with whatever rights it has (incl. the
/// GET_PRIVATE_INFORMATION needed later for backup-key retrieval).
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

/// `LsarOpenPolicy2` IN stub: NULL SystemName, zeroed ObjectAttributes, DesiredAccess.
fn open_policy2_stub(access: u32) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend_from_slice(&0u32.to_le_bytes()); // SystemName: unique ptr = NULL
    for _ in 0..6 {
        s.extend_from_slice(&0u32.to_le_bytes()); // ObjectAttributes inner fields
    }
    s.extend_from_slice(&access.to_le_bytes());
    s
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!("usage: SMB_PASS=<pw> rpc_seal <kdc> <realm> <username> <target-fqdn>");
        std::process::exit(64);
    }
    let (kdc, realm, user, target) = (&args[1], &args[2], &args[3], &args[4]);
    let pw = std::env::var("SMB_PASS").expect("set SMB_PASS");

    let tgt = sm_krb::get_tgt(kdc, realm, user, &pw).expect("get_tgt");
    // Two independent cifs/<target> tickets: one for SMB SESSION_SETUP, one for the RPC bind, so
    // their AP-REQ authenticators never collide in the KDC replay cache.
    let st_smb = sm_krb::get_service_ticket(kdc, &tgt, &["cifs", target]).expect("st smb");
    let st_rpc = sm_krb::get_service_ticket(kdc, &tgt, &["cifs", target]).expect("st rpc");
    eprintln!(
        "[*] got TGT + 2 service tickets (etype {})",
        st_smb.session_key.etype.id()
    );

    let mut conn = Connection::connect(target, Duration::from_secs(5))
        .await
        .expect("connect");
    let neg = conn.negotiate().await.expect("negotiate");
    eprintln!("[*] negotiated dialect 0x{:04x}", neg.dialect);
    session::kerberos_login(&mut conn, &tgt, &st_smb)
        .await
        .expect("kerberos SMB login");
    eprintln!(
        "[*] SMB session 0x{:x} ({})",
        conn.session_id,
        if conn.cryptor.is_some() {
            "encrypted"
        } else if conn.signer.is_some() {
            "signed"
        } else {
            "plain"
        }
    );

    let unc = format!("\\\\{target}\\IPC$");
    let tree = ops::tree_connect(&mut conn, &unc).await.expect("tree IPC$");

    eprintln!("[*] sealed BIND to \\lsarpc ...");
    let mut rpc = SealedRpc::open(
        &mut conn,
        tree.tree_id,
        "lsarpc",
        &LSARPC_UUID,
        0,
        &tgt,
        &st_rpc,
    )
    .await
    .expect("sealed bind");
    eprintln!("[*] BIND_ACK accepted; calling sealed LsarOpenPolicy2 ...");

    let resp = rpc
        .call(
            &mut conn,
            OPNUM_LSAR_OPEN_POLICY2,
            &open_policy2_stub(MAXIMUM_ALLOWED),
        )
        .await
        .expect("sealed LsarOpenPolicy2");

    if resp.len() < 24 {
        eprintln!("FAIL: short response ({} bytes)", resp.len());
        std::process::exit(2);
    }
    let status = u32::from_le_bytes([resp[20], resp[21], resp[22], resp[23]]);
    let handle = &resp[..20];
    let nonzero = handle.iter().any(|&b| b != 0);
    println!("SEALED RPC OK: LsarOpenPolicy2 status=0x{status:08x} handle_nonzero={nonzero}");
    if status != 0 || !nonzero {
        eprintln!("FAIL: open policy did not return a usable handle");
        std::process::exit(2);
    }
    println!("DCERPC packet privacy (Kerberos sign+seal) VERIFIED end-to-end.");

    rpc.close(&mut conn).await;
    let _ = ops::tree_disconnect(&mut conn, tree.tree_id).await;
}
