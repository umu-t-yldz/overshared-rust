//! Manual live-auth harness for the pure-Rust SMB2 + NTLMv2 stack.
//!
//!   smbauth hash <password>              # print the NT hash (for pass-the-hash testing)
//!   smbauth <host> <DOMAIN\user>         # authenticate; password via SMB_PASS, or hash via SMB_HASH
//!
//! Prints `AUTH OK` + session id on success, or `AUTH FAIL: <reason>` and exits non-zero.

use std::time::Duration;

use sm_auth::{Credential, NtHash, Principal, Secret};
use sm_smb::{ntlm, ops, sd, session, srvsvc, transport::Connection};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "hash" {
        let h = ntlm::nt_hash(&args[2]);
        println!(
            "{}",
            h.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        return;
    }
    if args.len() < 3 {
        eprintln!("usage: smbauth <host> <DOMAIN\\user>  (SMB_PASS or SMB_HASH in env)");
        std::process::exit(64);
    }
    let host = &args[1];
    let principal = Principal::parse(&args[2]).expect("bad principal");

    let cred = if let Ok(h) = std::env::var("SMB_HASH") {
        Credential::NtlmHash {
            principal,
            nt: NtHash::parse(&h).expect("bad hash"),
        }
    } else {
        let pw = std::env::var("SMB_PASS").expect("set SMB_PASS or SMB_HASH");
        Credential::Password {
            principal,
            password: Secret::new(pw),
        }
    };
    eprintln!("auth method: {}", cred.label());

    let mut conn = Connection::connect(host, Duration::from_secs(3))
        .await
        .expect("connect");
    let neg = conn.negotiate().await.expect("negotiate");
    eprintln!(
        "negotiated dialect 0x{:04x}, cipher 0x{:04x}",
        neg.dialect, neg.cipher
    );

    // Opt into SMB3 encryption with SMB_ENCRYPT=1 (requires a 3.1.1 session that agreed AES-128-GCM).
    if std::env::var("SMB_ENCRYPT").is_ok() {
        conn.want_encryption = true;
    }

    match session::authenticate(&mut conn, &cred).await {
        Ok(()) => println!(
            "AUTH OK session_id=0x{:x} protection={}",
            conn.session_id,
            if conn.cryptor.is_some() {
                "ENCRYPTED(AES-128-GCM)"
            } else if conn.signer.is_some() {
                "SIGNED"
            } else {
                "none"
            }
        ),
        Err(e) => {
            eprintln!("AUTH FAIL: {e}");
            std::process::exit(2);
        }
    }

    // Optional 3rd arg: "shares" enumerates via DCERPC srvsvc; anything else tree-connects to it.
    if let Some(what) = args.get(3) {
        if what == "shares" {
            let unc = format!("\\\\{host}\\IPC$");
            let tree = ops::tree_connect(&mut conn, &unc).await.expect("tree IPC$");
            let cli = srvsvc::SrvsvcClient::open(&mut conn, tree.tree_id)
                .await
                .expect("srvsvc bind");
            match cli.enum_shares(&mut conn).await {
                Ok(shares) => {
                    println!("SHARES ({}):", shares.len());
                    for s in &shares {
                        println!(
                            "  {:<20} type=0x{:08x} special={} remark={:?}",
                            s.netname,
                            s.share_type,
                            s.is_special(),
                            s.remark
                        );
                        // Share DACL (level 502; requires admin).
                        match cli.share_dacl(&mut conn, &s.netname).await {
                            Ok(aces) if !aces.is_empty() => {
                                for a in &aces {
                                    let who = sd::well_known_name(&a.sid).unwrap_or(&a.sid);
                                    println!(
                                        "      {} {:<20} {} (0x{:08x})",
                                        if a.allow { "ALLOW" } else { "DENY " },
                                        who,
                                        sd::mask_to_right(a.mask),
                                        a.mask
                                    );
                                }
                            }
                            Ok(_) => println!("      (no ACL / access denied to level 502)"),
                            Err(e) => println!("      (ACL error: {e})"),
                        }
                    }
                }
                Err(e) => {
                    eprintln!("ENUM FAIL: {e}");
                    std::process::exit(4);
                }
            }
            cli.close(&mut conn).await;
            let _ = ops::tree_disconnect(&mut conn, tree.tree_id).await;
        } else if what == "ls" {
            let share = args.get(4).expect("usage: ... ls <share>");
            let unc = format!("\\\\{host}\\{share}");
            let tree = ops::tree_connect(&mut conn, &unc).await.expect("tree");
            use sm_smb::wire::create;
            let subpath = args.get(5).map(|s| s.as_str()).unwrap_or("");
            let dir = ops::open(
                &mut conn,
                tree.tree_id,
                subpath,
                create::FILE_LIST_DIRECTORY | create::FILE_READ_ATTRIBUTES,
                create::FILE_DIRECTORY_FILE,
            )
            .await
            .expect("open dir");
            let entries = ops::list_directory(&mut conn, tree.tree_id, dir)
                .await
                .expect("list");
            println!("LS {unc} ({} entries):", entries.len());
            for e in &entries {
                println!(
                    "  {} {:<30} {} bytes",
                    if e.is_dir() { "d" } else { "-" },
                    e.name,
                    e.size
                );
            }
            let _ = ops::close(&mut conn, tree.tree_id, dir).await;
            let _ = ops::tree_disconnect(&mut conn, tree.tree_id).await;
        } else if what == "cat" {
            let share = args.get(4).expect("usage: ... cat <share> <path>");
            let path = args.get(5).expect("usage: ... cat <share> <path>");
            let unc = format!("\\\\{host}\\{share}");
            let tree = ops::tree_connect(&mut conn, &unc).await.expect("tree");
            let data = ops::read_file(&mut conn, tree.tree_id, path, 1 << 20)
                .await
                .expect("read");
            println!("CAT {unc}\\{path} ({} bytes):", data.len());
            println!("{}", String::from_utf8_lossy(&data));
            let _ = ops::tree_disconnect(&mut conn, tree.tree_id).await;
        } else {
            let unc = format!("\\\\{host}\\{what}");
            match ops::tree_connect(&mut conn, &unc).await {
                Ok(t) => {
                    println!(
                        "TREE OK {unc} tree_id=0x{:x} type={} maximal_access=0x{:08x}",
                        t.tree_id, t.share_type, t.maximal_access
                    );
                    let _ = ops::tree_disconnect(&mut conn, t.tree_id).await;
                }
                Err(e) => {
                    eprintln!("TREE FAIL {unc}: {e}");
                    std::process::exit(3);
                }
            }
        }
    }
}
