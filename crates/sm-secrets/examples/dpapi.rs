//! Offline DPAPI decryption CLI: unseal a DPAPI-protected blob, either directly from a known
//! 64-byte master key, or by decrypting a master-key file first with the user's credential.
//!
//! Examples:
//!   # Decrypt a master-key file with a precomputed 20-byte DPAPI user key, print the master key
//!   dpapi --masterkey <file> --userkey <40-hex>
//!
//!   # Full chain: master-key file + account SID + password, then decrypt a protected blob
//!   dpapi --masterkey <file> --sid <SID> --password <pw> --blob <file> [--entropy <str>]
//!
//!   # Pass-the-hash: use an NT hash instead of the password
//!   dpapi --masterkey <file> --sid <SID> --nthash <32-hex> --blob <file>
//!
//!   # Direct: decrypt a blob from an already-recovered 64-byte master key
//!   dpapi --blob <file> --key <128-hex> [--entropy <str>]
//!
//!   # Harvest: point at a Protect directory, auto-pick the master key for the blob's GUID
//!   dpapi --protect-dir <dir> --sid <SID> --password <pw> --blob <file> [--entropy <str>]

use sm_secrets::dpapi::{
    derive_keys_from_password, derive_keys_from_userkey, is_masterkey_filename, DpapiBlob,
    MasterKeyFile, Resolver,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut opt: HashMap<String, String> = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(name) = a.strip_prefix("--") {
            let val = args.get(i + 1).cloned().unwrap_or_default();
            opt.insert(name.to_string(), val);
            i += 2;
        } else {
            eprintln!("unexpected argument: {a}");
            std::process::exit(2);
        }
    }

    let entropy = opt.get("entropy").map(|s| s.as_bytes().to_vec());

    // Harvest mode: build a resolver from every master-key file under a directory, then let it
    // auto-select the master key that matches the blob's GUID.
    if let Some(dir) = opt.get("protect-dir") {
        resolve_from_protect_dir(&opt, dir, entropy.as_deref());
        return;
    }

    // Resolve the 64-byte master key, either directly or by decrypting a master-key file.
    let master_key: Vec<u8> = if let Some(hex) = opt.get("key") {
        unhex(hex).unwrap_or_else(|| fail("--key is not valid hex"))
    } else if let Some(mk_path) = opt.get("masterkey") {
        let raw = std::fs::read(mk_path).unwrap_or_else(|e| fail(&format!("read {mk_path}: {e}")));
        let mkf =
            MasterKeyFile::parse(&raw).unwrap_or_else(|| fail("could not parse master-key file"));
        let mk = mkf
            .masterkey
            .unwrap_or_else(|| fail("master-key file has no master key"));
        println!("master-key file GUID: {}", mkf.guid);

        let candidates = candidate_keys(&opt);
        if candidates.is_empty() {
            fail("provide one of --password, --userkey, or --nthash to decrypt the master key");
        }
        let mut found = None;
        for (label, key) in &candidates {
            if let Some(k) = mk.decrypt(key) {
                println!("master key decrypted via {label}");
                found = Some(k);
                break;
            }
        }
        let k = found.unwrap_or_else(|| {
            fail("no supplied credential decrypted the master key (wrong password/hash/SID?)")
        });
        println!("master key: {}", hex(&k));
        k
    } else {
        fail("provide --key <hex> or --masterkey <file> (+ credential)");
    };

    // If a blob was given, decrypt it; otherwise we are done (master-key-only mode).
    let Some(blob_path) = opt.get("blob") else {
        return;
    };
    let raw = std::fs::read(blob_path).unwrap_or_else(|e| fail(&format!("read {blob_path}: {e}")));
    let blob = DpapiBlob::parse(&raw).unwrap_or_else(|| fail("could not parse DPAPI blob"));
    println!("blob wants master key GUID: {}", blob.masterkey_guid());
    let d = blob
        .decrypt(&master_key, entropy.as_deref())
        .unwrap_or_else(|| fail("blob decryption failed (wrong master key or entropy)"));
    println!("signature verified: {}", d.verified);
    println!("plaintext: {}", render(&d.plaintext));
}

/// Harvest every master-key file under `dir`, unseal what the supplied credential can, then
/// decrypt the `--blob` by auto-selecting the master key matching its GUID.
fn resolve_from_protect_dir(opt: &HashMap<String, String>, dir: &str, entropy: Option<&[u8]>) {
    let candidates = candidate_keys(opt);
    if candidates.is_empty() {
        fail("--protect-dir needs a credential: --password (+--sid), --nthash (+--sid), or --userkey");
    }
    let user_keys: Vec<Vec<u8>> = candidates.into_iter().map(|(_, k)| k).collect();

    let files = harvest_masterkey_files(Path::new(dir));
    let mut resolver = Resolver::new();
    for path in &files {
        match std::fs::read(path) {
            Ok(raw) => {
                if resolver.add_masterkey_file(&raw, &user_keys) {
                    println!("unsealed master-key file {}", path.display());
                }
            }
            Err(e) => eprintln!("warn: read {}: {e}", path.display()),
        }
    }
    println!(
        "harvested {} master-key file(s), unsealed {}",
        files.len(),
        resolver.len()
    );

    // Without a blob, harvesting alone is useful — report the recovered master keys and stop.
    let Some(blob_path) = opt.get("blob") else {
        if resolver.is_empty() {
            fail("no master key was unsealed (wrong credential/SID?)");
        }
        return;
    };
    let raw = std::fs::read(blob_path).unwrap_or_else(|e| fail(&format!("read {blob_path}: {e}")));
    let guid = DpapiBlob::parse(&raw)
        .unwrap_or_else(|| fail("could not parse DPAPI blob"))
        .masterkey_guid();
    println!("blob wants master key GUID: {guid}");
    let d = resolver
        .decrypt_blob(&raw, entropy)
        .unwrap_or_else(|| fail("no harvested master key could unseal the blob (wrong cred/SID?)"));
    println!("signature verified: {}", d.verified);
    println!("plaintext: {}", render(&d.plaintext));
}

/// Recursively collect files whose name is a DPAPI master-key GUID (depth-capped, symlink-safe).
fn harvest_masterkey_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 8 {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push((path, depth + 1));
            } else if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if is_masterkey_filename(name) {
                    out.push(path);
                }
            }
        }
    }
    out
}

/// Build the candidate user keys from whatever credential was supplied.
fn candidate_keys(opt: &HashMap<String, String>) -> Vec<(String, Vec<u8>)> {
    let sid = opt.get("sid");
    let mut out = Vec::new();
    if let Some(pw) = opt.get("password") {
        let sid = sid.unwrap_or_else(|| fail("--password requires --sid"));
        for (n, k) in derive_keys_from_password(sid, pw).into_iter().enumerate() {
            out.push((format!("password-key#{n}"), k));
        }
    }
    if let Some(h) = opt.get("nthash") {
        let sid = sid.unwrap_or_else(|| fail("--nthash requires --sid"));
        let hash = unhex(h).unwrap_or_else(|| fail("--nthash is not valid hex"));
        for (n, k) in derive_keys_from_userkey(sid, &hash).into_iter().enumerate() {
            out.push((format!("nthash-key#{n}"), k));
        }
    }
    if let Some(uk) = opt.get("userkey") {
        let key = unhex(uk).unwrap_or_else(|| fail("--userkey is not valid hex"));
        out.push(("userkey".to_string(), key));
    }
    out
}

fn render(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        if s.chars()
            .all(|c| !c.is_control() || c == '\n' || c == '\r' || c == '\t')
        {
            return s.to_string();
        }
    }
    // Try UTF-16LE (common for Windows-stored strings).
    if bytes.len().is_multiple_of(2) {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        if let Ok(s) = String::from_utf16(&units) {
            if s.chars()
                .all(|c| !c.is_control() || c == '\n' || c == '\r' || c == '\t')
            {
                return format!("{} (utf-16le)", s.trim_end_matches('\0'));
            }
        }
    }
    format!("{} (hex, non-text)", hex(bytes))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn fail(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2);
}
