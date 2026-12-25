//! DPAPI auto-resolution over scan results.
//!
//! This closes the loop between the crawl and the [`sm_secrets::dpapi`] engine: it harvests DPAPI
//! master-key files from the crawled files (recognized by their bare-GUID name), unseals them with
//! a supplied user credential (SID taken from each file's `...\Protect\<SID>\` path), and then
//! turns every DPAPI-`encrypted` [`SecretFinding`] (RDP `password 51:b:` blobs, PowerShell
//! `PSCredential` SecureStrings — both stored as hex) into plaintext in place.
//!
//! It is a no-op unless a credential is supplied *and* a master-key file was actually crawled
//! (master keys live under user profiles on `C$`/`ADMIN$`, so in practice this needs
//! `--crawl-admin` or a copied profile share). Wrong credential / unrelated blobs simply don't
//! resolve — nothing is fabricated, and an unverified signature is labelled as such.
//!
//! **Online (domain-wide) recovery.** For a master key that *no* local credential can unseal, the
//! DC can decrypt it server-side via MS-BKRP RESTORE: [`pending_domain_keys`] collects each
//! unresolved master key's domain-backup secret, [`crate::dpapi_online::recover`] hands those to
//! the DC over the sealed pipe and returns the cleartext master keys, and [`apply_recovered`] seeds
//! them into the resolver and re-decrypts the findings. This is gated behind `--dpapi-backupkey`.

use crate::model::{FileEntry, SecretFinding};
use sm_secrets::dpapi::{self, DpapiBlob, Resolver};

/// The user credential used to unseal harvested master keys.
pub struct DpapiCred {
    /// Forces the account SID when a master-key file's path has no `Protect\<SID>` segment.
    pub sid_override: Option<String>,
    pub password: Option<String>,
    /// NT/MD4 hash bytes (16) for pass-the-hash DPAPI, if no cleartext password.
    pub nt_hash: Option<Vec<u8>>,
}

impl DpapiCred {
    /// Whether any credential material is present (otherwise resolution is skipped entirely).
    pub fn has_secret(&self) -> bool {
        self.password.is_some() || self.nt_hash.is_some()
    }

    /// Candidate user keys for `sid` from whatever credential was supplied.
    fn user_keys(&self, sid: &str) -> Vec<Vec<u8>> {
        let mut keys = Vec::new();
        if let Some(pw) = &self.password {
            keys.extend(dpapi::derive_keys_from_password(sid, pw));
        }
        if let Some(h) = &self.nt_hash {
            keys.extend(dpapi::derive_keys_from_userkey(sid, h));
        }
        keys
    }
}

/// What a resolve pass did, for logging.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DpapiStats {
    pub harvested: usize,
    pub unsealed: usize,
    pub decrypted: usize,
}

fn base_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Extract the account SID from a path containing a `...\Protect\<SID>\<GUID>` segment.
pub(crate) fn sid_from_path(path: &str) -> Option<String> {
    let parts: Vec<&str> = path.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
    for (i, p) in parts.iter().enumerate() {
        if p.eq_ignore_ascii_case("Protect") {
            if let Some(next) = parts.get(i + 1) {
                if next.starts_with("S-1-") {
                    return Some((*next).to_string());
                }
            }
        }
    }
    None
}

fn read_bytes(f: &FileEntry) -> Option<Vec<u8>> {
    if let Some(c) = &f.content {
        return Some(c.clone());
    }
    std::fs::read(&f.unc_path).ok()
}

/// Build a resolver from every master-key file among `files`, unsealing what `cred` can.
pub fn build_resolver(files: &[FileEntry], cred: &DpapiCred) -> (Resolver, DpapiStats) {
    let mut resolver = Resolver::new();
    let mut stats = DpapiStats::default();
    for f in files {
        if f.is_dir || !dpapi::is_masterkey_filename(base_name(&f.unc_path)) {
            continue;
        }
        stats.harvested += 1;
        let Some(sid) = sid_from_path(&f.unc_path).or_else(|| cred.sid_override.clone()) else {
            continue;
        };
        let Some(raw) = read_bytes(f) else {
            continue;
        };
        if resolver.add_masterkey_file(&raw, &cred.user_keys(&sid)) {
            stats.unsealed += 1;
        }
    }
    (resolver, stats)
}

/// Collect `(master-key GUID, domain-key RESTORE secret)` for every harvested master-key file that
/// `resolver` could NOT unseal locally and that carries a domain-backup key — the inputs for the
/// online DC recovery path ([`crate::dpapi_online`]). Deduped by GUID.
pub fn pending_domain_keys(files: &[FileEntry], resolver: &Resolver) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for f in files {
        if f.is_dir || !dpapi::is_masterkey_filename(base_name(&f.unc_path)) {
            continue;
        }
        let Some(raw) = read_bytes(f) else {
            continue;
        };
        let Some(mkf) = dpapi::MasterKeyFile::parse(&raw) else {
            continue;
        };
        if resolver.masterkey(&mkf.guid).is_some() {
            continue; // already unsealed with a local credential
        }
        let Some(dk) = mkf.domain_key else {
            continue;
        };
        if seen.insert(mkf.guid.clone()) {
            out.push((mkf.guid, dk.secret));
        }
    }
    out
}

/// Seed the resolver with DC-recovered `(guid, master key)` pairs, then re-decrypt the findings.
/// Returns how many additional findings were decrypted.
pub fn apply_recovered(
    resolver: &mut Resolver,
    recovered: &[(String, Vec<u8>)],
    secrets: &mut [SecretFinding],
) -> usize {
    for (guid, key) in recovered {
        resolver.add_resolved(guid.clone(), key.clone());
    }
    apply_resolver(resolver, secrets)
}

/// Decrypt every DPAPI-`encrypted` finding the resolver can unseal, mutating it in place. Returns
/// the number decrypted.
pub fn apply_resolver(resolver: &Resolver, secrets: &mut [SecretFinding]) -> usize {
    if resolver.is_empty() {
        return 0;
    }
    let mut n = 0;
    for s in secrets.iter_mut() {
        if s.decrypted {
            continue;
        }
        let Some(secret) = s.secret.as_deref() else {
            continue;
        };
        let Some(blob) = blob_from_secret(secret) else {
            continue;
        };
        if let Some(d) = resolver.decrypt_blob(&blob, None) {
            let verified = if d.verified { "verified" } else { "unverified" };
            s.secret = Some(render_plaintext(&d.plaintext));
            s.decrypted = true;
            s.note = Some(match &s.note {
                Some(existing) => format!("{existing} (DPAPI-decrypted, {verified})"),
                None => format!("DPAPI-decrypted, {verified}"),
            });
            n += 1;
        }
    }
    n
}

/// Harvest master keys from `files`, then decrypt the DPAPI findings in `secrets`.
pub fn resolve(files: &[FileEntry], secrets: &mut [SecretFinding], cred: &DpapiCred) -> DpapiStats {
    if !cred.has_secret() {
        return DpapiStats::default();
    }
    let (resolver, mut stats) = build_resolver(files, cred);
    stats.decrypted = apply_resolver(&resolver, secrets);
    stats
}

/// Pull a DPAPI blob out of a finding's `secret`. Parsers store the blob either as hex (RDP
/// `51:b:`, PSCredential SecureString) or base64 (NuGet `Password`), so try hex first, then base64,
/// and accept only bytes that parse as a DPAPI blob.
fn blob_from_secret(secret: &str) -> Option<Vec<u8>> {
    let s = secret.trim();
    if let Some(raw) = unhex(s) {
        if DpapiBlob::parse(&raw).is_some() {
            return Some(raw);
        }
    }
    let raw = sm_secrets::crypto::b64_decode_bytes(s)?;
    DpapiBlob::parse(&raw)?;
    Some(raw)
}

/// Render recovered plaintext. Windows DPAPI secrets are usually UTF-16LE, but the engine's test
/// vectors (and some blobs) are plain UTF-8, so try UTF-8 first (NUL-interleaved UTF-16 fails the
/// printable check and falls through), then UTF-16LE, then hex for non-text.
fn render_plaintext(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        if is_printable(s) {
            return s.trim_end_matches('\0').to_string();
        }
    }
    if bytes.len().is_multiple_of(2) {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        if let Ok(s) = String::from_utf16(&units) {
            if is_printable(&s) {
                return s.trim_end_matches('\0').to_string();
            }
        }
    }
    hex(bytes)
}

fn is_printable(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // The blob and its 64-byte master key (from impacket's DPAPI vectors; see sm-secrets::dpapi).
    const BLOB_NO_ENTROPY: &str = "01000000d08c9ddf0115d1118c7a00c04fc297eb0100000033f19f5ee340be4a8a2e2b4e62bd0cc6000000000200000000001066000000010000200000000d1af96e5e102266fd36d96ac7d1595552e5a4e972463f77e6e227f22d5fc8df000000000e8000000002000020000000834f3c5710c8a7474f7dbcea8ba28ab8e4d4443f50a0c63ff4eba1cce485295f20000000b61d7576c0c6caf3690edb247bde3f7edaa59580e3b4be1265ea78e8c1b8a61d400000001c03ab807147742649b6bdfd1c1344d178bb163842d70abacfd51233af909cb81a677ec05d8db996f587ef5ac410dc189beda756eb0d1b6ee376823e80968538";
    const BLOB_GUID: &str = "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6";
    const BLOB_MASTER_KEY: &str = "9828d9873735439e823dbd216205ff88266d28ad685a413970c640d5ee943154bbade31fada673d542c72d707a163bb3d1bceb0c50465b359ae06998481b0ce3";

    fn finding(kind: &str, secret: Option<&str>, decrypted: bool) -> SecretFinding {
        SecretFinding {
            computer: "H".into(),
            share_name: "s".into(),
            relative_path: "r".into(),
            unc_path: "\\\\H\\s\\r".into(),
            kind: kind.into(),
            username: None,
            secret: secret.map(|s| s.to_string()),
            note: None,
            decrypted,
        }
    }

    fn seeded_resolver() -> Resolver {
        let mut r = Resolver::new();
        r.add_resolved(BLOB_GUID, unhex(BLOB_MASTER_KEY).unwrap());
        r
    }

    #[test]
    fn apply_resolver_decrypts_dpapi_finding() {
        let r = seeded_resolver();
        let mut secrets = vec![finding("rdp", Some(BLOB_NO_ENTROPY), false)];
        assert_eq!(apply_resolver(&r, &mut secrets), 1);
        assert!(secrets[0].decrypted);
        assert_eq!(secrets[0].secret.as_deref(), Some("Some test string"));
        assert!(secrets[0]
            .note
            .as_deref()
            .unwrap()
            .contains("DPAPI-decrypted"));
        assert!(secrets[0].note.as_deref().unwrap().contains("verified"));
    }

    #[test]
    fn apply_resolver_leaves_unrelated_findings_alone() {
        let r = seeded_resolver();
        let mut secrets = vec![
            finding("netrc", Some("hunter2"), true), // already plaintext
            finding("aws", Some("not-hex-at-all!"), false), // not a blob
            finding("x", None, false),               // no secret
        ];
        assert_eq!(apply_resolver(&r, &mut secrets), 0);
        assert_eq!(secrets[0].secret.as_deref(), Some("hunter2"));
        assert!(!secrets[1].decrypted);
    }

    #[test]
    fn empty_resolver_decrypts_nothing() {
        let r = Resolver::new();
        let mut secrets = vec![finding("rdp", Some(BLOB_NO_ENTROPY), false)];
        assert_eq!(apply_resolver(&r, &mut secrets), 0);
        assert!(!secrets[0].decrypted);
    }

    #[test]
    fn sid_parsed_from_protect_path() {
        let p = "\\\\FS01\\C$\\Users\\bob\\AppData\\Roaming\\Microsoft\\Protect\\S-1-5-21-1-2-3-1105\\0cf9331d-fe44-45e8-831f-d8d21d07900c";
        assert_eq!(sid_from_path(p).as_deref(), Some("S-1-5-21-1-2-3-1105"));
        assert_eq!(
            sid_from_path("/mnt/share/Protect/S-1-5-18/guid").as_deref(),
            Some("S-1-5-18")
        );
        assert!(sid_from_path("\\\\FS01\\share\\docs\\report.docx").is_none());
        // "Protect" with no SID after it.
        assert!(sid_from_path("\\\\FS01\\C$\\Protect\\notasid").is_none());
    }

    // The same blob, base64-encoded (how NuGet stores its DPAPI password).
    const BLOB_NO_ENTROPY_B64: &str = "AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAAM/GfXuNAvkqKLitOYr0MxgAAAAACAAAAAAAQZgAAAAEAACAAAAANGvluXhAiZv022WrH0VlVUuWk6XJGP3fm4ifyLV/I3wAAAAAOgAAAAAIAACAAAACDTzxXEMinR099vOqLooq45NREP1Cgxj/066HM5IUpXyAAAAC2HXV2wMbK82kO2yR73j9+2qWVgOO0vhJl6njowbimHUAAAAAcA6uAcUd0Jkm2vf0cE0TReLsWOELXCrrP1RIzr5CcuBpnfsBdjbmW9YfvWsQQ3Bib7adW6w0bbuN2gj6AloU4";

    #[test]
    fn blob_from_secret_accepts_hex_or_base64() {
        assert!(blob_from_secret(BLOB_NO_ENTROPY).is_some());
        assert!(blob_from_secret(BLOB_NO_ENTROPY_B64).is_some());
        // Hex and base64 of the same blob decode to identical bytes.
        assert_eq!(
            blob_from_secret(BLOB_NO_ENTROPY),
            blob_from_secret(BLOB_NO_ENTROPY_B64)
        );
        assert!(blob_from_secret("zznothex").is_none());
        assert!(blob_from_secret("abcd").is_none()); // valid hex, not a blob
        assert!(blob_from_secret("").is_none());
    }

    #[test]
    fn apply_resolver_decrypts_base64_dpapi_finding() {
        let r = seeded_resolver();
        let mut secrets = vec![finding("nuget", Some(BLOB_NO_ENTROPY_B64), false)];
        assert_eq!(apply_resolver(&r, &mut secrets), 1);
        assert!(secrets[0].decrypted);
        assert_eq!(secrets[0].secret.as_deref(), Some("Some test string"));
    }

    #[test]
    fn render_prefers_utf8_then_utf16() {
        assert_eq!(render_plaintext(b"Some test string"), "Some test string");
        // UTF-16LE "Secret" -> NUL-interleaved, so UTF-8 check fails and UTF-16 wins.
        let utf16: Vec<u8> = "Secret"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(render_plaintext(&utf16), "Secret");
        // Non-text -> hex.
        assert_eq!(render_plaintext(&[0x00, 0x01, 0xff]), "0001ff");
    }

    #[test]
    fn resolve_without_credential_is_noop() {
        let cred = DpapiCred {
            sid_override: None,
            password: None,
            nt_hash: None,
        };
        let mut secrets = vec![finding("rdp", Some(BLOB_NO_ENTROPY), false)];
        let stats = resolve(&[], &mut secrets, &cred);
        assert_eq!(stats, DpapiStats::default());
        assert!(!secrets[0].decrypted);
    }
}
