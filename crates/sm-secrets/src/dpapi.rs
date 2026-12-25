//! Offline Windows DPAPI (Data Protection API) decryption.
//!
//! DPAPI protects secrets (saved RDP/credential-manager passwords, NuGet/Chrome/browser
//! blobs, PowerShell `SecureString`s, scheduled-task creds, …) with a per-user *master key*.
//! A protected blob names the master key by GUID; the master key itself is sealed under a key
//! derived from the user's password (or NT hash) and SID, so recovering a secret is a two-step
//! chain:
//!
//! 1. derive the user key from password/NT-hash + SID,
//! 2. decrypt the master-key file (`%APPDATA%\Microsoft\Protect\<SID>\<GUID>`) to a 64-byte key,
//! 3. decrypt the blob with that master key.
//!
//! This module implements all three. The algorithm is ported from the public reference
//! implementation (fortra/impacket `dpapi.py`) and validated in-tree against its published
//! cross-implementation test vectors (see the unit tests): a real AES-256/SHA-512 master-key
//! file and two protected blobs (with and without entropy).

use aes::Aes256;
use cbc::Decryptor;
use cipher::block_padding::{NoPadding, Pkcs7};
use cipher::{BlockDecryptMut, KeyIvInit};
use des::TdesEde3;
use hmac::{Hmac, Mac};
use md4::Md4;
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha512};
use std::collections::HashMap;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

// Windows ALG_ID values that appear in DPAPI structures.
const CALG_3DES: u32 = 0x6603;
const CALG_AES_256: u32 = 0x6610;
const CALG_SHA1: u32 = 0x8004;
const CALG_HMAC: u32 = 0x8009;
const CALG_SHA_512: u32 = 0x800e;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HashModule {
    Sha1,
    Sha512,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CryptModule {
    Aes256,
    Tdes,
}

/// `(hash module, salt/output length used by DPAPI, HMAC block size)` for a hash ALG_ID.
fn hash_algo(id: u32) -> Option<(HashModule, usize, usize)> {
    match id {
        CALG_SHA1 => Some((HashModule::Sha1, 20, 64)),
        CALG_HMAC => Some((HashModule::Sha512, 20, 64)),
        CALG_SHA_512 => Some((HashModule::Sha512, 16, 128)),
        _ => None,
    }
}

/// `(cipher module, key length, IV/block length)` for a block-cipher ALG_ID.
fn crypt_algo(id: u32) -> Option<(CryptModule, usize, usize)> {
    match id {
        CALG_AES_256 => Some((CryptModule::Aes256, 32, 16)),
        CALG_3DES => Some((CryptModule::Tdes, 24, 8)),
        _ => None,
    }
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

fn utf16le_to_string(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn hash_multi(m: HashModule, parts: &[&[u8]]) -> Vec<u8> {
    match m {
        HashModule::Sha1 => {
            let mut h = Sha1::new();
            for p in parts {
                h.update(p);
            }
            h.finalize().to_vec()
        }
        HashModule::Sha512 => {
            let mut h = Sha512::new();
            for p in parts {
                h.update(p);
            }
            h.finalize().to_vec()
        }
    }
}

fn hmac_multi(m: HashModule, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    match m {
        HashModule::Sha1 => {
            let mut h =
                <HmacSha1 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
            for p in parts {
                h.update(p);
            }
            h.finalize().into_bytes().to_vec()
        }
        HashModule::Sha512 => {
            let mut h =
                <HmacSha512 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
            for p in parts {
                h.update(p);
            }
            h.finalize().into_bytes().to_vec()
        }
    }
}

fn md4(data: &[u8]) -> Vec<u8> {
    Md4::digest(data).to_vec()
}

fn fixparity(b: u8) -> u8 {
    // DES odd-parity fixup: keep the top 7 bits, set the LSB so the byte has odd parity.
    let top7 = b >> 1;
    if top7.count_ones().is_multiple_of(2) {
        (top7 << 1) | 1
    } else {
        top7 << 1
    }
}

/// CBC-decrypt `data` under `key`/`iv`. With `pkcs7`, strip PKCS#7 padding; otherwise return the
/// raw plaintext. `None` on bad key/iv length or (PKCS#7) bad padding.
fn cbc_decrypt(
    crypt: CryptModule,
    key: &[u8],
    iv: &[u8],
    data: &[u8],
    pkcs7: bool,
) -> Option<Vec<u8>> {
    let mut buf = data.to_vec();
    let out: &[u8] = match (crypt, pkcs7) {
        (CryptModule::Aes256, true) => Decryptor::<Aes256>::new_from_slices(key, iv)
            .ok()?
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .ok()?,
        (CryptModule::Aes256, false) => Decryptor::<Aes256>::new_from_slices(key, iv)
            .ok()?
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .ok()?,
        (CryptModule::Tdes, true) => Decryptor::<TdesEde3>::new_from_slices(key, iv)
            .ok()?
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .ok()?,
        (CryptModule::Tdes, false) => Decryptor::<TdesEde3>::new_from_slices(key, iv)
            .ok()?
            .decrypt_padded_mut::<NoPadding>(&mut buf)
            .ok()?,
    };
    Some(out.to_vec())
}

/// DPAPI master-key key derivation. This is *not* standard PBKDF2: each round's PRF is applied to
/// the running XOR accumulator (not the previous U block), matching Windows / the reference
/// implementation. `count` is the stored iteration count (the loop runs `count - 1` extra PRFs).
fn derive_masterkey_bytes(
    m: HashModule,
    passphrase: &[u8],
    salt: &[u8],
    keylen: usize,
    count: u32,
) -> Vec<u8> {
    let mut key_material: Vec<u8> = Vec::new();
    let mut i: u32 = 1;
    while key_material.len() < keylen {
        let mut u = salt.to_vec();
        u.extend_from_slice(&i.to_be_bytes()); // pack("!L", i)
        i += 1;
        let mut derived = hmac_multi(m, passphrase, &[&u]);
        for _ in 0..count.saturating_sub(1) {
            let actual = hmac_multi(m, passphrase, &[&derived]);
            for (d, a) in derived.iter_mut().zip(actual.iter()) {
                *d ^= *a;
            }
        }
        key_material.extend_from_slice(&derived);
    }
    key_material.truncate(keylen);
    key_material
}

/// Derive the user key candidates from a cleartext `password` and the account `sid`.
///
/// Returns `[sha1-key, md4-key, protected-user-key]`; DPAPI master keys are sealed under one of
/// them depending on the OS/account type, so callers try each.
pub fn derive_keys_from_password(sid: &str, password: &str) -> Vec<Vec<u8>> {
    let pw = utf16le(password);
    let sid0 = utf16le(&format!("{sid}\0"));
    let sid_salt = utf16le(sid);

    let sha1_pw = hash_multi(HashModule::Sha1, &[&pw]);
    let md4_pw = md4(&pw);

    let key1 = hmac_multi(HashModule::Sha1, &sha1_pw, &[&sid0]);
    let key2 = hmac_multi(HashModule::Sha1, &md4_pw, &[&sid0]);

    // "Protected Users" path: PBKDF2-SHA256 over the NT hash, then an HMAC-SHA1.
    let mut tmp = [0u8; 32];
    let _ = pbkdf2::pbkdf2::<HmacSha256>(&md4_pw, &sid_salt, 10_000, &mut tmp);
    let mut tmp2 = [0u8; 32];
    let _ = pbkdf2::pbkdf2::<HmacSha256>(&tmp, &sid_salt, 1, &mut tmp2);
    let mut key3 = hmac_multi(HashModule::Sha1, &tmp2[..16], &[&sid0]);
    key3.truncate(20);

    vec![key1, key2, key3]
}

/// Derive the user key candidates from a precomputed password hash (20-byte SHA-1 DPAPI hash, or
/// a 16-byte NT/MD4 hash for pass-the-hash) and the account `sid`.
pub fn derive_keys_from_userkey(sid: &str, pwdhash: &[u8]) -> Vec<Vec<u8>> {
    let sid0 = utf16le(&format!("{sid}\0"));
    let key1 = hmac_multi(HashModule::Sha1, pwdhash, &[&sid0]);
    if pwdhash.len() == 20 {
        return vec![key1];
    }
    // NT/MD4 hash: also offer the Protected-Users key.
    let sid_salt = utf16le(sid);
    let mut tmp = [0u8; 32];
    let _ = pbkdf2::pbkdf2::<HmacSha256>(pwdhash, &sid_salt, 10_000, &mut tmp);
    let mut tmp2 = [0u8; 32];
    let _ = pbkdf2::pbkdf2::<HmacSha256>(&tmp, &sid_salt, 1, &mut tmp2);
    let mut key2 = hmac_multi(HashModule::Sha1, &tmp2[..16], &[&sid0]);
    key2.truncate(20);
    vec![key1, key2]
}

/// Format a 16-byte little-endian Windows GUID as its canonical string (also the master-key
/// file name): `{data1-le}-{data2-le}-{data3-le}-{data4[0..2]}-{data4[2..8]}`.
pub fn guid_to_string(g: &[u8; 16]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15],
    )
}

struct Cur<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Cur<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }
    fn pos(&self) -> usize {
        self.p
    }
    fn u32(&mut self) -> Option<u32> {
        let s = self.b.get(self.p..self.p + 4)?;
        self.p += 4;
        Some(u32::from_le_bytes(s.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        let s = self.b.get(self.p..self.p + 8)?;
        self.p += 8;
        Some(u64::from_le_bytes(s.try_into().ok()?))
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.p..self.p + n)?;
        self.p += n;
        Some(s)
    }
}

/// Result of decrypting a protected blob: the recovered bytes plus whether the DPAPI integrity
/// signature verified under the supplied key (a wrong master key fails verification).
#[derive(Clone, Debug)]
pub struct DpapiDecryption {
    pub plaintext: Vec<u8>,
    pub verified: bool,
}

/// A parsed DPAPI protected blob (`DPAPI_BLOB`).
#[derive(Clone, Debug)]
pub struct DpapiBlob {
    guid_masterkey: [u8; 16],
    crypt_algo: u32,
    hash_algo: u32,
    salt: Vec<u8>,
    hmac: Vec<u8>,
    data: Vec<u8>,
    sign: Vec<u8>,
    to_sign: Vec<u8>,
}

impl DpapiBlob {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let mut c = Cur::new(raw);
        let _version = c.u32()?;
        let _guid_cred = c.take(16)?;
        let _mk_version = c.u32()?;
        let guid_masterkey: [u8; 16] = c.take(16)?.try_into().ok()?;
        let _flags = c.u32()?;
        let desc_len = c.u32()? as usize;
        let _desc = c.take(desc_len)?;
        let crypt_algo = c.u32()?;
        let _crypt_len = c.u32()?;
        let salt_len = c.u32()? as usize;
        let salt = c.take(salt_len)?.to_vec();
        let hmac_key_len = c.u32()? as usize;
        let _hmac_key = c.take(hmac_key_len)?;
        let hash_algo = c.u32()?;
        let _hash_len = c.u32()?;
        let hmac_len = c.u32()? as usize;
        let hmac = c.take(hmac_len)?.to_vec();
        let data_len = c.u32()? as usize;
        let data = c.take(data_len)?.to_vec();
        let signlen_off = c.pos();
        let sign_len = c.u32()? as usize;
        let sign = c.take(sign_len)?.to_vec();
        // The signed region is everything from after the credential GUID up to the SignLen field.
        let to_sign = raw.get(20..signlen_off)?.to_vec();
        Some(Self {
            guid_masterkey,
            crypt_algo,
            hash_algo,
            salt,
            hmac,
            data,
            sign,
            to_sign,
        })
    }

    /// The GUID (as a string) of the master key that unseals this blob.
    pub fn masterkey_guid(&self) -> String {
        guid_to_string(&self.guid_masterkey)
    }

    /// Decrypt the blob with a 64-byte master `key` (or a 20-byte pre-hashed key), plus optional
    /// `entropy` (the `pOptionalEntropy` the data was protected with). Returns the plaintext and
    /// whether the integrity signature verified.
    pub fn decrypt(&self, key: &[u8], entropy: Option<&[u8]>) -> Option<DpapiDecryption> {
        let (hmod, _hsalt, block_size) = hash_algo(self.hash_algo)?;
        let (cmod, ckeylen, civlen) = crypt_algo(self.crypt_algo)?;

        let key_hash = if key.len() == 20 {
            key.to_vec()
        } else {
            hash_multi(HashModule::Sha1, &[key])
        };

        let session_key = match entropy {
            Some(e) => hmac_multi(hmod, &key_hash, &[&self.salt, e]),
            None => hmac_multi(hmod, &key_hash, &[&self.salt]),
        };

        let derived = derive_blob_key(&session_key, hmod, block_size, ckeylen);
        let iv = vec![0u8; civlen];
        let plaintext = cbc_decrypt(cmod, &derived[..ckeylen], &iv, &self.data, true)?;

        let verified = self.verify(&key_hash, hmod, block_size, entropy);
        Some(DpapiDecryption {
            plaintext,
            verified,
        })
    }

    fn verify(
        &self,
        key_hash: &[u8],
        hmod: HashModule,
        block_size: usize,
        entropy: Option<&[u8]>,
    ) -> bool {
        // Variant 1: the "manual" nested-hash signature DPAPI actually uses.
        let mut kh2 = key_hash.to_vec();
        kh2.resize(key_hash.len() + block_size, 0);
        let ipad: Vec<u8> = kh2[..block_size].iter().map(|b| b ^ 0x36).collect();
        let opad: Vec<u8> = kh2[..block_size].iter().map(|b| b ^ 0x5c).collect();
        let inner = hash_multi(hmod, &[&ipad, &self.hmac]);
        let mut parts: Vec<&[u8]> = vec![&opad, &inner];
        if let Some(e) = entropy {
            parts.push(e);
        }
        parts.push(&self.to_sign);
        if hash_multi(hmod, &parts) == self.sign {
            return true;
        }

        // Variant 2: a plain HMAC over the same region (older blobs).
        let mut parts3: Vec<&[u8]> = vec![&self.hmac];
        if let Some(e) = entropy {
            parts3.push(e);
        }
        parts3.push(&self.to_sign);
        hmac_multi(hmod, key_hash, &parts3) == self.sign
    }
}

/// CryptDeriveKey: turn the HMAC session key into a block-cipher key.
fn derive_blob_key(
    session_key: &[u8],
    hmod: HashModule,
    block_size: usize,
    crypt_keylen: usize,
) -> Vec<u8> {
    let mut derived = if session_key.len() > block_size {
        hmac_multi(hmod, session_key, &[])
    } else {
        session_key.to_vec()
    };
    if derived.len() < crypt_keylen {
        derived.resize(derived.len() + block_size, 0);
        let ipad: Vec<u8> = derived[..block_size].iter().map(|b| b ^ 0x36).collect();
        let opad: Vec<u8> = derived[..block_size].iter().map(|b| b ^ 0x5c).collect();
        let mut out = hash_multi(hmod, &[&ipad]);
        out.extend(hash_multi(hmod, &[&opad]));
        for b in out.iter_mut() {
            *b = fixparity(*b);
        }
        derived = out;
    }
    derived
}

/// A parsed master-key file (`MasterKeyFile`): its GUID and the sealed master key.
#[derive(Clone, Debug)]
pub struct MasterKeyFile {
    pub guid: String,
    pub masterkey: Option<MasterKey>,
    /// The DomainKey section, present when the master key was backed up to the domain controller.
    pub domain_key: Option<DomainKey>,
}

impl MasterKeyFile {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let mut c = Cur::new(raw);
        let _version = c.u32()?;
        let _unk1 = c.u32()?;
        let _unk2 = c.u32()?;
        let guid_raw = c.take(72)?;
        let guid = utf16le_to_string(guid_raw);
        let _unknown = c.u32()?;
        let _policy = c.u32()?;
        let _flags = c.u32()?;
        let mk_len = c.u64()? as usize;
        let backup_len = c.u64()? as usize;
        let credhist_len = c.u64()? as usize;
        let domain_len = c.u64()? as usize;
        let mk_bytes = c.take(mk_len)?;
        let masterkey = MasterKey::parse(mk_bytes);
        // The DomainKey follows the master, backup, and credhist sections — but it is strictly
        // best-effort: a truncated/partial capture (or a bogus trailing length) must still yield the
        // master key for the local-unseal path. The inner closure localizes the `?` so a failure
        // only drops `domain_key`, never the whole parse.
        let domain_key = (|| -> Option<DomainKey> {
            c.take(backup_len)?;
            c.take(credhist_len)?;
            if domain_len == 0 {
                return None;
            }
            DomainKey::parse(c.take(domain_len)?)
        })();
        Some(Self {
            guid,
            masterkey,
            domain_key,
        })
    }
}

/// The domain-backup portion of a [`MasterKeyFile`] (MS-BKRP DomainKey). Its `secret` is a
/// ClientSideWrapped blob encrypted with the DC's RSA backup public key — the DC can decrypt it
/// back to the cleartext master key via MS-BKRP `BackuprKey(RESTORE)`.
#[derive(Clone, Debug)]
pub struct DomainKey {
    /// The master-key GUID this DomainKey belongs to (should match the file's `guid`).
    pub guid_masterkey: String,
    /// The DC-decryptable secret to hand to `BackuprKey(RESTORE)`.
    pub secret: Vec<u8>,
}

impl DomainKey {
    fn parse(raw: &[u8]) -> Option<Self> {
        let mut c = Cur::new(raw);
        let _version = c.u32()?;
        let secret_len = c.u32()? as usize;
        let _access_check_len = c.u32()? as usize;
        let guid_raw: [u8; 16] = c.take(16)?.try_into().ok()?;
        let secret = c.take(secret_len)?.to_vec();
        Some(Self {
            guid_masterkey: guid_to_string(&guid_raw),
            secret,
        })
    }
}

/// The sealed master key within a [`MasterKeyFile`].
#[derive(Clone, Debug)]
pub struct MasterKey {
    iterations: u32,
    hash_algo: u32,
    crypt_algo: u32,
    salt: Vec<u8>,
    data: Vec<u8>,
}

impl MasterKey {
    fn parse(raw: &[u8]) -> Option<Self> {
        let mut c = Cur::new(raw);
        let _version = c.u32()?;
        let salt = c.take(16)?.to_vec();
        let iterations = c.u32()?;
        let hash_algo = c.u32()?;
        let crypt_algo = c.u32()?;
        let data = raw.get(c.pos()..)?.to_vec();
        Some(Self {
            iterations,
            hash_algo,
            crypt_algo,
            salt,
            data,
        })
    }

    /// Decrypt the master key with a derived user `key` (see [`derive_keys_from_password`] /
    /// [`derive_keys_from_userkey`]). Returns the 64-byte master key, or `None` if the key is
    /// wrong (the HMAC integrity check fails).
    pub fn decrypt(&self, key: &[u8]) -> Option<Vec<u8>> {
        let (hmod, hsalt_len, _bs) = hash_algo(self.hash_algo)?;
        // DPAPI quirk: a CALG_HMAC "hash" means SHA-1 for the key/HMAC derivation here.
        let hash_module = if self.hash_algo == CALG_HMAC {
            HashModule::Sha1
        } else {
            hmod
        };
        let (cmod, ckeylen, civlen) = crypt_algo(self.crypt_algo)?;

        let derived = derive_masterkey_bytes(
            hash_module,
            key,
            &self.salt,
            ckeylen + civlen,
            self.iterations,
        );
        let crypt_key = &derived[..ckeylen];
        let iv = &derived[ckeylen..ckeylen + civlen];

        let cleartext = cbc_decrypt(cmod, crypt_key, iv, &self.data, false)?;
        if cleartext.len() < 64 + 16 {
            return None;
        }
        let decrypted_key = cleartext[cleartext.len() - 64..].to_vec();
        let hmac_salt = &cleartext[..16];
        let hmac_stored = &cleartext[16..16 + hsalt_len];

        let hmac_key = hmac_multi(hash_module, key, &[hmac_salt]);
        let hmac_calc = hmac_multi(hash_module, &hmac_key, &[&decrypted_key]);
        if hmac_calc.get(..hsalt_len) == Some(hmac_stored) {
            Some(decrypted_key)
        } else {
            None
        }
    }
}

/// Recognize a Windows DPAPI master-key file name: a bare GUID in canonical `8-4-4-4-12` hex form
/// with no extension. These files live at `...\Protect\<SID>\<GUID>` in a user profile and each
/// seals one master key, so a crawl that spots one can feed it to a [`Resolver`]. Case-insensitive
/// over ASCII hex only (no locale folding — see the crate's Turkish-locale note).
pub fn is_masterkey_filename(name: &str) -> bool {
    let b = name.as_bytes();
    // 32 hex digits + 4 hyphens, hyphens fixed at offsets 8/13/18/23.
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return false;
            }
        } else if !c.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Resolves DPAPI-protected blobs against a set of recovered master keys.
///
/// A scan recovers master keys two ways — directly (a 64-byte key already known) or by decrypting a
/// harvested master-key file with a user credential — and either way they land here keyed by GUID.
/// [`Resolver::decrypt_blob`] then unseals any blob naming a known GUID, which is how a scan turns
/// an *encrypted* DPAPI finding (saved RDP/credential-manager/NuGet secret) into plaintext inline.
#[derive(Clone, Debug, Default)]
pub struct Resolver {
    master_keys: HashMap<String, Vec<u8>>,
}

impl Resolver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an already-recovered 64-byte master key under its GUID.
    pub fn add_resolved(&mut self, guid: impl Into<String>, key: Vec<u8>) {
        self.master_keys.insert(guid.into(), key);
    }

    /// Ingest a harvested master-key file: parse it, try each candidate user key (from
    /// [`derive_keys_from_password`] / [`derive_keys_from_userkey`]) until one unseals it, and on
    /// success register the 64-byte key under the file's GUID. Returns `true` if it was unsealed.
    pub fn add_masterkey_file(&mut self, raw: &[u8], user_keys: &[Vec<u8>]) -> bool {
        let Some(mkf) = MasterKeyFile::parse(raw) else {
            return false;
        };
        let Some(mk) = mkf.masterkey else {
            return false;
        };
        for uk in user_keys {
            if let Some(key64) = mk.decrypt(uk) {
                self.master_keys.insert(mkf.guid, key64);
                return true;
            }
        }
        false
    }

    /// The recovered 64-byte master key for `guid`, if known.
    pub fn masterkey(&self, guid: &str) -> Option<&[u8]> {
        self.master_keys.get(guid).map(Vec::as_slice)
    }

    /// Number of master keys available to unseal blobs.
    pub fn len(&self) -> usize {
        self.master_keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.master_keys.is_empty()
    }

    /// Decrypt a protected blob if its master key is known. `None` when the blob does not parse,
    /// its master-key GUID is not held, or decryption fails.
    pub fn decrypt_blob(&self, raw: &[u8], entropy: Option<&[u8]>) -> Option<DpapiDecryption> {
        let blob = DpapiBlob::parse(raw)?;
        let key = self.master_keys.get(&blob.masterkey_guid())?;
        blob.decrypt(key, entropy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // Published cross-implementation vectors from fortra/impacket tests/misc/test_dpapi.py.
    const MKF_HEX: &str = "020000000000000000000000650061003900350065006200610038002d0062006100300030002d0034006500310061002d0062003400330066002d00350031006500610033003000310037003100640031003100000000000000000006000000b00000000000000090000000000000001400000000000000000000000000000002000000f42f61ea0c9647bf403819898452089ff84300000e80000010660000e2441dec11a6b6f03ffebba1e71473f78da46a52b12caff7df9925ed6ac89d84050ad15cfe88ec50ece201e5a80eb198909ff8c781510f78859b96cfade433c83a7f3fc19926b0280e6a196ef1b0b5e1b3c1ab426120da53f24e5989f8a7d3dde86ac444901401a6df6407f550d197ff27c91abb5c331250b5a7ce58c1f61fd0d656360df58e6f5b5faac639661aa89402000000bdc1f9592357353a2a3ebcf8cedc72bbf84300000e800000106600001231d67ec689fea9f6de6bd66a21e28d5405232df71deae5bf3ab63c6cb2cac08ad17456979d72b70de13afc2b61d05434161191dcdfb24aaac7ed0275f71eff9f936a559aff4be6301ba99d66bd8e07b1a325c73c7a4da97117f80551a3f0a75da9fcc37c4d2bb43b5a9ef1684446ae0300000000000000000000000000000000000000";
    const USER_KEY: &str = "458dc597034d8801fc6fe3b342817caabb81a0cb";
    const SYSTEM_MASTER_KEY: &str = "682a9b8923ff4ca7ce0ef7e4cee061f0ff942cd31c7703ec60792740b2e7d0b1b5115d1ff77e10b77e189e0d6e99d5b668190ecd44fa84e82e049f406e2c2a59";

    const BLOB_NO_ENTROPY: &str = "01000000d08c9ddf0115d1118c7a00c04fc297eb0100000033f19f5ee340be4a8a2e2b4e62bd0cc6000000000200000000001066000000010000200000000d1af96e5e102266fd36d96ac7d1595552e5a4e972463f77e6e227f22d5fc8df000000000e8000000002000020000000834f3c5710c8a7474f7dbcea8ba28ab8e4d4443f50a0c63ff4eba1cce485295f20000000b61d7576c0c6caf3690edb247bde3f7edaa59580e3b4be1265ea78e8c1b8a61d400000001c03ab807147742649b6bdfd1c1344d178bb163842d70abacfd51233af909cb81a677ec05d8db996f587ef5ac410dc189beda756eb0d1b6ee376823e80968538";
    const BLOB_WITH_ENTROPY: &str = "01000000d08c9ddf0115d1118c7a00c04fc297eb0100000033f19f5ee340be4a8a2e2b4e62bd0cc600000000020000000000106600000001000020000000f239c0018e71b33bef9a6299675c7e209eef1f6447bd578d19c7973548737545000000000e80000000020000200000009d9ef33e15ffb1b310a13ecec39b1c02adc39e8d40a7162f9f9bb3170c699a812000000040e820259332c47af42e5f9de629e109d1504641aad853f3818c40ac311cf24a4000000010f01a84a5cc0393d3ea44cc3a8ff00ca4d02fcabc7c353a6823c53e4e719c9b398282a06b8878250205160ed79fef8b026093ad5a467594953d6de28d71f8c9";

    #[test]
    fn masterkey_file_decrypts_to_known_key() {
        let raw = unhex(MKF_HEX);
        let mkf = MasterKeyFile::parse(&raw).expect("parse mkf");
        let mk = mkf.masterkey.expect("has master key");
        let key = mk.decrypt(&unhex(USER_KEY)).expect("decrypt master key");
        assert_eq!(key, unhex(SYSTEM_MASTER_KEY));
    }

    #[test]
    fn masterkey_file_exposes_domain_key_secret() {
        // Build a minimal master-key file whose only populated section is the DomainKey, and
        // confirm its RESTORE secret (the DC-decryptable ClientSideWrapped blob) is extracted.
        let guid_str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"; // 36 chars -> 72 bytes UTF-16LE
        let secret: Vec<u8> = (0u8..48).collect();
        let mut dk = Vec::new();
        dk.extend_from_slice(&2u32.to_le_bytes()); // version
        dk.extend_from_slice(&(secret.len() as u32).to_le_bytes()); // secret len
        dk.extend_from_slice(&0u32.to_le_bytes()); // access-check len
        dk.extend_from_slice(&[0x11u8; 16]); // guidMasterKey (binary)
        dk.extend_from_slice(&secret);

        let mut f = Vec::new();
        f.extend_from_slice(&2u32.to_le_bytes()); // version
        f.extend_from_slice(&0u32.to_le_bytes()); // unk1
        f.extend_from_slice(&0u32.to_le_bytes()); // unk2
        for u in guid_str.encode_utf16() {
            f.extend_from_slice(&u.to_le_bytes()); // 72-byte GUID header
        }
        f.extend_from_slice(&0u32.to_le_bytes()); // unknown
        f.extend_from_slice(&0u32.to_le_bytes()); // policy
        f.extend_from_slice(&0u32.to_le_bytes()); // flags
        f.extend_from_slice(&0u64.to_le_bytes()); // mk_len
        f.extend_from_slice(&0u64.to_le_bytes()); // backup_len
        f.extend_from_slice(&0u64.to_le_bytes()); // credhist_len
        f.extend_from_slice(&(dk.len() as u64).to_le_bytes()); // domain_len
        f.extend_from_slice(&dk);

        let mkf = MasterKeyFile::parse(&f).expect("parse mkf");
        assert_eq!(mkf.guid, guid_str);
        let domain = mkf.domain_key.expect("domain key present");
        assert_eq!(domain.secret, secret);
    }

    #[test]
    fn masterkey_file_parses_even_if_trailing_sections_truncated() {
        // Regression: the DomainKey is best-effort. A capture truncated after the master-key
        // section must still parse and still unseal locally (domain_key simply absent).
        let raw = unhex(MKF_HEX);
        let mk_len = u64::from_le_bytes(raw[96..104].try_into().unwrap()) as usize;
        let truncated = &raw[..128 + mk_len + 4]; // header + full master key + into the backup section
        let mkf = MasterKeyFile::parse(truncated).expect("parse must still succeed");
        assert!(mkf.domain_key.is_none());
        let key = mkf
            .masterkey
            .expect("master key present")
            .decrypt(&unhex(USER_KEY))
            .expect("still decrypts");
        assert_eq!(key, unhex(SYSTEM_MASTER_KEY));
    }

    #[test]
    fn blob_decrypts_without_entropy() {
        let blob = DpapiBlob::parse(&unhex(BLOB_NO_ENTROPY)).expect("parse blob");
        let key = unhex("9828d9873735439e823dbd216205ff88266d28ad685a413970c640d5ee943154bbade31fada673d542c72d707a163bb3d1bceb0c50465b359ae06998481b0ce3");
        let d = blob.decrypt(&key, None).expect("decrypt");
        assert_eq!(d.plaintext, b"Some test string");
        assert!(d.verified, "integrity signature should verify");
    }

    #[test]
    fn blob_decrypts_with_entropy() {
        let blob = DpapiBlob::parse(&unhex(BLOB_WITH_ENTROPY)).expect("parse blob");
        let key = unhex("9828d9873735439e823dbd216205ff88266d28ad685a413970c640d5ee943154bbade31fada673d542c72d707a163bb3d1bceb0c50465b359ae06998481b0ce3");
        let d = blob.decrypt(&key, Some(b"Some entropy")).expect("decrypt");
        assert_eq!(d.plaintext, b"Some test string");
        assert!(d.verified, "integrity signature should verify");
    }

    #[test]
    fn wrong_entropy_fails_verification() {
        let blob = DpapiBlob::parse(&unhex(BLOB_WITH_ENTROPY)).expect("parse blob");
        let key = unhex("9828d9873735439e823dbd216205ff88266d28ad685a413970c640d5ee943154bbade31fada673d542c72d707a163bb3d1bceb0c50465b359ae06998481b0ce3");
        // Wrong entropy corrupts the session key: PKCS#7 unpad fails (None), or the signature
        // does not verify. Either way, it must never return a verified plaintext.
        match blob.decrypt(&key, Some(b"wrong entropy")) {
            None => {}
            Some(d) => assert!(!d.verified),
        }
    }

    #[test]
    fn guid_bytes_format_to_masterkey_filename() {
        // Real GUID bytes observed on a live box -> the actual master-key file name.
        let g = unhex("1d33f90c44fee845831fd8d21d07900c");
        let arr: [u8; 16] = g.try_into().unwrap();
        assert_eq!(guid_to_string(&arr), "0cf9331d-fe44-45e8-831f-d8d21d07900c");
    }

    #[test]
    fn blob_reports_its_masterkey_guid() {
        let blob = DpapiBlob::parse(&unhex(BLOB_NO_ENTROPY)).expect("parse blob");
        // GuidMasterKey raw bytes 33f19f5e e340 be4a ... -> little-endian first three fields.
        assert_eq!(
            blob.masterkey_guid(),
            "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6"
        );
    }

    #[test]
    fn user_key_derivation_is_deterministic_and_sized() {
        let sid = "S-1-5-21-1455520393-2011455520393-2019809541-4133251990-500";
        let keys = derive_keys_from_password(sid, "Admin456");
        assert_eq!(keys.len(), 3);
        for k in &keys {
            assert_eq!(k.len(), 20);
        }
        // Deterministic.
        assert_eq!(keys, derive_keys_from_password(sid, "Admin456"));
        // The NT-hash userkey path yields the same first key as an MD4 hash of the password.
        let nt = md4(&utf16le("Admin456"));
        let uk = derive_keys_from_userkey(sid, &nt);
        assert_eq!(uk[0], keys[1]);
    }

    // The 64-byte master key that unseals BLOB_NO_ENTROPY / BLOB_WITH_ENTROPY.
    const BLOB_MASTER_KEY: &str = "9828d9873735439e823dbd216205ff88266d28ad685a413970c640d5ee943154bbade31fada673d542c72d707a163bb3d1bceb0c50465b359ae06998481b0ce3";

    #[test]
    fn resolver_unseals_blob_from_resolved_master_key() {
        let mut r = Resolver::new();
        r.add_resolved(
            "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6",
            unhex(BLOB_MASTER_KEY),
        );
        let d = r
            .decrypt_blob(&unhex(BLOB_NO_ENTROPY), None)
            .expect("resolver decrypts blob via its master-key GUID");
        assert_eq!(d.plaintext, b"Some test string");
        assert!(d.verified);
    }

    #[test]
    fn resolver_unknown_guid_returns_none() {
        let r = Resolver::new();
        assert!(r.is_empty());
        assert!(r.decrypt_blob(&unhex(BLOB_NO_ENTROPY), None).is_none());
    }

    #[test]
    fn resolver_ingests_masterkey_file_with_user_key() {
        let mut r = Resolver::new();
        let ok = r.add_masterkey_file(&unhex(MKF_HEX), &[unhex(USER_KEY)]);
        assert!(
            ok,
            "master-key file should unseal with the correct user key"
        );
        assert_eq!(r.len(), 1);
        // The file's GUID (UTF-16 name field) now maps to the known decrypted master key.
        assert_eq!(
            r.masterkey("ea95eba8-ba00-4e1a-b43f-51ea30171d11"),
            Some(unhex(SYSTEM_MASTER_KEY).as_slice())
        );
    }

    #[test]
    fn resolver_rejects_wrong_user_key() {
        let mut r = Resolver::new();
        assert!(!r.add_masterkey_file(&unhex(MKF_HEX), &[vec![0u8; 20]]));
        assert!(r.is_empty());
    }

    #[test]
    fn masterkey_filename_recognized() {
        assert!(is_masterkey_filename(
            "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6"
        ));
        assert!(is_masterkey_filename(
            "0CF9331D-FE44-45E8-831F-D8D21D07900C"
        ));
        assert!(!is_masterkey_filename("Preferred"));
        assert!(!is_masterkey_filename("report.docx"));
        // too short (last group truncated by one)
        assert!(!is_masterkey_filename(
            "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc"
        ));
        // wrong separator where a hyphen belongs
        assert!(!is_masterkey_filename(
            "5e9ff133x40e3-4abe-8a2e-2b4e62bd0cc6"
        ));
        // non-hex digit
        assert!(!is_masterkey_filename(
            "5e9ff13g-40e3-4abe-8a2e-2b4e62bd0cc6"
        ));
    }
}
