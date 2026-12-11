//! Kerberos encryption types (RFC 3961 simplified profile + RFC 3962 AES): `aes128-cts-hmac-sha1-96`
//! (etype 17) and `aes256-cts-hmac-sha1-96` (etype 18) — the etypes a modern Active Directory KDC
//! offers. Implements n-fold, DK/DR key derivation, PBKDF2 string-to-key, AES-CBC with ciphertext
//! stealing (CTS), and the HMAC-SHA1-96 integrity tag / checksum.
//!
//! The encrypt path matches the MIT/Heimdal/impacket wire format (confounder ‖ plaintext, CBC-CTS,
//! then a truncated HMAC), so it interoperates with a real KDC; decrypt is its exact inverse
//! (round-trip tested across every block-length class).

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;

const BLOCK: usize = 16;
const MAC_LEN: usize = 12; // HMAC-SHA1-96

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KrbCryptoError {
    #[error("ciphertext too short")]
    Short,
    #[error("integrity check failed (bad HMAC)")]
    IntegrityFailed,
    #[error("bad key length for etype")]
    BadKeyLength,
}

/// A Kerberos encryption type (the subset AD uses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Etype {
    Aes128CtsHmacSha1_96,
    Aes256CtsHmacSha1_96,
}

impl Etype {
    /// The on-the-wire etype number (RFC 3962).
    pub fn id(self) -> i32 {
        match self {
            Etype::Aes128CtsHmacSha1_96 => 17,
            Etype::Aes256CtsHmacSha1_96 => 18,
        }
    }
    /// Protocol key length in bytes (also the PBKDF2 output / seed length for AES).
    pub fn key_len(self) -> usize {
        match self {
            Etype::Aes128CtsHmacSha1_96 => 16,
            Etype::Aes256CtsHmacSha1_96 => 32,
        }
    }
    /// The matching keyed-checksum type (`hmac-sha1-96-aes*`, RFC 3962) for an Authenticator cksum.
    pub fn checksum_type(self) -> i32 {
        match self {
            Etype::Aes128CtsHmacSha1_96 => 15,
            Etype::Aes256CtsHmacSha1_96 => 16,
        }
    }
    pub fn from_id(id: i32) -> Option<Etype> {
        match id {
            17 => Some(Etype::Aes128CtsHmacSha1_96),
            18 => Some(Etype::Aes256CtsHmacSha1_96),
            _ => None,
        }
    }
}

/// A Kerberos key: the base (protocol) key bytes plus its etype.
#[derive(Clone)]
pub struct Key {
    pub etype: Etype,
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print key material.
        write!(f, "Key({:?}, {} bytes)", self.etype, self.bytes.len())
    }
}

impl Key {
    pub fn new(etype: Etype, bytes: Vec<u8>) -> Result<Key, KrbCryptoError> {
        if bytes.len() != etype.key_len() {
            return Err(KrbCryptoError::BadKeyLength);
        }
        Ok(Key { etype, bytes })
    }

    /// Encrypt `plaintext` for the given key-usage number (RFC 4120 §7.5.1), generating a random
    /// confounder. Output = AES-CBC-CTS(Ke, conf‖plaintext) ‖ HMAC-SHA1-96(Ki, conf‖plaintext).
    pub fn encrypt(&self, usage: u32, plaintext: &[u8]) -> Vec<u8> {
        let mut conf = [0u8; BLOCK];
        getrandom::getrandom(&mut conf).expect("getrandom confounder");
        self.encrypt_with_confounder(usage, plaintext, &conf)
    }

    /// Encryption with a caller-supplied confounder — for deterministic tests only.
    pub fn encrypt_with_confounder(&self, usage: u32, plaintext: &[u8], conf: &[u8]) -> Vec<u8> {
        let ke = self.derive(usage, 0xAA);
        let ki = self.derive(usage, 0x55);
        let mut basic = Vec::with_capacity(conf.len() + plaintext.len());
        basic.extend_from_slice(conf);
        basic.extend_from_slice(plaintext);
        let mut out = cbc_cts_encrypt(&ke, &basic);
        out.extend_from_slice(&hmac_sha1_96(&ki, &basic));
        out
    }

    /// Decrypt a ciphertext produced by [`Key::encrypt`] for `usage`, verifying the HMAC and
    /// stripping the confounder.
    pub fn decrypt(&self, usage: u32, ciphertext: &[u8]) -> Result<Vec<u8>, KrbCryptoError> {
        if ciphertext.len() < BLOCK + MAC_LEN {
            return Err(KrbCryptoError::Short);
        }
        let ke = self.derive(usage, 0xAA);
        let ki = self.derive(usage, 0x55);
        let (ct, tag) = ciphertext.split_at(ciphertext.len() - MAC_LEN);
        let basic = cbc_cts_decrypt(&ke, ct);
        let want = hmac_sha1_96(&ki, &basic);
        // Constant-time-ish compare (fixed length).
        if ct_ne(&want, tag) {
            return Err(KrbCryptoError::IntegrityFailed);
        }
        Ok(basic[BLOCK..].to_vec())
    }

    /// The HMAC-SHA1-96 keyed checksum (`hmac-sha1-96-aes*`) over `msg` for `usage`.
    pub fn checksum(&self, usage: u32, msg: &[u8]) -> Vec<u8> {
        let kc = self.derive(usage, 0x99);
        hmac_sha1_96(&kc, msg).to_vec()
    }

    /// Derive a specific-use key `DK(base, usage ‖ key_type_octet)` (0xAA encrypt / 0x55 integrity
    /// / 0x99 checksum).
    fn derive(&self, usage: u32, key_type: u8) -> Vec<u8> {
        let mut constant = Vec::with_capacity(5);
        constant.extend_from_slice(&usage.to_be_bytes());
        constant.push(key_type);
        dk(&self.bytes, &constant, self.etype.key_len())
    }
}

/// RFC 3962 string-to-key: `DK(PBKDF2-HMAC-SHA1(pass, salt, iter, keylen), "kerberos")`.
pub fn string_to_key(etype: Etype, password: &[u8], salt: &[u8], iterations: u32) -> Key {
    let klen = etype.key_len();
    let mut tkey = vec![0u8; klen];
    let _ = pbkdf2::pbkdf2::<HmacSha1>(password, salt, iterations, &mut tkey);
    let key = dk(&tkey, b"kerberos", klen);
    Key { etype, bytes: key }
}

// --- RFC 3961 primitives ----------------------------------------------------------------------

/// `DK(key, constant) = random-to-key(DR(key, constant))`; for AES random-to-key is the identity.
fn dk(key: &[u8], constant: &[u8], out_len: usize) -> Vec<u8> {
    dr(key, constant, out_len)
}

/// `DR(key, constant)`: n-fold the constant to a cipher block, then iteratively ECB-encrypt,
/// chaining each output into the next, until `out_len` bytes are produced.
fn dr(key: &[u8], constant: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len.div_ceil(BLOCK) * BLOCK);
    let mut block = n_fold(constant, BLOCK);
    while out.len() < out_len {
        let enc = aes_encrypt_block(key, &block);
        out.extend_from_slice(&enc);
        block = enc.to_vec();
    }
    out.truncate(out_len);
    out
}

/// RFC 3961 §5.3 n-fold: fold `data` onto `out_bytes` bytes via rotated replication and
/// ones'-complement addition.
fn n_fold(data: &[u8], out_bytes: usize) -> Vec<u8> {
    let in_len = data.len();
    let lcm = lcm(in_len, out_bytes);
    let replicas = lcm / in_len;
    let mut big = Vec::with_capacity(lcm);
    for i in 0..replicas {
        big.extend_from_slice(&rotate_right(data, 13 * i));
    }
    // Ones'-complement sum of each out_bytes-sized chunk.
    let mut acc = vec![0u8; out_bytes];
    for chunk in big.chunks(out_bytes) {
        acc = add_ones_complement(&acc, chunk);
    }
    acc
}

/// Rotate a byte string right by `nbits` bits (circular), matching the reference n-fold rotation.
fn rotate_right(data: &[u8], nbits: usize) -> Vec<u8> {
    let n = data.len();
    let shift_bytes = (nbits / 8) % n;
    let remain = nbits % 8;
    let mut out = vec![0u8; n];
    for i in 0..n {
        let hi = data[(i + 2 * n - shift_bytes) % n] as u16;
        if remain == 0 {
            out[i] = hi as u8;
        } else {
            let lo = data[(i + 2 * n - shift_bytes - 1) % n] as u16;
            out[i] = ((hi >> remain) | ((lo << (8 - remain)) & 0xff)) as u8;
        }
    }
    out
}

/// Ones'-complement addition of two equal-length big-endian byte strings (end-around carry).
fn add_ones_complement(a: &[u8], b: &[u8]) -> Vec<u8> {
    let n = a.len();
    let mut v: Vec<i32> = (0..n).map(|i| a[i] as i32 + b[i] as i32).collect();
    while v.iter().any(|&x| x & !0xff != 0) {
        v = (0..n)
            .map(|i| (v[(i + 1) % n] >> 8) + (v[i] & 0xff))
            .collect();
    }
    v.iter().map(|&x| x as u8).collect()
}

fn gcd(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}
fn lcm(a: usize, b: usize) -> usize {
    a / gcd(a, b) * b
}

// --- AES block + CBC-CTS ----------------------------------------------------------------------

fn aes_encrypt_block(key: &[u8], block: &[u8]) -> [u8; BLOCK] {
    let mut b = GenericArray::clone_from_slice(block);
    match key.len() {
        16 => aes::Aes128::new(GenericArray::from_slice(key)).encrypt_block(&mut b),
        32 => aes::Aes256::new(GenericArray::from_slice(key)).encrypt_block(&mut b),
        _ => unreachable!("validated key length"),
    }
    b.into()
}

fn aes_decrypt_block(key: &[u8], block: &[u8]) -> [u8; BLOCK] {
    let mut b = GenericArray::clone_from_slice(block);
    match key.len() {
        16 => aes::Aes128::new(GenericArray::from_slice(key)).decrypt_block(&mut b),
        32 => aes::Aes256::new(GenericArray::from_slice(key)).decrypt_block(&mut b),
        _ => unreachable!("validated key length"),
    }
    b.into()
}

fn xor16(a: &[u8], b: &[u8]) -> [u8; BLOCK] {
    let mut o = [0u8; BLOCK];
    for i in 0..BLOCK {
        o[i] = a[i] ^ b[i];
    }
    o
}

/// AES-CBC encryption with ciphertext stealing (IV = 0). `data.len()` must be >= one block (the
/// Kerberos confounder guarantees this). Output length equals input length.
fn cbc_cts_encrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let n = data.len();
    let padded = n.div_ceil(BLOCK) * BLOCK;
    let mut p = data.to_vec();
    p.resize(padded, 0);
    let mut iv = [0u8; BLOCK];
    let mut ct = Vec::with_capacity(padded);
    for chunk in p.chunks(BLOCK) {
        let enc = aes_encrypt_block(key, &xor16(chunk, &iv));
        ct.extend_from_slice(&enc);
        iv = enc;
    }
    if n <= BLOCK {
        return ct; // exactly one block: plain CBC, no stealing
    }
    // Swap the last two ciphertext blocks; truncate the final to the plaintext's last-block length.
    let last_len = if n.is_multiple_of(BLOCK) {
        BLOCK
    } else {
        n % BLOCK
    };
    let total = ct.len();
    let mut out = Vec::with_capacity(n);
    out.extend_from_slice(&ct[..total - 2 * BLOCK]);
    out.extend_from_slice(&ct[total - BLOCK..]); // C_N
    out.extend_from_slice(&ct[total - 2 * BLOCK..total - BLOCK][..last_len]); // C_{N-1}[:last_len]
    out
}

/// Inverse of [`cbc_cts_encrypt`].
fn cbc_cts_decrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let n = data.len();
    if n <= BLOCK {
        return aes_decrypt_block(key, data).to_vec(); // IV = 0
    }
    let last_len = if n.is_multiple_of(BLOCK) {
        BLOCK
    } else {
        n % BLOCK
    };
    let nblocks = n.div_ceil(BLOCK); // N plaintext blocks
    let head = nblocks - 2; // full CBC blocks C_1..C_{N-2}
    let c_n = &data[head * BLOCK..head * BLOCK + BLOCK];
    let c_nm1_partial = &data[head * BLOCK + BLOCK..]; // last_len bytes of C_{N-1}

    // Recover the full second-to-last ciphertext block.
    let dec_cn = aes_decrypt_block(key, c_n); // = C_{N-1} XOR P'_N
    let mut c_nm1 = [0u8; BLOCK];
    c_nm1[..last_len].copy_from_slice(c_nm1_partial);
    c_nm1[last_len..].copy_from_slice(&dec_cn[last_len..]); // zero-padded high bytes reveal C_{N-1}
    let p_last = xor16(&dec_cn, &c_nm1); // P'_N; first last_len bytes are the real tail

    let mut out = Vec::with_capacity(n);
    let mut iv = [0u8; BLOCK];
    for b in 0..head {
        let cb = &data[b * BLOCK..b * BLOCK + BLOCK];
        let dec = aes_decrypt_block(key, cb);
        out.extend_from_slice(&xor16(&dec, &iv));
        iv.copy_from_slice(cb);
    }
    // P'_{N-1} = D(C_{N-1}) XOR C_{N-2} (iv holds C_{N-2}, or 0 when N == 2).
    let dec_cnm1 = aes_decrypt_block(key, &c_nm1);
    out.extend_from_slice(&xor16(&dec_cnm1, &iv));
    out.extend_from_slice(&p_last[..last_len]);
    out
}

fn hmac_sha1_96(key: &[u8], msg: &[u8]) -> [u8; MAC_LEN] {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&full[..MAC_LEN]);
    out
}

/// Fixed-length non-equality in constant time.
fn ct_ne(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return true;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn nfold_rfc3961_vectors() {
        // RFC 3961 §5.3.
        assert_eq!(n_fold(b"012345", 8), hex("be072631276b1955"));
        assert_eq!(n_fold(b"password", 7), hex("78a07b6caf85fa"));
        assert_eq!(
            n_fold(b"Rough Consensus, and Running Code", 8),
            hex("bb6ed30870b7f0e0")
        );
        assert_eq!(
            n_fold(b"kerberos", 16),
            hex("6b65726265726f737b9b5b2b93132b93")
        );
    }

    #[test]
    fn string_to_key_rfc3962_vectors() {
        let salt = b"ATHENA.MIT.EDUraeburn";
        // iteration count 1
        assert_eq!(
            string_to_key(Etype::Aes128CtsHmacSha1_96, b"password", salt, 1).bytes,
            hex("42263c6e89f4fc28b8df68ee09799f15")
        );
        assert_eq!(
            string_to_key(Etype::Aes256CtsHmacSha1_96, b"password", salt, 1).bytes,
            hex("fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161")
        );
        // iteration count 1200
        assert_eq!(
            string_to_key(Etype::Aes128CtsHmacSha1_96, b"password", salt, 1200).bytes,
            hex("4c01cd46d632d01e6dbe230a01ed642a")
        );
        assert_eq!(
            string_to_key(Etype::Aes256CtsHmacSha1_96, b"password", salt, 1200).bytes,
            hex("55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a")
        );
    }

    #[test]
    fn cts_round_trips_every_length_class() {
        // etype 18 key from a KAT, exercised across all CTS block-length classes.
        let key = string_to_key(
            Etype::Aes256CtsHmacSha1_96,
            b"password",
            b"ATHENA.MIT.EDUraeburn",
            1200,
        )
        .bytes;
        for &len in &[16usize, 17, 31, 32, 33, 47, 48, 63, 64, 100] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
            let ct = cbc_cts_encrypt(&key, &data);
            assert_eq!(ct.len(), len, "CTS preserves length (len={len})");
            assert_eq!(cbc_cts_decrypt(&key, &ct), data, "round-trip (len={len})");
        }
    }

    #[test]
    fn single_block_cts_is_plain_cbc_with_zero_iv() {
        // For exactly one block, CTS == AES-ECB (IV = 0), so decrypt(enc(x)) == x and the
        // ciphertext equals the raw AES encryption of the block.
        let key = hex("000102030405060708090a0b0c0d0e0f"); // aes128
        let pt = hex("00112233445566778899aabbccddeeff");
        let ct = cbc_cts_encrypt(&key, &pt);
        assert_eq!(ct, aes_encrypt_block(&key, &pt).to_vec());
        assert_eq!(cbc_cts_decrypt(&key, &ct), pt);
    }

    #[test]
    fn encrypt_decrypt_round_trip_and_tamper_detection() {
        for etype in [Etype::Aes128CtsHmacSha1_96, Etype::Aes256CtsHmacSha1_96] {
            let key = string_to_key(etype, b"Sekret", b"LAB.LOCALuser", 4096);
            let usage = 3u32;
            let msg = b"the quick brown fox jumps over the lazy dog, twice over!";
            let conf = vec![0x5Au8; 16];
            let ct = key.encrypt_with_confounder(usage, msg, &conf);
            // Ciphertext = CTS(conf||msg) [= conf+msg length] + 12-byte HMAC.
            assert_eq!(ct.len(), 16 + msg.len() + MAC_LEN);
            assert_eq!(key.decrypt(usage, &ct).unwrap(), msg);
            // Wrong usage must not decrypt.
            assert!(key.decrypt(usage + 1, &ct).is_err());
            // Tamper a ciphertext byte → integrity failure.
            let mut bad = ct.clone();
            bad[0] ^= 1;
            assert_eq!(
                key.decrypt(usage, &bad),
                Err(KrbCryptoError::IntegrityFailed)
            );
        }
    }

    #[test]
    fn checksum_is_stable_and_usage_scoped() {
        let key = string_to_key(Etype::Aes256CtsHmacSha1_96, b"pw", b"LAB.LOCAL", 4096);
        let a = key.checksum(2, b"hello");
        let b = key.checksum(2, b"hello");
        let c = key.checksum(4, b"hello");
        assert_eq!(a.len(), MAC_LEN);
        assert_eq!(a, b); // deterministic
        assert_ne!(a, c); // usage-scoped key
    }

    #[test]
    fn etype_ids_round_trip() {
        assert_eq!(Etype::from_id(17), Some(Etype::Aes128CtsHmacSha1_96));
        assert_eq!(Etype::from_id(18), Some(Etype::Aes256CtsHmacSha1_96));
        assert_eq!(Etype::from_id(23), None);
        assert_eq!(Etype::Aes256CtsHmacSha1_96.id(), 18);
        assert_eq!(Etype::Aes256CtsHmacSha1_96.key_len(), 32);
    }
}
