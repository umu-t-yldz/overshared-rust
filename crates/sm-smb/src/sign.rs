//! SMB2/SMB3 message signing (MS-SMB2 3.1.4.1 "Signing An Outgoing Message" and the key
//! derivation in 3.1.4.2).
//!
//! * SMB 2.0.2 / 2.1 — signature = `HMAC-SHA256(SessionKey, message)[..16]`.
//! * SMB 3.x — signature = `AES-128-CMAC(SigningKey, message)`, where `SigningKey` is derived
//!   from the session key with the NIST SP800-108 counter-mode KDF (HMAC-SHA256 PRF).
//!
//! In every case the 16-byte Signature field (header offset 48) is zeroed and the
//! `SMB2_FLAGS_SIGNED` flag (header offset 16) is set *before* the MAC is computed over the whole
//! message (header + body).
//!
//! The KDF labels/contexts and the exact fixed-input layout are ported from, and corroborated by,
//! two independent interop implementations (fortra/impacket and jborean93/smbprotocol). The
//! AES-CMAC primitive is verified in-tree against the RFC 4493 test vectors.

use aes::Aes128;
use cmac::Cmac;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;
type CmacAes128 = Cmac<Aes128>;

const FLAGS_OFFSET: usize = 16;
const SIG_OFFSET: usize = 48;
const SIG_LEN: usize = 16;
const HEADER_LEN: usize = 64;
const FLAG_SIGNED: u32 = 0x0000_0008;

/// Raw AES-128-CMAC (RFC 4493). `key` must be 16 bytes.
pub fn aes_cmac(key: &[u8], msg: &[u8]) -> [u8; 16] {
    let mut mac = <CmacAes128 as Mac>::new_from_slice(key).expect("AES-CMAC key must be 16 bytes");
    mac.update(msg);
    let out = mac.finalize().into_bytes();
    let mut sig = [0u8; 16];
    sig.copy_from_slice(&out);
    sig
}

/// HMAC-SHA256 over `msg` keyed by `key`.
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    let out = mac.finalize().into_bytes();
    let mut d = [0u8; 32];
    d.copy_from_slice(&out);
    d
}

/// NIST SP800-108 counter-mode KDF with an HMAC-SHA256 PRF (MS-SMB2 key derivation).
///
/// Fixed input per block: `BE32(i) || label || 0x00 || context || BE32(l_bits)`. SMB passes a
/// null-terminated `label` (e.g. `b"SMB2AESCMAC\0"`); the `0x00` separator here is in addition to
/// that, matching Windows/impacket/smbprotocol.
pub fn kdf_counter_mode(ki: &[u8], label: &[u8], context: &[u8], l_bits: u32) -> Vec<u8> {
    let out_len = (l_bits / 8) as usize;
    let mut out: Vec<u8> = Vec::with_capacity(out_len.max(32));
    let mut i: u32 = 1;
    while out.len() < out_len {
        let mut input = Vec::with_capacity(4 + label.len() + 1 + context.len() + 4);
        input.extend_from_slice(&i.to_be_bytes());
        input.extend_from_slice(label);
        input.push(0x00);
        input.extend_from_slice(context);
        input.extend_from_slice(&l_bits.to_be_bytes());
        out.extend_from_slice(&hmac_sha256(ki, &input));
        i += 1;
    }
    out.truncate(out_len);
    out
}

/// A resolved signer: the 16-byte key and whether to use AES-CMAC (SMB 3.x) or HMAC-SHA256
/// (SMB 2.x) to compute the signature.
#[derive(Clone, Copy, Debug)]
pub struct Signer {
    pub key: [u8; 16],
    pub cmac: bool,
}

impl Signer {
    /// Derive the signer for a dialect from the NTLM-exported `session_key`. `preauth_hash` is
    /// only used for SMB 3.1.1 (the running preauth-integrity SHA-512); pass `&[]` otherwise.
    pub fn new(session_key: &[u8; 16], dialect: u16, preauth_hash: &[u8]) -> Self {
        // Dialect constants: 2.0.2=0x0202, 2.1=0x0210, 3.0=0x0300, 3.0.2=0x0302, 3.1.1=0x0311.
        if dialect < 0x0300 {
            // SMB 2.x: the session key IS the HMAC-SHA256 key, no derivation.
            Signer {
                key: *session_key,
                cmac: false,
            }
        } else {
            let derived = if dialect >= 0x0311 {
                kdf_counter_mode(session_key, b"SMBSigningKey\x00", preauth_hash, 128)
            } else {
                kdf_counter_mode(session_key, b"SMB2AESCMAC\x00", b"SmbSign\x00", 128)
            };
            let mut key = [0u8; 16];
            key.copy_from_slice(&derived[..16]);
            Signer { key, cmac: true }
        }
    }

    fn mac(&self, msg: &[u8]) -> [u8; 16] {
        if self.cmac {
            aes_cmac(&self.key, msg)
        } else {
            let full = hmac_sha256(&self.key, msg);
            let mut s = [0u8; 16];
            s.copy_from_slice(&full[..16]);
            s
        }
    }

    /// Sign a full SMB2 message in place: set `SMB2_FLAGS_SIGNED`, zero the Signature field,
    /// compute the MAC over the whole message, and write it into the Signature field. No-op on a
    /// buffer shorter than the 64-byte header.
    pub fn sign_in_place(&self, msg: &mut [u8]) {
        if msg.len() < HEADER_LEN {
            return;
        }
        let mut flags = u32::from_le_bytes(msg[FLAGS_OFFSET..FLAGS_OFFSET + 4].try_into().unwrap());
        flags |= FLAG_SIGNED;
        msg[FLAGS_OFFSET..FLAGS_OFFSET + 4].copy_from_slice(&flags.to_le_bytes());
        for b in &mut msg[SIG_OFFSET..SIG_OFFSET + SIG_LEN] {
            *b = 0;
        }
        let sig = self.mac(msg);
        msg[SIG_OFFSET..SIG_OFFSET + SIG_LEN].copy_from_slice(&sig);
    }

    /// Verify the signature on a received SMB2 message: recompute the MAC over the message with
    /// its Signature field zeroed and compare to the field's stored value. The message's flags
    /// are left as-is (the sender already set `SMB2_FLAGS_SIGNED`).
    pub fn verify(&self, msg: &[u8]) -> bool {
        if msg.len() < HEADER_LEN {
            return false;
        }
        let mut stored = [0u8; 16];
        stored.copy_from_slice(&msg[SIG_OFFSET..SIG_OFFSET + SIG_LEN]);
        let mut buf = msg.to_vec();
        for b in &mut buf[SIG_OFFSET..SIG_OFFSET + SIG_LEN] {
            *b = 0;
        }
        let computed = self.mac(&buf);
        // Constant-time-ish comparison (fixed 16 bytes).
        computed
            .iter()
            .zip(stored.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // RFC 4493 Appendix D test vectors for AES-128-CMAC.
    const RFC4493_KEY: &str = "2b7e151628aed2a6abf7158809cf4f3c";
    const M64: &str = "6bc1bee22e409f96e93d7e117393172a\
                       ae2d8a571e03ac9c9eb76fac45af8e51\
                       30c81c46a35ce411e5fbc1191a0a52ef\
                       f69f2445df4f9b17ad2b417be66c3710";

    #[test]
    fn aes_cmac_matches_rfc4493() {
        let key = unhex(RFC4493_KEY);
        let full = unhex(M64);
        // Example 1: empty message.
        assert_eq!(
            aes_cmac(&key, &[]),
            unhex("bb1d6929e95937287fa37d129b756746").as_slice()
        );
        // Example 2: 16-byte message.
        assert_eq!(
            aes_cmac(&key, &full[..16]),
            unhex("070a16b46b4d4144f79bdd9dd04a287c").as_slice()
        );
        // Example 3: 40-byte message.
        assert_eq!(
            aes_cmac(&key, &full[..40]),
            unhex("dfa66747de9ae63030ca32611497c827").as_slice()
        );
        // Example 4: 64-byte message.
        assert_eq!(
            aes_cmac(&key, &full),
            unhex("51f0bebf7e3b9d92fc49741779363cfe").as_slice()
        );
    }

    #[test]
    fn kdf_layout_is_exact_and_deterministic() {
        let ki = [0x11u8; 16];
        let k = kdf_counter_mode(&ki, b"SMB2AESCMAC\x00", b"SmbSign\x00", 128);
        assert_eq!(k.len(), 16);
        // Deterministic.
        assert_eq!(
            k,
            kdf_counter_mode(&ki, b"SMB2AESCMAC\x00", b"SmbSign\x00", 128)
        );
        // Pins the exact SP800-108 fixed-input byte layout: BE32(1) || label || 0x00 || context
        // || BE32(128), HMAC-SHA256, first 16 bytes. (Guards the layout against regressions.)
        let mut input = Vec::new();
        input.extend_from_slice(&1u32.to_be_bytes());
        input.extend_from_slice(b"SMB2AESCMAC\x00");
        input.push(0x00);
        input.extend_from_slice(b"SmbSign\x00");
        input.extend_from_slice(&128u32.to_be_bytes());
        let expected = super::hmac_sha256(&ki, &input);
        assert_eq!(k, expected[..16]);
    }

    #[test]
    fn different_dialects_derive_different_keys() {
        let sk = [0x22u8; 16];
        let s202 = Signer::new(&sk, 0x0202, &[]);
        let s21 = Signer::new(&sk, 0x0210, &[]);
        let s30 = Signer::new(&sk, 0x0302, &[]);
        let s311 = Signer::new(&sk, 0x0311, &[0xAB; 64]);
        // 2.x uses the session key directly (HMAC), 3.x derives and uses CMAC.
        assert!(!s202.cmac && !s21.cmac);
        assert_eq!(s202.key, sk);
        assert!(s30.cmac && s311.cmac);
        assert_ne!(s30.key, sk);
        assert_ne!(s30.key, s311.key); // different label/context
    }

    fn fake_message(len: usize) -> Vec<u8> {
        // A buffer that looks like a 64-byte SMB2 header + body (contents arbitrary for signing).
        let mut m = vec![0u8; len];
        m[0..4].copy_from_slice(b"\xfeSMB");
        m[4..6].copy_from_slice(&64u16.to_le_bytes());
        for (i, b) in m.iter_mut().enumerate().skip(HEADER_LEN) {
            *b = (i & 0xff) as u8;
        }
        m
    }

    #[test]
    fn sign_then_verify_roundtrips_cmac_and_hmac() {
        for dialect in [0x0210u16, 0x0302u16] {
            let signer = Signer::new(&[0x33u8; 16], dialect, &[]);
            let mut msg = fake_message(200);
            signer.sign_in_place(&mut msg);
            // SIGNED flag set.
            let flags = u32::from_le_bytes(msg[16..20].try_into().unwrap());
            assert_ne!(
                flags & FLAG_SIGNED,
                0,
                "SIGNED flag set (dialect {dialect:#x})"
            );
            // Signature field is non-zero.
            assert!(msg[48..64].iter().any(|&b| b != 0));
            // Verifies.
            assert!(signer.verify(&msg), "verify (dialect {dialect:#x})");
            // Tamper the body -> fails.
            let mut tampered = msg.clone();
            tampered[100] ^= 0x01;
            assert!(
                !signer.verify(&tampered),
                "tamper detected (dialect {dialect:#x})"
            );
            // Wrong key -> fails.
            let other = Signer::new(&[0x44u8; 16], dialect, &[]);
            assert!(
                !other.verify(&msg),
                "wrong key rejected (dialect {dialect:#x})"
            );
        }
    }

    #[test]
    fn short_buffer_is_noop() {
        let signer = Signer::new(&[0u8; 16], 0x0302, &[]);
        let mut tiny = vec![0u8; 10];
        signer.sign_in_place(&mut tiny); // must not panic
        assert!(!signer.verify(&tiny));
    }
}
