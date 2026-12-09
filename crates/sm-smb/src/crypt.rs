//! SMB3 encryption (MS-SMB2 3.1.4.3): AES-128-GCM AEAD over the SMB2 TRANSFORM_HEADER.
//!
//! Once an authenticated SMB 3.1.1 session turns encryption on, every outgoing SMB2 message is
//! wrapped in a 52-byte TRANSFORM_HEADER and its bytes replaced by AES-128-GCM ciphertext; the
//! 16-byte GCM tag travels in the header's Signature field and authenticates both the message and
//! the header's own nonce / size / flags / session fields (the AAD). Encrypted messages are **not**
//! separately signed — the AEAD tag is the integrity check (MS-SMB2 3.1.4.3).
//!
//! The two 3.1.1 cipher keys come from the SP800-108 counter-mode KDF (the same one the signing key
//! uses, [`crate::sign::kdf_counter_mode`]) over the NTLM session key, with the final
//! preauth-integrity hash as the context: the client→server direction uses label
//! `SMBC2SCipherKey`, the server→client direction `SMBS2CCipherKey`. Labels/contexts are ported
//! from and corroborated by two interop implementations (fortra/impacket, jborean93/smbprotocol).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce};

use crate::sign::kdf_counter_mode;

/// TRANSFORM_HEADER ProtocolId: `0xFD 'S' 'M' 'B'` — distinguishes an encrypted frame from a plain
/// SMB2 message (whose ProtocolId is `0xFE 'S' 'M' 'B'`).
pub const TRANSFORM_PROTOCOL_ID: [u8; 4] = [0xFD, b'S', b'M', b'B'];
/// Length of the SMB2 TRANSFORM_HEADER (MS-SMB2 2.2.41).
pub const TRANSFORM_HEADER_LEN: usize = 52;
/// SMB2_ENCRYPTION_CAPABILITIES cipher id for AES-128-GCM.
pub const CIPHER_AES128_GCM: u16 = 0x0002;
/// SMB2_ENCRYPTION_CAPABILITIES cipher id for AES-128-CCM. Advertised by some older servers; not
/// implemented here (we offer GCM only).
pub const CIPHER_AES128_CCM: u16 = 0x0001;

/// Whether a received frame is a TRANSFORM_HEADER (encrypted) rather than a plain SMB2 message.
pub fn is_transform(frame: &[u8]) -> bool {
    frame.len() >= 4 && frame[0..4] == TRANSFORM_PROTOCOL_ID
}

#[derive(Debug, thiserror::Error)]
pub enum CryptError {
    #[error("transform frame shorter than the 52-byte header")]
    TooShort,
    #[error("frame is not a TRANSFORM_HEADER")]
    BadProtocolId,
    #[error("AES-GCM authentication failed (tampered, wrong key, or a MITM)")]
    AuthFailed,
}

/// Per-session SMB3 encryptor/decryptor for dialect 3.1.1 (AES-128-GCM).
pub struct Cryptor {
    enc: Aes128Gcm, // client -> server: encrypts our outgoing messages
    dec: Aes128Gcm, // server -> client: decrypts responses
    session_id: u64,
    nonce_ctr: u64,
}

impl Cryptor {
    /// Derive the AES-128-GCM session keys for dialect 3.1.1 from the NTLM `session_key` and the
    /// final `preauth_hash` (the running preauth-integrity hash through the last session-setup
    /// request — the same value the signing key is derived from).
    pub fn new_311(session_key: &[u8; 16], preauth_hash: &[u8], session_id: u64) -> Self {
        let c2s = kdf_counter_mode(session_key, b"SMBC2SCipherKey\x00", preauth_hash, 128);
        let s2c = kdf_counter_mode(session_key, b"SMBS2CCipherKey\x00", preauth_hash, 128);
        let enc = Aes128Gcm::new_from_slice(&c2s[..16]).expect("16-byte GCM key");
        let dec = Aes128Gcm::new_from_slice(&s2c[..16]).expect("16-byte GCM key");
        Cryptor {
            enc,
            dec,
            session_id,
            nonce_ctr: 1,
        }
    }

    /// Wrap one plaintext SMB2 message (header + body) in a TRANSFORM_HEADER, returning
    /// `header(52) || ciphertext`. The GCM nonce is a per-message monotonic counter, unique under
    /// the client→server key as GCM requires.
    pub fn encrypt(&mut self, plain: &[u8]) -> Vec<u8> {
        let ctr = self.nonce_ctr;
        self.nonce_ctr = self.nonce_ctr.wrapping_add(1);

        let mut hdr = [0u8; TRANSFORM_HEADER_LEN];
        hdr[0..4].copy_from_slice(&TRANSFORM_PROTOCOL_ID);
        // [4..20] Signature: the 16-byte GCM tag, written after encryption.
        // [20..36] Nonce: 16 bytes on the wire; AES-GCM uses the first 12, and MS-SMB2 requires the
        // trailing 4 to be zero. Put the LE counter in the low 8 bytes.
        hdr[20..28].copy_from_slice(&ctr.to_le_bytes());
        hdr[36..40].copy_from_slice(&(plain.len() as u32).to_le_bytes()); // OriginalMessageSize
                                                                          // [40..42] Reserved = 0.
        hdr[42..44].copy_from_slice(&1u16.to_le_bytes()); // Flags/EncryptionAlgorithm = Encrypted
        hdr[44..52].copy_from_slice(&self.session_id.to_le_bytes());

        // AAD = the TRANSFORM_HEADER from the Nonce field to the end (bytes 20..52).
        let aad = hdr[20..TRANSFORM_HEADER_LEN].to_vec();
        let nonce = Nonce::from_slice(&hdr[20..32]);
        let ct_tag = self
            .enc
            .encrypt(
                nonce,
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .expect("AES-GCM encryption does not fail for valid inputs");
        // RustCrypto appends the 16-byte tag; SMB carries it in the Signature field instead.
        let (ct, tag) = ct_tag.split_at(ct_tag.len() - 16);
        hdr[4..20].copy_from_slice(tag);

        let mut out = Vec::with_capacity(TRANSFORM_HEADER_LEN + ct.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(ct);
        out
    }

    /// Unwrap a TRANSFORM_HEADER-framed response (`header(52) || ciphertext`) to the plaintext SMB2
    /// message. Fails if the frame is malformed or the GCM tag does not authenticate.
    pub fn decrypt(&self, wrapped: &[u8]) -> Result<Vec<u8>, CryptError> {
        if wrapped.len() < TRANSFORM_HEADER_LEN {
            return Err(CryptError::TooShort);
        }
        if wrapped[0..4] != TRANSFORM_PROTOCOL_ID {
            return Err(CryptError::BadProtocolId);
        }
        let tag = &wrapped[4..20];
        let aad = &wrapped[20..TRANSFORM_HEADER_LEN];
        let nonce = Nonce::from_slice(&wrapped[20..32]);
        let ct = &wrapped[TRANSFORM_HEADER_LEN..];
        let mut ct_tag = Vec::with_capacity(ct.len() + 16);
        ct_tag.extend_from_slice(ct);
        ct_tag.extend_from_slice(tag);
        self.dec
            .decrypt(nonce, Payload { msg: &ct_tag, aad })
            .map_err(|_| CryptError::AuthFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cryptor() -> Cryptor {
        // Arbitrary but fixed inputs — the keys are deterministic from them.
        Cryptor::new_311(&[0x5Au8; 16], &[0xC3u8; 64], 0x0011_2233_4455_6677)
    }

    /// Build a peer `Cryptor` that decrypts what `a` (keyed by `sk`/`ph`) encrypts: its decrypt key
    /// must equal `a`'s client→server key, so derive that same key into the `dec` slot.
    fn peer_for(sk: &[u8; 16], ph: &[u8], session_id: u64) -> Cryptor {
        let c2s = kdf_counter_mode(sk, b"SMBC2SCipherKey\x00", ph, 128);
        let k = Aes128Gcm::new_from_slice(&c2s[..16]).unwrap();
        Cryptor {
            enc: k.clone(),
            dec: k,
            session_id,
            nonce_ctr: 1,
        }
    }

    #[test]
    fn encrypt_builds_a_well_formed_transform_header() {
        let mut client = cryptor();
        let plain = b"\xfeSMBhello this is a plaintext SMB2 message body........";
        let wrapped = client.encrypt(plain);
        assert!(is_transform(&wrapped));
        assert_eq!(wrapped.len(), TRANSFORM_HEADER_LEN + plain.len());
        // OriginalMessageSize field matches the plaintext length.
        assert_eq!(
            u32::from_le_bytes(wrapped[36..40].try_into().unwrap()) as usize,
            plain.len()
        );
        // Flags/EncryptionAlgorithm = Encrypted (0x0001).
        assert_eq!(u16::from_le_bytes(wrapped[42..44].try_into().unwrap()), 1);
        // The trailing 4 bytes of the 16-byte Nonce field must be zero (GCM uses 12).
        assert_eq!(&wrapped[32..36], &[0u8; 4]);
    }

    #[test]
    fn decrypt_roundtrips_with_matching_key() {
        let (sk, ph, session) = (&[1u8; 16], &[2u8; 64], 0xDEAD_BEEF_0000_0001);
        let mut a = Cryptor::new_311(sk, ph, session);
        let peer = peer_for(sk, ph, session);
        let plain = b"top secret share list payload, recovered only if GCM is correct";
        let wrapped = a.encrypt(plain);
        let out = peer.decrypt(&wrapped).expect("decrypt");
        assert_eq!(out, plain);
    }

    #[test]
    fn tampered_frame_fails_auth() {
        let (sk, ph, session) = (&[9u8; 16], &[8u8; 64], 7u64);
        let mut a = Cryptor::new_311(sk, ph, session);
        let peer = peer_for(sk, ph, session);
        let mut wrapped = a.encrypt(b"authentic message body for the GCM tamper test!!");
        // Flip a ciphertext byte -> GCM tag no longer authenticates.
        let last = wrapped.len() - 1;
        wrapped[last] ^= 0x01;
        assert!(matches!(
            peer.decrypt(&wrapped),
            Err(CryptError::AuthFailed)
        ));
    }

    #[test]
    fn rejects_non_transform_and_short() {
        let c = cryptor();
        assert!(matches!(c.decrypt(&[0u8; 10]), Err(CryptError::TooShort)));
        let mut not_transform = vec![0u8; TRANSFORM_HEADER_LEN + 4];
        not_transform[0..4].copy_from_slice(b"\xfeSMB"); // plain SMB2, not a transform frame
        assert!(matches!(
            c.decrypt(&not_transform),
            Err(CryptError::BadProtocolId)
        ));
    }

    #[test]
    fn nonce_advances_per_message() {
        let mut c = cryptor();
        let w1 = c.encrypt(b"first");
        let w2 = c.encrypt(b"second");
        // Nonce counter in the low 8 bytes of the Nonce field differs between messages.
        assert_ne!(&w1[20..28], &w2[20..28]);
    }
}
