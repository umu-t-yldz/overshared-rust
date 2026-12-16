//! RFC 4121 GSS-API per-message tokens for the AES Kerberos mechanism (the CFX tokens): Wrap and
//! Unwrap for a SASL security layer (LDAP sign/seal) plus GetMIC and VerifyMIC. Built on the RFC
//! 3961 crypto core (crate::crypto::Key); the caller supplies the context key (ticket session key
//! or an acceptor subkey) and the sequence number, keeping this layer key-selection agnostic.

use crate::crypto::{Key, KrbCryptoError};

/// RFC 4121 2.6 key usage numbers for the per-message tokens.
pub const KG_USAGE_ACCEPTOR_SEAL: u32 = 22;
pub const KG_USAGE_ACCEPTOR_SIGN: u32 = 23;
pub const KG_USAGE_INITIATOR_SEAL: u32 = 24;
pub const KG_USAGE_INITIATOR_SIGN: u32 = 25;

const TOK_WRAP: [u8; 2] = [0x05, 0x04];
const TOK_MIC: [u8; 2] = [0x04, 0x04];

/// Wrap/MIC token header flag bits (RFC 4121 4.2.2).
const FLAG_SENT_BY_ACCEPTOR: u8 = 0x01;
const FLAG_SEALED: u8 = 0x02;
const FLAG_ACCEPTOR_SUBKEY: u8 = 0x04;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GssError {
    #[error("gss token too short")]
    Short,
    #[error("unexpected gss token id")]
    BadTokenId,
    #[error("gss integrity check failed")]
    Integrity,
    #[error("gss crypto: {0}")]
    Crypto(String),
}

impl From<KrbCryptoError> for GssError {
    fn from(e: KrbCryptoError) -> Self {
        GssError::Crypto(format!("{e}"))
    }
}

/// Rotate data right by count octets (RFC 4121 4.2.5 RRC); the inverse of rotate_left.
#[cfg(test)]
fn rotate_right(data: &[u8], count: usize) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let r = count % data.len();
    let split = data.len() - r;
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&data[split..]);
    out.extend_from_slice(&data[..split]);
    out
}

/// Rotate data left by count octets (undo an RRC right-rotation).
fn rotate_left(data: &[u8], count: usize) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let r = count % data.len();
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&data[r..]);
    out.extend_from_slice(&data[..r]);
    out
}

/// Build a 16-byte CFX wrap token header. ec and rrc are big-endian; seq fills the low 4 bytes of
/// the 8-byte SND_SEQ (the high 4 are zero, as Windows emits).
fn wrap_header(flags: u8, ec: u16, rrc: u16, seq: u64) -> [u8; 16] {
    let mut h = [0u8; 16];
    h[0..2].copy_from_slice(&TOK_WRAP);
    h[2] = flags;
    h[3] = 0xff; // filler
    h[4..6].copy_from_slice(&ec.to_be_bytes());
    h[6..8].copy_from_slice(&rrc.to_be_bytes());
    h[8..16].copy_from_slice(&seq.to_be_bytes());
    h
}

/// Flags an initiator sets on tokens it sends: never SentByAcceptor, Sealed iff confidential, and
/// AcceptorSubkey iff the per-message key came from the acceptor AP-REP subkey.
fn initiator_flags(seal: bool, acceptor_subkey: bool) -> u8 {
    let mut f = 0u8;
    if seal {
        f |= FLAG_SEALED;
    }
    if acceptor_subkey {
        f |= FLAG_ACCEPTOR_SUBKEY;
    }
    f
}

/// GSS_Wrap as the initiator (RFC 4121 4.2.6.2 with confidentiality, 4.2.6.1 without). Produces the
/// complete token. We always send RRC = 0 (no rotation) and, for AES, EC = 0 filler.
pub fn wrap(key: &Key, seq: u64, plaintext: &[u8], seal: bool, acceptor_subkey: bool) -> Vec<u8> {
    let flags = initiator_flags(seal, acceptor_subkey);
    let usage = KG_USAGE_INITIATOR_SEAL;
    if seal {
        let header = wrap_header(flags, 0, 0, seq);
        let mut data = Vec::with_capacity(plaintext.len() + 16);
        data.extend_from_slice(plaintext);
        data.extend_from_slice(&header);
        let enc = key.encrypt(usage, &data);
        let mut token = Vec::with_capacity(16 + enc.len());
        token.extend_from_slice(&header);
        token.extend_from_slice(&enc); // RRC = 0
        token
    } else {
        let header0 = wrap_header(flags, 0, 0, seq);
        let mut to_sign = Vec::with_capacity(plaintext.len() + 16);
        to_sign.extend_from_slice(plaintext);
        to_sign.extend_from_slice(&header0);
        let mac = key.checksum(usage, &to_sign);
        let header = wrap_header(flags, mac.len() as u16, 0, seq);
        let mut token = Vec::with_capacity(16 + plaintext.len() + mac.len());
        token.extend_from_slice(&header);
        token.extend_from_slice(plaintext); // RRC = 0
        token.extend_from_slice(&mac);
        token
    }
}

/// GSS_Unwrap: recover the plaintext from a wrap token (either peer), verifying integrity.
pub fn unwrap(key: &Key, token: &[u8]) -> Result<Vec<u8>, GssError> {
    if token.len() < 16 {
        return Err(GssError::Short);
    }
    if token[0..2] != TOK_WRAP {
        return Err(GssError::BadTokenId);
    }
    let flags = token[2];
    let sealed = flags & FLAG_SEALED != 0;
    let ec = u16::from_be_bytes([token[4], token[5]]) as usize;
    let rrc = u16::from_be_bytes([token[6], token[7]]) as usize;
    let usage = if flags & FLAG_SENT_BY_ACCEPTOR != 0 {
        KG_USAGE_ACCEPTOR_SEAL
    } else {
        KG_USAGE_INITIATOR_SEAL
    };
    // The header used during crypto has RRC zeroed (RFC 4121 4.2.6: RRC set after signing/encrypt).
    let mut header0 = [0u8; 16];
    header0.copy_from_slice(&token[0..16]);
    header0[6] = 0;
    header0[7] = 0;

    let body = rotate_left(&token[16..], rrc);
    if sealed {
        let dec = key.decrypt(usage, &body)?;
        if dec.len() < 16 + ec {
            return Err(GssError::Short);
        }
        let header_copy = &dec[dec.len() - 16..];
        if header_copy != header0 {
            return Err(GssError::Integrity);
        }
        Ok(dec[..dec.len() - 16 - ec].to_vec())
    } else {
        if body.len() < ec {
            return Err(GssError::Short);
        }
        let (plaintext, mac) = body.split_at(body.len() - ec);
        // A non-confidential wrap computes the checksum with EC = 0 (and RRC = 0).
        let mut hs = header0;
        hs[4] = 0;
        hs[5] = 0;
        let mut to_sign = Vec::with_capacity(plaintext.len() + 16);
        to_sign.extend_from_slice(plaintext);
        to_sign.extend_from_slice(&hs);
        let expect = key.checksum(usage, &to_sign);
        if expect != mac {
            return Err(GssError::Integrity);
        }
        Ok(plaintext.to_vec())
    }
}

/// Build a 16-byte MIC token header (RFC 4121 4.2.6.1): TOK_ID 04 04, flags, 5 filler, SND_SEQ.
fn mic_header(flags: u8, seq: u64) -> [u8; 16] {
    let mut h = [0u8; 16];
    h[0..2].copy_from_slice(&TOK_MIC);
    h[2] = flags;
    h[3..8].copy_from_slice(&[0xff; 5]);
    h[8..16].copy_from_slice(&seq.to_be_bytes());
    h
}

/// GSS_GetMIC as the initiator: a detached signature over message (RFC 4121 4.2.6.1).
pub fn get_mic(key: &Key, seq: u64, message: &[u8], acceptor_subkey: bool) -> Vec<u8> {
    let mut flags = 0u8;
    if acceptor_subkey {
        flags |= FLAG_ACCEPTOR_SUBKEY;
    }
    let header = mic_header(flags, seq);
    let mut to_sign = Vec::with_capacity(message.len() + 16);
    to_sign.extend_from_slice(message);
    to_sign.extend_from_slice(&header);
    let mac = key.checksum(KG_USAGE_INITIATOR_SIGN, &to_sign);
    let mut token = Vec::with_capacity(16 + mac.len());
    token.extend_from_slice(&header);
    token.extend_from_slice(&mac);
    token
}

/// GSS_VerifyMIC: check a MIC token (from either peer) over message.
pub fn verify_mic(key: &Key, token: &[u8], message: &[u8]) -> Result<(), GssError> {
    if token.len() < 16 {
        return Err(GssError::Short);
    }
    if token[0..2] != TOK_MIC {
        return Err(GssError::BadTokenId);
    }
    let flags = token[2];
    let usage = if flags & FLAG_SENT_BY_ACCEPTOR != 0 {
        KG_USAGE_ACCEPTOR_SIGN
    } else {
        KG_USAGE_INITIATOR_SIGN
    };
    let header = &token[0..16];
    let mac = &token[16..];
    let mut to_sign = Vec::with_capacity(message.len() + 16);
    to_sign.extend_from_slice(message);
    to_sign.extend_from_slice(header);
    let expect = key.checksum(usage, &to_sign);
    if expect != mac {
        return Err(GssError::Integrity);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Etype;

    fn key() -> Key {
        Key::new(Etype::Aes256CtsHmacSha1_96, vec![0x11; 32]).unwrap()
    }

    #[test]
    fn wrap_seal_round_trips() {
        let k = key();
        let pt = b"ldap search request bytes";
        let tok = wrap(&k, 1, pt, true, true);
        assert_eq!(&tok[0..2], &TOK_WRAP);
        assert_eq!(tok[2] & FLAG_SEALED, FLAG_SEALED);
        assert_eq!(tok[2] & FLAG_ACCEPTOR_SUBKEY, FLAG_ACCEPTOR_SUBKEY);
        assert_eq!(unwrap(&k, &tok).unwrap(), pt);
    }

    #[test]
    fn wrap_integrity_only_round_trips() {
        let k = key();
        let pt = b"signed only";
        let tok = wrap(&k, 7, pt, false, false);
        assert_eq!(tok[2] & FLAG_SEALED, 0);
        let ec = u16::from_be_bytes([tok[4], tok[5]]) as usize;
        assert!(ec >= 12);
        assert_eq!(unwrap(&k, &tok).unwrap(), pt);
    }

    #[test]
    fn tampering_is_detected() {
        let k = key();
        let mut tok = wrap(&k, 2, b"secret", true, false);
        let last = tok.len() - 1;
        tok[last] ^= 0x01;
        assert!(unwrap(&k, &tok).is_err());
    }

    #[test]
    fn rrc_rotation_is_reversible() {
        let k = key();
        let pt = b"rotated token body";
        let mut tok = wrap(&k, 3, pt, true, true);
        let body = tok.split_off(16);
        let rrc = 5u16;
        let rotated = rotate_right(&body, rrc as usize);
        tok[6..8].copy_from_slice(&rrc.to_be_bytes());
        tok.extend_from_slice(&rotated);
        assert_eq!(unwrap(&k, &tok).unwrap(), pt);
    }

    #[test]
    fn mic_round_trips_and_detects_tampering() {
        let k = key();
        let msg = b"mechListMIC input";
        let tok = get_mic(&k, 9, msg, true);
        assert_eq!(&tok[0..2], &TOK_MIC);
        verify_mic(&k, &tok, msg).unwrap();
        assert!(verify_mic(&k, &tok, b"different message").is_err());
    }

    #[test]
    fn acceptor_token_uses_acceptor_usage() {
        let k = key();
        let pt = b"from the server";
        let flags = FLAG_SEALED | FLAG_SENT_BY_ACCEPTOR | FLAG_ACCEPTOR_SUBKEY;
        let header = wrap_header(flags, 0, 0, 4);
        let mut data = pt.to_vec();
        data.extend_from_slice(&header);
        let enc = k.encrypt(KG_USAGE_ACCEPTOR_SEAL, &data);
        let mut tok = header.to_vec();
        tok.extend_from_slice(&enc);
        assert_eq!(unwrap(&k, &tok).unwrap(), pt);
    }
}
