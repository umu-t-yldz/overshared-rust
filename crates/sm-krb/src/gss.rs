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

/// Choose the per-message key usage from a received token's flags: a token the acceptor sent uses
/// the acceptor-seal usage, otherwise the initiator-seal usage.
fn seal_usage_for(flags: u8) -> u32 {
    if flags & FLAG_SENT_BY_ACCEPTOR != 0 {
        KG_USAGE_ACCEPTOR_SEAL
    } else {
        KG_USAGE_INITIATOR_SEAL
    }
}

/// GSS_Wrap in the DCE/RPC "in-place" style (MS-RPCE packet privacy with the AES CFX mechanism).
///
/// Unlike the SASL wrap ([`wrap`]), DCERPC keeps the sealed stub where the cleartext stub was and
/// carries the token header + trailing crypto separately in the RPC auth trailer. Returns
/// `(sealed_stub, auth_value)`: `sealed_stub` replaces the request stub (same length as `data`),
/// and `auth_value` is the RPC authentication value placed right after the 8-byte `sec_trailer`.
///
/// `data` MUST already be a multiple of 16 bytes (the caller pads the stub and records the pad in
/// `sec_trailer.auth_pad_length`), so the GSS extra-count EC is 0 and the RRC is the fixed 28 =
/// 16-byte token header + 12-byte HMAC-SHA1-96, chosen so the stub seals in place. The Kerberos
/// checksum covers only `data || token_header` — the RPC PDU header is NOT included (Microsoft does
/// not sign the header unless header-signing is negotiated), so no associated data is needed.
pub fn wrap_dce(key: &Key, seq: u64, data: &[u8], acceptor_subkey: bool) -> (Vec<u8>, Vec<u8>) {
    const RRC: u16 = 28;
    const EC: u16 = 0;
    let flags = FLAG_SEALED
        | if acceptor_subkey {
            FLAG_ACCEPTOR_SUBKEY
        } else {
            0
        };
    // Header with RRC = 0 during the crypto (RFC 4121 4.2.6: RRC is applied afterwards).
    let h0 = wrap_header(flags, EC, 0, seq);
    let mut pt = Vec::with_capacity(data.len() + 16);
    pt.extend_from_slice(data);
    pt.extend_from_slice(&h0);
    let k = key.encrypt(KG_USAGE_INITIATOR_SEAL, &pt);
    let n = (RRC + EC) as usize;
    let r = rotate_right(&k, n);
    // 16-byte token header + the rotated crypto trailer. `k` is our own Kerberos ciphertext
    // (confounder 16 + plaintext + HMAC 12 >= 44), so split <= r.len(); clamp defensively anyway.
    let split = (16 + n).min(r.len());
    let sealed_stub = r[split..].to_vec();
    let mut auth_value = wrap_header(flags, EC, RRC, seq).to_vec();
    auth_value.extend_from_slice(&r[..split]);
    (sealed_stub, auth_value)
}

/// GSS_Unwrap for a DCE/RPC-style sealed response: reconstruct the plaintext stub from the sealed
/// stub (left in place in the RESPONSE PDU) and the RPC auth value (which starts with the 16-byte
/// token header). Reverses the rotation using the header's own RRC/EC, decrypts (which verifies the
/// HMAC), and strips the trailing token-header copy + EC pad.
pub fn unwrap_dce(key: &Key, sealed_stub: &[u8], auth_value: &[u8]) -> Result<Vec<u8>, GssError> {
    if auth_value.len() < 16 {
        return Err(GssError::Short);
    }
    if auth_value[0..2] != TOK_WRAP {
        return Err(GssError::BadTokenId);
    }
    let flags = auth_value[2];
    let ec = u16::from_be_bytes([auth_value[4], auth_value[5]]) as usize;
    let rrc = u16::from_be_bytes([auth_value[6], auth_value[7]]) as usize;
    let n = rrc + ec;
    // The ciphertext not left in the sealed stub is exactly `rrc + ec + 16` bytes after the
    // 16-byte token header: the rotated confounder + checksum (RRC) plus the 16-byte encrypted
    // copy of the token header. Windows can append extra trailing pad to the RPC auth value (its
    // auth_length over-reports), so slice to this length rather than trusting the whole value — a
    // wrong slice is still caught by the HMAC on decrypt.
    let keep = (rrc + ec + 16).min(auth_value.len().saturating_sub(16));
    // rotated = (that crypto trailer) || the in-place sealed stub.
    let mut rotated = Vec::with_capacity(keep + sealed_stub.len());
    rotated.extend_from_slice(&auth_value[16..16 + keep]);
    rotated.extend_from_slice(sealed_stub);
    let k = rotate_left(&rotated, n);
    let plain = key.decrypt(seal_usage_for(flags), &k)?;
    if plain.len() < 16 + ec {
        return Err(GssError::Short);
    }
    Ok(plain[..plain.len() - 16 - ec].to_vec())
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
    fn wrap_dce_round_trips_in_place() {
        let k = key();
        // 16-aligned stub (caller pre-pads for DCERPC); the sealed stub stays the same length.
        let stub = vec![0xABu8; 32];
        let (sealed, auth) = wrap_dce(&k, 0, &stub, false);
        assert_eq!(
            sealed.len(),
            stub.len(),
            "stub seals in place (same length)"
        );
        assert_eq!(auth.len(), 60, "auth value = 16 header + RRC(28) + 16");
        assert_eq!(&auth[0..2], &TOK_WRAP);
        assert_eq!(auth[2] & FLAG_SEALED, FLAG_SEALED);
        assert_eq!(u16::from_be_bytes([auth[6], auth[7]]), 28); // RRC on the wire
        assert_eq!(unwrap_dce(&k, &sealed, &auth).unwrap(), stub);
    }

    #[test]
    fn wrap_dce_detects_tampering() {
        let k = key();
        let stub = vec![0x11u8; 16];
        let (mut sealed, auth) = wrap_dce(&k, 5, &stub, false);
        sealed[0] ^= 0x80;
        assert!(unwrap_dce(&k, &sealed, &auth).is_err());
    }

    #[test]
    fn wrap_dce_acceptor_flag_selects_usage() {
        // A server-style token (SentByAcceptor) must unwrap under the acceptor usage. Build one by
        // hand mirroring wrap_dce but with the acceptor flag + KG_USAGE_ACCEPTOR_SEAL.
        let k = key();
        let stub = vec![0x7u8; 16];
        let flags = FLAG_SEALED | FLAG_SENT_BY_ACCEPTOR;
        let h0 = wrap_header(flags, 0, 0, 3);
        let mut pt = stub.clone();
        pt.extend_from_slice(&h0);
        let enc = k.encrypt(KG_USAGE_ACCEPTOR_SEAL, &pt);
        let r = rotate_right(&enc, 28);
        let sealed = r[44..].to_vec();
        let mut auth = wrap_header(flags, 0, 28, 3).to_vec();
        auth.extend_from_slice(&r[..44]);
        assert_eq!(unwrap_dce(&k, &sealed, &auth).unwrap(), stub);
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
