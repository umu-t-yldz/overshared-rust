//! Known-key crypto for secret extraction: Group Policy Preferences `cpassword` (AES-256-CBC
//! with Microsoft's publicly disclosed key, MS14-025) and Cisco Type 7.

use aes::Aes256;
use base64::Engine;
use cbc::Decryptor;
use cipher::generic_array::GenericArray;
use cipher::{
    block_padding::Pkcs7, BlockDecrypt, BlockDecryptMut, BlockEncrypt, KeyInit, KeyIvInit,
};
use des::Des;

/// Microsoft's published 32-byte AES key for GPP `cpassword` (from MSDN; the leak behind MS14-025).
const GPP_KEY: [u8; 32] = [
    0x4e, 0x99, 0x06, 0xe8, 0xfc, 0xb6, 0x6c, 0xc9, 0xfa, 0xf4, 0x93, 0x10, 0x62, 0x0f, 0xfe, 0xe8,
    0xf4, 0x96, 0xe8, 0x06, 0xcc, 0x05, 0x79, 0x90, 0x20, 0x9b, 0x09, 0xa4, 0x33, 0xb6, 0x6c, 0x1b,
];

/// Decrypt a GPP `cpassword` value to its plaintext. Returns `None` on malformed input.
pub fn gpp_decrypt(cpassword: &str) -> Option<String> {
    let cpassword = cpassword.trim();
    if cpassword.is_empty() {
        return None;
    }
    // Base64 is often stored without the final padding; restore it.
    let mut b64 = cpassword.to_string();
    while !b64.len().is_multiple_of(4) {
        b64.push('=');
    }
    let data = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    if data.is_empty() || data.len() % 16 != 0 {
        return None;
    }
    let mut buf = data;
    let iv = [0u8; 16];
    // .NET AES default is PKCS7; GPP cpassword plaintext (UTF-16LE) is PKCS7-padded.
    let pt = Decryptor::<Aes256>::new(&GPP_KEY.into(), &iv.into())
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .ok()?;
    // Plaintext is UTF-16LE.
    let units: Vec<u16> = pt
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16(&units).ok()?;
    Some(s.trim_end_matches('\0').to_string())
}

/// Decode a base64 string to UTF-8 text, tolerating missing padding. Returns `None` if it is not
/// valid base64 or not valid UTF-8 (so callers can fall back to surfacing the raw value).
pub fn b64_decode_utf8(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let mut b64 = s.to_string();
    while !b64.len().is_multiple_of(4) {
        b64.push('=');
    }
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    String::from_utf8(bytes).ok()
}

/// Decode a base64 string to raw bytes, tolerating missing padding. Returns `None` if it is not
/// valid base64 (callers decide what the bytes mean, e.g. a DPAPI blob).
pub fn b64_decode_bytes(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let mut b64 = s.to_string();
    while !b64.len().is_multiple_of(4) {
        b64.push('=');
    }
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

const WINSCP_MAGIC: u8 = 0xA3;
const WINSCP_FLAG: u8 = 0xFF;

/// Decode one output byte from two hex nibbles, per WinSCP's reversible obfuscation:
/// `result = ~(((a<<4)+b) ^ 0xA3)` (masked to a byte). Returns the decoded byte and the new cursor;
/// yields 0 with the cursor unchanged when fewer than two nibbles remain (mirrors the reference).
fn winscp_next(nibbles: &[u8], idx: &mut usize) -> u8 {
    if *idx + 2 > nibbles.len() {
        return 0;
    }
    let a = nibbles[*idx];
    let b = nibbles[*idx + 1];
    *idx += 2;
    !(((a << 4).wrapping_add(b)) ^ WINSCP_MAGIC)
}

/// Decrypt a WinSCP stored `Password` (the hex blob from `WinSCP.ini`) given the session's
/// `HostName` and `UserName`. WinSCP's scheme is reversible obfuscation, not real encryption.
/// Returns `None` on malformed input (bad hex, truncated, or a key prefix longer than the payload).
pub fn winscp_decrypt(host: &str, user: &str, enc_hex: &str) -> Option<String> {
    let enc_hex = enc_hex.trim();
    if enc_hex.is_empty() {
        return None;
    }
    // Each input char is one hex nibble (0..=15); two nibbles make one output byte.
    let nibbles: Vec<u8> = enc_hex
        .chars()
        .map(|c| c.to_digit(16).map(|d| d as u8))
        .collect::<Option<_>>()?;

    let mut idx = 0usize;
    let flag = winscp_next(&nibbles, &mut idx);
    let length = if flag == WINSCP_FLAG {
        let _ = winscp_next(&nibbles, &mut idx); // discarded
        winscp_next(&nibbles, &mut idx)
    } else {
        flag
    };
    let to_be_deleted = winscp_next(&nibbles, &mut idx);
    idx = idx.saturating_add(to_be_deleted as usize * 2); // skip the shift padding

    let mut out = Vec::with_capacity(length as usize);
    for _ in 0..length {
        out.push(winscp_next(&nibbles, &mut idx));
    }

    // When flag==0xFF the payload is prefixed with username+host; drop it (byte-indexed).
    let out = if flag == WINSCP_FLAG {
        let key_len = user.len() + host.len();
        if out.len() < key_len {
            return None;
        }
        out[key_len..].to_vec()
    } else {
        out
    };
    String::from_utf8(out).ok()
}

/// VNC's fixed DES key in the bit-reversed form standard DES tools expect. The RFB scheme uses
/// the key bytes `17 52 6b 06 23 4e 58 07` but reverses the bit order within each byte, giving
/// `e8 4a d6 60 c4 72 1a e0`; applying that with a normal DES core matches real VNC output.
const VNC_KEY: [u8; 8] = [0xe8, 0x4a, 0xd6, 0x60, 0xc4, 0x72, 0x1a, 0xe0];

/// Recover a VNC stored password from its hex blob (the first 8 bytes are one DES-ECB block
/// encrypted under [`VNC_KEY`]). Passwords are capped at 8 characters by the protocol. Returns
/// `None` on bad hex, a short blob, or a non-printable result (a wrong/garbage value).
pub fn vnc_decrypt(hex: &str) -> Option<String> {
    let hex = hex.trim().replace([' ', ',', ':'], "");
    if hex.len() < 16 {
        return None;
    }
    let mut bytes = Vec::with_capacity(8);
    for i in (0..16).step_by(2) {
        bytes.push(u8::from_str_radix(hex.get(i..i + 2)?, 16).ok()?);
    }
    let cipher = Des::new_from_slice(&VNC_KEY).ok()?;
    let mut block = GenericArray::clone_from_slice(&bytes);
    cipher.decrypt_block(&mut block);
    let end = block.iter().position(|&b| b == 0).unwrap_or(block.len());
    let pw = &block[..end];
    if pw.is_empty() || !pw.iter().all(|&b| (0x20..0x7f).contains(&b)) {
        return None;
    }
    Some(String::from_utf8_lossy(pw).into_owned())
}

const CISCO7_KEY: &[u8] = b"dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87";

/// Decrypt a Cisco Type 7 password (the reversible `service password-encryption` scheme).
pub fn cisco_type7(enc: &str) -> Option<String> {
    let enc = enc.trim();
    if enc.len() < 2 || !enc.len().is_multiple_of(2) {
        return None;
    }
    let seed: usize = enc.get(0..2)?.parse().ok()?;
    let hexpart = enc.get(2..)?;
    let mut out = Vec::new();
    for (i, pair) in hexpart.as_bytes().chunks(2).enumerate() {
        let byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        let k = CISCO7_KEY[(seed + i) % CISCO7_KEY.len()];
        out.push(byte ^ k);
    }
    String::from_utf8(out).ok()
}

/// rclone's hardcoded AES-256 key for its `obscure` scheme (from `fs/config/obscure`). rclone
/// itself documents this as *not* encryption — only light obfuscation — so an obscured value in an
/// `rclone.conf` is effectively plaintext to anyone with this (public) key.
const RCLONE_KEY: [u8; 32] = [
    0x9c, 0x93, 0x5b, 0x48, 0x73, 0x0a, 0x55, 0x4d, 0x6b, 0xfd, 0x7c, 0x63, 0xc8, 0x86, 0xa9, 0x2b,
    0xd3, 0x90, 0x19, 0x8e, 0xb8, 0x12, 0x8a, 0xfb, 0xf4, 0xde, 0x16, 0x2b, 0x8b, 0x95, 0xf6, 0x38,
];

/// Reveal an rclone "obscured" secret. The value is base64url (no padding) of
/// `IV(16 bytes) || AES-256-CTR(plaintext)` under [`RCLONE_KEY`], the IV doubling as the CTR
/// initial counter (big-endian increment, matching Go's `cipher.NewCTR`). Returns `None` on
/// malformed input or a non-UTF-8 result.
pub fn rclone_reveal(obscured: &str) -> Option<String> {
    // RawURLEncoding has no padding; tolerate a stray '=' defensively.
    let trimmed = obscured.trim().trim_end_matches('=');
    if trimmed.is_empty() {
        return None;
    }
    let data = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed.as_bytes())
        .ok()?;
    if data.len() < 16 {
        return None;
    }
    let (iv, ct) = data.split_at(16);
    let cipher = Aes256::new_from_slice(&RCLONE_KEY).ok()?;
    let mut counter = [0u8; 16];
    counter.copy_from_slice(iv);
    let mut out = Vec::with_capacity(ct.len());
    for chunk in ct.chunks(16) {
        let mut block = GenericArray::clone_from_slice(&counter);
        cipher.encrypt_block(&mut block); // CTR keystream = E(counter)
        for (o, k) in chunk.iter().zip(block.iter()) {
            out.push(o ^ k);
        }
        // Increment the 128-bit counter big-endian (Go cipher.NewCTR semantics).
        for b in counter.iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpp_known_vector() {
        // Published GPP cpassword example -> "Local*P4ssword!".
        let pt = gpp_decrypt("j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw").unwrap();
        assert_eq!(pt, "Local*P4ssword!");
    }

    #[test]
    fn cisco7_known_vector() {
        // "070C285F4D06" -> "cisco" (classic Type 7 example).
        let pt = cisco_type7("070C285F4D06").unwrap();
        assert_eq!(pt, "cisco");
    }

    #[test]
    fn vnc_known_vectors() {
        // Two independent published vectors (Metasploit RFB cipher; HTB Cascade writeup).
        assert_eq!(vnc_decrypt("D7A514D8C556AADE").as_deref(), Some("Secure!"));
        assert_eq!(vnc_decrypt("6BCF2A4B6E5ACA0F").as_deref(), Some("sT333ve2"));
        // Registry-style comma/hex form parses the same.
        assert_eq!(
            vnc_decrypt("6b,cf,2a,4b,6e,5a,ca,0f").as_deref(),
            Some("sT333ve2")
        );
    }

    #[test]
    fn vnc_rejects_bad_input() {
        assert!(vnc_decrypt("zz").is_none());
        assert!(vnc_decrypt("00").is_none());
    }

    #[test]
    fn winscp_simple_no_flag() {
        // Hand-built per WinSCP's spec (NOT via our decoder): each encoded byte v satisfies
        // decode(v) = !(v ^ 0xA3) = v ^ 0x5C. Simple form (flag != 0xFF):
        //   length=3 -> 3^0x5C=0x5F "5f"; toBeDeleted=0 -> 0x5C "5c"; then 'a''b''c'.
        //   'a'=0x61^0x5C=0x3D "3d"; 'b'=0x3E "3e"; 'c'=0x3F "3f".
        let enc = "5f5c3d3e3f";
        assert_eq!(winscp_decrypt("", "", enc).as_deref(), Some("abc"));
    }

    #[test]
    fn winscp_flag_strips_user_host_key() {
        // Flag form (flag==0xFF): payload = username+host+password, then strip key.
        // host="h", user="u" => key="uh" (len 2); password="pw"; stored clear="uhpw" (length 4).
        //   flag=0xFF -> 0xFF^0x5C=0xA3 "a3"; dummy=0 "5c"; length=4 -> 4^0x5C=0x58 "58";
        //   toBeDeleted=0 "5c"; 'u'=0x29 "29" 'h'=0x34 "34" 'p'=0x2c "2c" 'w'=0x2b "2b".
        let enc = "a35c585c29342c2b";
        assert_eq!(winscp_decrypt("h", "u", enc).as_deref(), Some("pw"));
    }

    #[test]
    fn winscp_rejects_bad_hex() {
        assert!(winscp_decrypt("h", "u", "zzzz").is_none());
        assert!(winscp_decrypt("h", "u", "").is_none());
    }

    #[test]
    fn rclone_known_vector() {
        // Authoritative vector from rclone's own `obscure_test.go` (the test fixes the IV to 16
        // 'a' bytes so the output is deterministic): this obscured string reveals to "potato".
        assert_eq!(
            rclone_reveal("YWFhYWFhYWFhYWFhYWFhYXMaGgIlEQ").as_deref(),
            Some("potato")
        );
        // A bare IV (empty plaintext) reveals to the empty string, not an error.
        assert_eq!(rclone_reveal("YWFhYWFhYWFhYWFhYWFhYQ").as_deref(), Some(""));
    }

    #[test]
    fn rclone_rejects_bad_input() {
        assert!(rclone_reveal("").is_none());
        assert!(rclone_reveal("!!!not-base64!!!").is_none());
        assert!(rclone_reveal("YWFh").is_none()); // < 16 bytes after decode
    }

    #[test]
    fn b64_roundtrip_and_padding() {
        // "dXNlcjpwYXNz" = "user:pass" (9 bytes, needs no padding).
        assert_eq!(
            b64_decode_utf8("dXNlcjpwYXNz").as_deref(),
            Some("user:pass")
        );
        // "dXNlcjpwYXM=" = "user:pas"; accept it with the trailing padding stripped.
        assert_eq!(b64_decode_utf8("dXNlcjpwYXM").as_deref(), Some("user:pas"));
        assert!(b64_decode_utf8("not base64!!!").is_none());
    }
}
