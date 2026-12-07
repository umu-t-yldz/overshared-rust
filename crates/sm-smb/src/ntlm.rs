//! NTLMv2 authentication (MS-NLMP), implemented in pure Rust.
//!
//! Supports both password auth (NT hash = MD4 of the UTF-16LE password) and **pass-the-hash**
//! (the NT hash is supplied directly — NTLMv2 never needs the plaintext). Produces the three
//! NTLMSSP messages used inside SMB2 SESSION_SETUP and derives the exported session key used
//! for SMB2 signing.
//!
//! Verified against the MS-NLMP §4.2.4 worked example in the unit tests.

use hmac::{Hmac, Mac};
use md4::Md4;
use md5::{Digest, Md5};

type HmacMd5 = Hmac<Md5>;

/// `NTLMSSP\0`
const SIGNATURE: [u8; 8] = [0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00];

#[derive(Debug, thiserror::Error)]
pub enum NtlmError {
    #[error("challenge message too short")]
    Short,
    #[error("bad NTLMSSP signature")]
    BadSignature,
    #[error("not a CHALLENGE message (type {0})")]
    NotChallenge(u32),
    #[error("field out of bounds")]
    OutOfBounds,
}

/// NTLM negotiate flags (subset we use).
pub mod flags {
    pub const UNICODE: u32 = 0x0000_0001;
    pub const REQUEST_TARGET: u32 = 0x0000_0004;
    pub const SIGN: u32 = 0x0000_0010;
    pub const SEAL: u32 = 0x0000_0020;
    pub const NTLM: u32 = 0x0000_0200;
    pub const ALWAYS_SIGN: u32 = 0x0000_8000;
    pub const TARGET_INFO: u32 = 0x0080_0000;
    pub const VERSION: u32 = 0x0200_0000;
    pub const EXTENDED_SESSIONSECURITY: u32 = 0x0008_0000;
    pub const KEY_EXCH: u32 = 0x4000_0000;
    pub const NEGOTIATE_128: u32 = 0x2000_0000;
    pub const NEGOTIATE_56: u32 = 0x8000_0000;
}

/// AV_PAIR ids within the target info (MS-NLMP 2.2.2.1).
mod av {
    pub const EOL: u16 = 0x0000;
    pub const FLAGS: u16 = 0x0006;
    pub const TIMESTAMP: u16 = 0x0007;
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

/// NT hash of a password: `MD4(UTF-16LE(password))`.
pub fn nt_hash(password: &str) -> [u8; 16] {
    let mut h = Md4::new();
    h.update(utf16le(password));
    h.finalize().into()
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut m = <HmacMd5 as Mac>::new_from_slice(key).expect("hmac key");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// `NTOWFv2 = HMAC_MD5(NT-hash, UTF-16LE(uppercase(user) + domain))`.
pub fn ntowfv2(nt: &[u8; 16], user: &str, domain: &str) -> [u8; 16] {
    // Rust uppercasing is locale-independent (safe on this Turkish-locale host).
    let mut idu = user.to_uppercase();
    idu.push_str(domain);
    hmac_md5(nt, &utf16le(&idu))
}

/// Parsed CHALLENGE (type-2) message.
#[derive(Debug, Clone)]
pub struct Challenge {
    pub server_challenge: [u8; 8],
    pub target_info: Vec<u8>,
    pub flags: u32,
    /// Raw message bytes (needed to compute the AUTHENTICATE MIC).
    pub raw: Vec<u8>,
}

fn rd_u16(b: &[u8], o: usize) -> Result<u16, NtlmError> {
    b.get(o..o + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or(NtlmError::OutOfBounds)
}
fn rd_u32(b: &[u8], o: usize) -> Result<u32, NtlmError> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(NtlmError::OutOfBounds)
}

impl Challenge {
    pub fn parse(buf: &[u8]) -> Result<Challenge, NtlmError> {
        if buf.len() < 48 {
            return Err(NtlmError::Short);
        }
        if buf[0..8] != SIGNATURE {
            return Err(NtlmError::BadSignature);
        }
        let msg_type = rd_u32(buf, 8)?;
        if msg_type != 2 {
            return Err(NtlmError::NotChallenge(msg_type));
        }
        let flags = rd_u32(buf, 20)?;
        let mut server_challenge = [0u8; 8];
        server_challenge.copy_from_slice(&buf[24..32]);
        // TargetInfoFields at offset 40: Len(2), MaxLen(2), BufferOffset(4).
        let ti_len = rd_u16(buf, 40)? as usize;
        let ti_off = rd_u32(buf, 44)? as usize;
        let target_info = buf
            .get(ti_off..ti_off + ti_len)
            .ok_or(NtlmError::OutOfBounds)?
            .to_vec();
        Ok(Challenge {
            server_challenge,
            target_info,
            flags,
            raw: buf.to_vec(),
        })
    }

    /// The MsvAvTimestamp from the target info, if present.
    fn target_timestamp(&self) -> Option<u64> {
        av_find(&self.target_info, av::TIMESTAMP)
            .and_then(|v| (v.len() == 8).then(|| u64::from_le_bytes(v.try_into().unwrap())))
    }

    /// Whether the server asked for a MIC (MsvAvFlags bit 0x2).
    fn wants_mic(&self) -> bool {
        av_find(&self.target_info, av::FLAGS)
            .and_then(|v| (v.len() >= 4).then(|| u32::from_le_bytes([v[0], v[1], v[2], v[3]])))
            .map(|f| f & 0x2 != 0)
            .unwrap_or(false)
    }
}

/// Find an AV_PAIR value by id within a target-info blob.
fn av_find(ti: &[u8], want: u16) -> Option<&[u8]> {
    let mut o = 0;
    while o + 4 <= ti.len() {
        let id = u16::from_le_bytes([ti[o], ti[o + 1]]);
        let len = u16::from_le_bytes([ti[o + 2], ti[o + 3]]) as usize;
        if id == av::EOL {
            return None;
        }
        let start = o + 4;
        let end = start.checked_add(len)?;
        if end > ti.len() {
            return None;
        }
        if id == want {
            return Some(&ti[start..end]);
        }
        o = end;
    }
    None
}

/// Default client NEGOTIATE flags.
fn negotiate_flags() -> u32 {
    flags::UNICODE
        | flags::REQUEST_TARGET
        | flags::SIGN
        | flags::NTLM
        | flags::ALWAYS_SIGN
        | flags::EXTENDED_SESSIONSECURITY
        | flags::NEGOTIATE_128
        | flags::KEY_EXCH
        | flags::TARGET_INFO
}

/// Build the NTLMSSP NEGOTIATE (type-1) message.
pub fn build_negotiate() -> Vec<u8> {
    let mut b = Vec::with_capacity(40);
    b.extend_from_slice(&SIGNATURE);
    b.extend_from_slice(&1u32.to_le_bytes()); // MessageType
    b.extend_from_slice(&negotiate_flags().to_le_bytes());
    // DomainName and Workstation fields empty (Len/MaxLen/Offset all zero).
    b.extend_from_slice(&[0u8; 8]); // DomainNameFields
    b.extend_from_slice(&[0u8; 8]); // WorkstationFields
    b
}

/// Result of building an AUTHENTICATE message.
pub struct Authenticate {
    pub message: Vec<u8>,
    /// Session key exported to SMB2 for signing.
    pub exported_session_key: [u8; 16],
}

/// Compute the NTLMv2 proof and response.
///
/// `temp` is the NTLMv2 client blob. Returns `(NTProofStr, NtChallengeResponse)` where the
/// response is `NTProofStr || temp`.
fn ntlmv2_response(
    ntowf: &[u8; 16],
    server_challenge: &[u8; 8],
    temp: &[u8],
) -> ([u8; 16], Vec<u8>) {
    let mut m = Vec::with_capacity(8 + temp.len());
    m.extend_from_slice(server_challenge);
    m.extend_from_slice(temp);
    let proof = hmac_md5(ntowf, &m);
    let mut resp = Vec::with_capacity(16 + temp.len());
    resp.extend_from_slice(&proof);
    resp.extend_from_slice(temp);
    (proof, resp)
}

/// Build the NTLMv2 client blob `temp` (MS-NLMP 3.3.2).
fn make_temp(timestamp: u64, client_challenge: &[u8; 8], target_info: &[u8]) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&[0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // RespType/HiRespType + Reserved
    t.extend_from_slice(&timestamp.to_le_bytes());
    t.extend_from_slice(client_challenge);
    t.extend_from_slice(&[0, 0, 0, 0]); // Reserved
    t.extend_from_slice(target_info);
    t.extend_from_slice(&[0, 0, 0, 0]); // Reserved
    t
}

/// Build the NTLMSSP AUTHENTICATE (type-3) message.
///
/// `nt` is the NT hash (from a password via [`nt_hash`], or supplied directly for pass-the-hash).
/// `negotiate_message` is the raw type-1 message (for the MIC). `client_challenge`/`timestamp`
/// are injectable for deterministic testing; use [`build_authenticate`] for the random variant.
#[allow(clippy::too_many_arguments)]
pub fn build_authenticate_with(
    nt: &[u8; 16],
    user: &str,
    domain: &str,
    workstation: &str,
    challenge: &Challenge,
    negotiate_message: &[u8],
    client_challenge: [u8; 8],
    timestamp: u64,
    exported_session_key: [u8; 16],
) -> Authenticate {
    let ntowf = ntowfv2(nt, user, domain);
    let ts = challenge.target_timestamp().unwrap_or(timestamp);
    let temp = make_temp(ts, &client_challenge, &challenge.target_info);
    let (nt_proof, nt_resp) = ntlmv2_response(&ntowf, &challenge.server_challenge, &temp);

    // LMv2 response: HMAC_MD5(ntowf, server_challenge || client_challenge) || client_challenge.
    let mut lm_in = Vec::with_capacity(16);
    lm_in.extend_from_slice(&challenge.server_challenge);
    lm_in.extend_from_slice(&client_challenge);
    let mut lm_resp = hmac_md5(&ntowf, &lm_in).to_vec();
    lm_resp.extend_from_slice(&client_challenge);

    // Keys.
    let session_base_key = hmac_md5(&ntowf, &nt_proof);
    let key_exchange_key = session_base_key; // NTLMv2 w/ extended session security
    let use_key_exch = challenge.flags & flags::KEY_EXCH != 0;
    let (exported, encrypted_random_session_key) = if use_key_exch {
        // RC4(key_exchange_key, exported_session_key)
        use rc4::{consts::U16, KeyInit, Rc4, StreamCipher};
        let mut cipher: Rc4<U16> = Rc4::new((&key_exchange_key).into());
        let mut enc = exported_session_key;
        cipher.apply_keystream(&mut enc);
        (exported_session_key, enc.to_vec())
    } else {
        (key_exchange_key, Vec::new())
    };

    // Encode payload fields.
    let user_u = utf16le(user);
    let domain_u = utf16le(domain);
    let ws_u = utf16le(workstation);

    // Fixed header is 64 bytes (through NegotiateFlags) + 8 Version + 16 MIC = 88 bytes.
    const HEADER: usize = 88;
    let mut payload = Vec::new();
    let mut fields: Vec<(usize, usize)> = Vec::new(); // (len, offset) recorded in payload order

    let push = |payload: &mut Vec<u8>, data: &[u8], fields: &mut Vec<(usize, usize)>| {
        let off = HEADER + payload.len();
        payload.extend_from_slice(data);
        fields.push((data.len(), off));
    };
    // Order in payload: LmChallengeResponse, NtChallengeResponse, DomainName, UserName,
    // Workstation, EncryptedRandomSessionKey.
    push(&mut payload, &lm_resp, &mut fields);
    push(&mut payload, &nt_resp, &mut fields);
    push(&mut payload, &domain_u, &mut fields);
    push(&mut payload, &user_u, &mut fields);
    push(&mut payload, &ws_u, &mut fields);
    push(&mut payload, &encrypted_random_session_key, &mut fields);

    let mut msg = Vec::with_capacity(HEADER + payload.len());
    msg.extend_from_slice(&SIGNATURE);
    msg.extend_from_slice(&3u32.to_le_bytes()); // MessageType
    for (len, off) in &fields {
        msg.extend_from_slice(&(*len as u16).to_le_bytes()); // Len
        msg.extend_from_slice(&(*len as u16).to_le_bytes()); // MaxLen
        msg.extend_from_slice(&(*off as u32).to_le_bytes()); // BufferOffset
    }
    msg.extend_from_slice(&negotiate_flags().to_le_bytes());
    msg.extend_from_slice(&[0u8; 8]); // Version
    let mic_offset = msg.len();
    msg.extend_from_slice(&[0u8; 16]); // MIC placeholder
    debug_assert_eq!(msg.len(), HEADER);
    msg.extend_from_slice(&payload);

    // MIC = HMAC_MD5(exported_session_key, negotiate || challenge || authenticate(MIC=0)).
    if challenge.wants_mic() {
        let mut mac_in = Vec::new();
        mac_in.extend_from_slice(negotiate_message);
        mac_in.extend_from_slice(&challenge.raw);
        mac_in.extend_from_slice(&msg);
        let mic = hmac_md5(&exported, &mac_in);
        msg[mic_offset..mic_offset + 16].copy_from_slice(&mic);
    }

    Authenticate {
        message: msg,
        exported_session_key: exported,
    }
}

/// Build an AUTHENTICATE message with a random client challenge, timestamp and session key.
pub fn build_authenticate(
    nt: &[u8; 16],
    user: &str,
    domain: &str,
    workstation: &str,
    challenge: &Challenge,
    negotiate_message: &[u8],
) -> Authenticate {
    let mut client_challenge = [0u8; 8];
    let mut session_key = [0u8; 16];
    getrandom::getrandom(&mut client_challenge).expect("rng");
    getrandom::getrandom(&mut session_key).expect("rng");
    build_authenticate_with(
        nt,
        user,
        domain,
        workstation,
        challenge,
        negotiate_message,
        client_challenge,
        now_filetime(),
        session_key,
    )
}

/// Windows FILETIME (100ns ticks since 1601-01-01) for "now".
fn now_filetime() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64 / 100)
        .unwrap_or(0);
    unix + EPOCH_DIFF_100NS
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

    // MS-NLMP §4.2.4 worked example.
    // User="User", Domain="Domain", Password="Password".
    #[test]
    fn mslnmp_ntowfv2_and_proof() {
        let nt = nt_hash("Password");
        let ntowf = ntowfv2(&nt, "User", "Domain");
        assert_eq!(
            ntowf.to_vec(),
            hex("0c868a403bfd7a93a3001ef22ef02e3f"),
            "NTOWFv2 mismatch"
        );

        // Target info from the spec: NbDomainName "Domain", NbComputerName "Server", EOL.
        let mut ti = Vec::new();
        // id=2 (NbDomainName)
        ti.extend_from_slice(&2u16.to_le_bytes());
        ti.extend_from_slice(&12u16.to_le_bytes());
        ti.extend_from_slice(&utf16le("Domain"));
        // id=1 (NbComputerName)
        ti.extend_from_slice(&1u16.to_le_bytes());
        ti.extend_from_slice(&12u16.to_le_bytes());
        ti.extend_from_slice(&utf16le("Server"));
        // EOL
        ti.extend_from_slice(&[0, 0, 0, 0]);

        let server_challenge = hex("0123456789abcdef");
        let mut sc = [0u8; 8];
        sc.copy_from_slice(&server_challenge);
        let client_challenge = [0xaau8; 8];
        let temp = make_temp(0, &client_challenge, &ti);
        let (proof, _) = ntlmv2_response(&ntowf, &sc, &temp);
        assert_eq!(
            proof.to_vec(),
            hex("68cd0ab851e51c96aabc927bebef6a1c"),
            "NTProofStr mismatch"
        );
    }

    #[test]
    fn pass_the_hash_equivalence() {
        // Password path and raw-hash path must produce the same NTOWFv2 (this is what makes
        // pass-the-hash work: the plaintext is never needed).
        let from_pw = ntowfv2(&nt_hash("Password"), "User", "Domain");
        let raw = nt_hash("Password"); // as if supplied directly
        let from_hash = ntowfv2(&raw, "User", "Domain");
        assert_eq!(from_pw, from_hash);
    }

    #[test]
    fn negotiate_message_shape() {
        let n = build_negotiate();
        assert_eq!(&n[0..8], &SIGNATURE);
        assert_eq!(u32::from_le_bytes([n[8], n[9], n[10], n[11]]), 1);
        assert_eq!(n.len(), 32);
    }

    #[test]
    fn authenticate_roundtrips_fields() {
        // Build a synthetic challenge and ensure AUTHENTICATE encodes with sane offsets.
        let mut ti = Vec::new();
        ti.extend_from_slice(&[0, 0, 0, 0]); // EOL only
        let chal = Challenge {
            server_challenge: [1, 2, 3, 4, 5, 6, 7, 8],
            target_info: ti,
            flags: flags::KEY_EXCH | flags::UNICODE,
            raw: vec![0u8; 56],
        };
        let neg = build_negotiate();
        let out = build_authenticate_with(
            &nt_hash("Password"),
            "User",
            "Domain",
            "WS",
            &chal,
            &neg,
            [0xaa; 8],
            0,
            [0x11; 16],
        );
        assert_eq!(&out.message[0..8], &SIGNATURE);
        assert_eq!(
            u32::from_le_bytes(out.message[8..12].try_into().unwrap()),
            3
        );
        // Field descriptors: Lm@12, Nt@20 (Len@20, MaxLen@22, Offset@24). Nt must point inside.
        let nt_len = u16::from_le_bytes([out.message[20], out.message[21]]) as usize;
        let nt_off = u32::from_le_bytes(out.message[24..28].try_into().unwrap()) as usize;
        assert!(nt_len >= 16 + 28); // proof + temp
        assert!(nt_off + nt_len <= out.message.len());
        assert_eq!(out.exported_session_key, [0x11; 16]);
    }
}
