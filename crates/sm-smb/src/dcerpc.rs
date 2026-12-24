//! Minimal DCERPC (MS-RPCE) connection-oriented PDUs needed to call `srvsvc`: BIND / BIND_ACK
//! and REQUEST / RESPONSE, little-endian NDR. Just enough to drive share enumeration over a
//! named pipe; it is not a general RPC runtime.

use sm_krb::crypto::Key;
use sm_krb::gss;

#[derive(Debug, thiserror::Error)]
pub enum DceError {
    #[error("short PDU")]
    Short,
    #[error("bind rejected (bind_nak)")]
    BindNak,
    #[error("rpc fault, status 0x{0:08x}")]
    Fault(u32),
    #[error("unexpected PDU type {0}")]
    UnexpectedType(u8),
    #[error("gss unwrap failed: {0}")]
    Gss(String),
}

mod ptype {
    pub const REQUEST: u8 = 0;
    pub const RESPONSE: u8 = 2;
    pub const FAULT: u8 = 3;
    pub const BIND: u8 = 11;
    pub const BIND_ACK: u8 = 12;
    pub const BIND_NAK: u8 = 13;
}

/// MS-RPCE authentication constants.
/// `RPC_C_AUTHN_GSS_NEGOTIATE` (SPNEGO) — the auth_type in the `sec_trailer`.
pub const RPC_C_AUTHN_GSS_NEGOTIATE: u8 = 9;
/// `RPC_C_AUTHN_LEVEL_PKT_PRIVACY` — sign + seal every PDU stub.
pub const RPC_C_AUTHN_LEVEL_PKT_PRIVACY: u8 = 6;
/// The stub is padded to this boundary before sealing (the GSS AES block size); the count goes in
/// the `sec_trailer` `auth_pad_length` so the server strips it after decrypt.
const SEAL_PAD_ALIGN: usize = 16;
/// Size of the DCERPC `sec_trailer` (auth_type, auth_level, pad_len, reserved, auth_context_id).
const SEC_TRAILER_LEN: usize = 8;

const PFC_FIRST: u8 = 0x01;
const PFC_LAST: u8 = 0x02;
/// Little-endian, ASCII, IEEE float data representation.
const DREP: [u8; 4] = [0x10, 0x00, 0x00, 0x00];

/// NDR transfer syntax UUID (8a885d04-1ceb-11c9-9fe8-08002b104860) v2.0, wire-encoded.
const NDR_SYNTAX: [u8; 16] = [
    0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
];
const NDR_SYNTAX_VER: u32 = 2;

fn push_u16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn push_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// Common 16-byte PDU header.
fn push_header(v: &mut Vec<u8>, pt: u8, frag_len: u16, call_id: u32) {
    v.push(5); // rpc_vers
    v.push(0); // rpc_vers_minor
    v.push(pt); // ptype
    v.push(PFC_FIRST | PFC_LAST); // pfc_flags
    v.extend_from_slice(&DREP);
    push_u16(v, frag_len);
    push_u16(v, 0); // auth_length
    push_u32(v, call_id);
}

/// Build a BIND PDU for the given interface UUID (wire-encoded) and version.
pub fn build_bind(iface_uuid: &[u8; 16], iface_ver: u32) -> Vec<u8> {
    let mut body = Vec::new();
    push_u16(&mut body, 4280); // max_xmit_frag
    push_u16(&mut body, 4280); // max_recv_frag
    push_u32(&mut body, 0); // assoc_group_id
    body.push(1); // num_context_elements
    body.push(0); // reserved
    push_u16(&mut body, 0); // reserved2
                            // context element 0
    push_u16(&mut body, 0); // context_id
    body.push(1); // num_transfer_syntaxes
    body.push(0); // reserved
    body.extend_from_slice(iface_uuid);
    push_u32(&mut body, iface_ver);
    body.extend_from_slice(&NDR_SYNTAX);
    push_u32(&mut body, NDR_SYNTAX_VER);

    let frag_len = (16 + body.len()) as u16;
    let mut pdu = Vec::with_capacity(frag_len as usize);
    push_header(&mut pdu, ptype::BIND, frag_len, 1);
    pdu.extend_from_slice(&body);
    pdu
}

/// Verify a BIND_ACK (accepts the association). Returns an error on bind_nak/fault.
pub fn check_bind_ack(pdu: &[u8]) -> Result<(), DceError> {
    if pdu.len() < 16 {
        return Err(DceError::Short);
    }
    match pdu[2] {
        ptype::BIND_ACK => Ok(()),
        ptype::BIND_NAK => Err(DceError::BindNak),
        other => Err(DceError::UnexpectedType(other)),
    }
}

/// Build a REQUEST PDU for `opnum` carrying NDR `stub`.
pub fn build_request(opnum: u16, stub: &[u8]) -> Vec<u8> {
    let frag_len = (16 + 8 + stub.len()) as u16;
    let mut pdu = Vec::with_capacity(frag_len as usize);
    push_header(&mut pdu, ptype::REQUEST, frag_len, 1);
    push_u32(&mut pdu, stub.len() as u32); // alloc_hint
    push_u16(&mut pdu, 0); // context_id
    push_u16(&mut pdu, opnum);
    pdu.extend_from_slice(stub);
    pdu
}

/// Common 16-byte header with an explicit `auth_length` (for PDUs carrying an auth trailer).
fn push_header_auth(v: &mut Vec<u8>, pt: u8, frag_len: u16, auth_len: u16, call_id: u32) {
    v.push(5); // rpc_vers
    v.push(0); // rpc_vers_minor
    v.push(pt); // ptype
    v.push(PFC_FIRST | PFC_LAST); // pfc_flags (no header-signing negotiation)
    v.extend_from_slice(&DREP);
    push_u16(v, frag_len);
    push_u16(v, auth_len);
    push_u32(v, call_id);
}

/// Append a `sec_trailer` (MS-RPCE 2.2.2.11): auth_type, auth_level, auth_pad_length, reserved,
/// auth_context_id.
fn push_sec_trailer(v: &mut Vec<u8>, auth_type: u8, auth_level: u8, pad: u8, auth_ctx_id: u32) {
    v.push(auth_type);
    v.push(auth_level);
    v.push(pad);
    v.push(0); // reserved
    push_u32(v, auth_ctx_id);
}

/// Build a BIND PDU that carries a GSS auth token (the SPNEGO AP-REQ) and declares the given
/// `auth_type`/`auth_level` for the association. The token is cleartext (context negotiation); only
/// subsequent REQUEST stubs are sealed. The body is padded to a 4-byte boundary before the
/// `sec_trailer`, with the count recorded in `auth_pad_length`.
pub fn build_bind_auth(
    iface_uuid: &[u8; 16],
    iface_ver: u32,
    auth_type: u8,
    auth_level: u8,
    auth_ctx_id: u32,
    auth_token: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    push_u16(&mut body, 4280); // max_xmit_frag
    push_u16(&mut body, 4280); // max_recv_frag
    push_u32(&mut body, 0); // assoc_group_id
    body.push(1); // num_context_elements
    body.push(0); // reserved
    push_u16(&mut body, 0); // reserved2
    push_u16(&mut body, 0); // context_id (presentation context 0)
    body.push(1); // num_transfer_syntaxes
    body.push(0); // reserved
    body.extend_from_slice(iface_uuid);
    push_u32(&mut body, iface_ver);
    body.extend_from_slice(&NDR_SYNTAX);
    push_u32(&mut body, NDR_SYNTAX_VER);

    let pad = (4 - (body.len() % 4)) % 4;
    body.resize(body.len() + pad, 0);
    push_sec_trailer(&mut body, auth_type, auth_level, pad as u8, auth_ctx_id);
    body.extend_from_slice(auth_token);

    let frag_len = (16 + body.len()) as u16;
    let mut pdu = Vec::with_capacity(frag_len as usize);
    push_header_auth(&mut pdu, ptype::BIND, frag_len, auth_token.len() as u16, 1);
    pdu.extend_from_slice(&body);
    pdu
}

/// Build a REQUEST PDU whose NDR `stub` is sealed (RPC_C_AUTHN_LEVEL_PKT_PRIVACY) with the Kerberos
/// per-message `key` at sequence `seq`. The stub is padded to [`SEAL_PAD_ALIGN`] (the pad recorded
/// in the `sec_trailer`), sealed in place via [`gss::wrap_dce`], and the GSS auth value is appended
/// after the `sec_trailer`.
pub fn build_request_sealed(
    opnum: u16,
    stub: &[u8],
    key: &Key,
    seq: u64,
    call_id: u32,
    auth_ctx_id: u32,
) -> Vec<u8> {
    let pad = (SEAL_PAD_ALIGN - (stub.len() % SEAL_PAD_ALIGN)) % SEAL_PAD_ALIGN;
    let mut padded = Vec::with_capacity(stub.len() + pad);
    padded.extend_from_slice(stub);
    padded.resize(stub.len() + pad, 0);

    let (sealed, auth_value) = gss::wrap_dce(key, seq, &padded, false);
    let frag_len = (16 + 8 + sealed.len() + SEC_TRAILER_LEN + auth_value.len()) as u16;
    let mut pdu = Vec::with_capacity(frag_len as usize);
    push_header_auth(
        &mut pdu,
        ptype::REQUEST,
        frag_len,
        auth_value.len() as u16,
        call_id,
    );
    push_u32(&mut pdu, sealed.len() as u32); // alloc_hint
    push_u16(&mut pdu, 0); // p_cont_id (presentation context 0)
    push_u16(&mut pdu, opnum);
    pdu.extend_from_slice(&sealed);
    push_sec_trailer(
        &mut pdu,
        RPC_C_AUTHN_GSS_NEGOTIATE,
        RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
        pad as u8,
        auth_ctx_id,
    );
    pdu.extend_from_slice(&auth_value);
    pdu
}

/// Parse a single sealed RESPONSE PDU and return the decrypted NDR stub (auth pad stripped). A
/// FAULT is surfaced. Assumes one fragment (our sealed calls — policy open, secret query — fit the
/// negotiated 4280-byte frag); multi-fragment sealed reassembly is not yet handled.
pub fn parse_response_sealed(buf: &[u8], key: &Key) -> Result<Vec<u8>, DceError> {
    if buf.len() < RESPONSE_STUB_OFFSET {
        return Err(DceError::Short);
    }
    let pt = buf[2];
    let frag_len = u16::from_le_bytes([buf[8], buf[9]]) as usize;
    let auth_len = u16::from_le_bytes([buf[10], buf[11]]) as usize;
    if pt == ptype::FAULT {
        let status = if buf.len() >= 28 {
            u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]])
        } else {
            0
        };
        return Err(DceError::Fault(status));
    }
    if pt != ptype::RESPONSE {
        return Err(DceError::UnexpectedType(pt));
    }
    if frag_len > buf.len() || frag_len < RESPONSE_STUB_OFFSET + SEC_TRAILER_LEN + auth_len {
        return Err(DceError::Short);
    }
    let sealed_end = frag_len - SEC_TRAILER_LEN - auth_len;
    let sealed = &buf[RESPONSE_STUB_OFFSET..sealed_end];
    let sec_trailer = &buf[sealed_end..sealed_end + SEC_TRAILER_LEN];
    let auth_pad = sec_trailer[2] as usize;
    let auth_value = &buf[sealed_end + SEC_TRAILER_LEN..sealed_end + SEC_TRAILER_LEN + auth_len];

    let plain =
        gss::unwrap_dce(key, sealed, auth_value).map_err(|e| DceError::Gss(e.to_string()))?;
    let end = plain.len().saturating_sub(auth_pad);
    Ok(plain[..end].to_vec())
}

/// Stub offset inside a RESPONSE PDU: header(16) + alloc_hint(4) + context_id(2) +
/// cancel_count(1) + reserved(1) = 24.
const RESPONSE_STUB_OFFSET: usize = 24;

/// Parse one or more concatenated RESPONSE PDUs, concatenating their NDR stubs into the full
/// response. A large result (e.g. a long share list) is fragmented by the server into several
/// PDUs, each ≤ the negotiated `max_xmit_frag`, flagged `PFC_FIRST` / `PFC_LAST`; they arrive
/// back-to-back in the transceive output and must be stitched by `frag_len`. A FAULT in any
/// fragment is surfaced as an error.
pub fn parse_response(buf: &[u8]) -> Result<Vec<u8>, DceError> {
    let mut stub = Vec::new();
    let mut pos = 0;
    let mut saw_response = false;

    while pos + 16 <= buf.len() {
        let ptype = buf[pos + 2];
        let pfc = buf[pos + 3];
        let frag_len = u16::from_le_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        // A frag_len that is too small or overruns the buffer means truncation (e.g. the pipe
        // output was cut at 64 KiB). Keep whatever complete fragments we already stitched.
        if frag_len < 16 || pos + frag_len > buf.len() {
            break;
        }
        let pdu = &buf[pos..pos + frag_len];

        match ptype {
            ptype::RESPONSE => {
                if pdu.len() < RESPONSE_STUB_OFFSET {
                    return Err(DceError::Short);
                }
                stub.extend_from_slice(&pdu[RESPONSE_STUB_OFFSET..]);
                saw_response = true;
            }
            ptype::FAULT => {
                let status = if pdu.len() >= 28 {
                    u32::from_le_bytes([pdu[24], pdu[25], pdu[26], pdu[27]])
                } else {
                    0
                };
                return Err(DceError::Fault(status));
            }
            other => return Err(DceError::UnexpectedType(other)),
        }

        pos += frag_len;
        if pfc & PFC_LAST != 0 {
            break; // last fragment of this response
        }
    }

    if !saw_response {
        return Err(DceError::Short);
    }
    Ok(stub)
}

/// True when `buf` holds a *complete* DCERPC message: a run of whole PDUs ending in one whose
/// `PFC_LAST` flag is set. Used to decide when a multi-PDU response has been fully drained from a
/// message-mode named pipe, where each PDU arrives as its own pipe message — the transceive IOCTL
/// returns only the first, so the caller must keep reading until this returns true. A partial
/// trailing PDU (frag_len overruns `buf`), or a run of non-last PDUs, means more remains.
pub fn message_complete(buf: &[u8]) -> bool {
    let mut pos = 0;
    while pos + 16 <= buf.len() {
        let pfc = buf[pos + 3];
        let frag_len = u16::from_le_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        if frag_len < 16 || pos + frag_len > buf.len() {
            return false; // partial PDU — need more bytes
        }
        if pfc & PFC_LAST != 0 {
            return true; // reached the final fragment
        }
        pos += frag_len;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_pdu_shape() {
        let uuid = [0u8; 16];
        let pdu = build_bind(&uuid, 3);
        assert_eq!(pdu[0], 5); // rpc_vers
        assert_eq!(pdu[2], ptype::BIND);
        let frag = u16::from_le_bytes([pdu[8], pdu[9]]) as usize;
        assert_eq!(frag, pdu.len());
    }

    #[test]
    fn request_roundtrip_stub() {
        let stub = vec![1u8, 2, 3, 4];
        let pdu = build_request(15, &stub);
        assert_eq!(pdu[2], ptype::REQUEST);
        assert_eq!(u16::from_le_bytes([pdu[22], pdu[23]]), 15); // opnum
                                                                // Fake a response wrapping the same stub.
        let resp = response_pdu(PFC_FIRST | PFC_LAST, &stub);
        assert_eq!(parse_response(&resp).unwrap(), stub);
    }

    /// Build a single RESPONSE PDU with explicit pfc flags carrying `stub`.
    fn response_pdu(pfc: u8, stub: &[u8]) -> Vec<u8> {
        let frag_len = (24 + stub.len()) as u16;
        let mut p = vec![5, 0, ptype::RESPONSE, pfc];
        p.extend_from_slice(&DREP);
        push_u16(&mut p, frag_len);
        push_u16(&mut p, 0); // auth_len
        push_u32(&mut p, 1); // call_id
        push_u32(&mut p, stub.len() as u32); // alloc_hint
        push_u16(&mut p, 0); // context_id
        p.push(0); // cancel_count
        p.push(0); // reserved
        p.extend_from_slice(stub);
        p
    }

    #[test]
    fn reassembles_multiple_response_fragments() {
        // Two fragments: FIRST (not last) + LAST. Stubs must concatenate in order; the second
        // PDU's header must NOT leak into the stitched stub.
        let a = vec![0xAAu8; 40];
        let b = vec![0xBBu8; 24];
        let mut buf = response_pdu(PFC_FIRST, &a);
        buf.extend_from_slice(&response_pdu(PFC_LAST, &b));
        let stub = parse_response(&buf).unwrap();
        assert_eq!(stub.len(), a.len() + b.len());
        assert_eq!(&stub[..a.len()], &a[..]);
        assert_eq!(&stub[a.len()..], &b[..]);
    }

    #[test]
    fn stops_at_pfc_last_ignoring_trailing_garbage() {
        let a = vec![0x11u8; 16];
        let mut buf = response_pdu(PFC_FIRST | PFC_LAST, &a);
        buf.extend_from_slice(&[0xFF; 8]); // trailing junk after a complete single response
        assert_eq!(parse_response(&buf).unwrap(), a);
    }

    #[test]
    fn message_complete_detects_pfc_last() {
        // A single FIRST|LAST PDU is complete.
        let one = response_pdu(PFC_FIRST | PFC_LAST, &[0u8; 16]);
        assert!(message_complete(&one));

        // A lone FIRST (not last) fragment is NOT complete — more PDUs must follow.
        let first_only = response_pdu(PFC_FIRST, &[0u8; 16]);
        assert!(!message_complete(&first_only));

        // FIRST + LAST together are complete; the final PDU's PFC_LAST is what ends it.
        let mut two = response_pdu(PFC_FIRST, &[1u8; 32]);
        two.extend_from_slice(&response_pdu(PFC_LAST, &[2u8; 24]));
        assert!(message_complete(&two));

        // A truncated trailing PDU (frag_len claims more than present) is incomplete.
        let mut truncated = response_pdu(PFC_FIRST, &[3u8; 32]);
        let whole = response_pdu(PFC_LAST, &[4u8; 40]);
        truncated.extend_from_slice(&whole[..whole.len() - 10]); // drop the tail of the last PDU
        assert!(!message_complete(&truncated));

        // Empty buffer is not a complete message.
        assert!(!message_complete(&[]));
    }

    fn seal_key() -> Key {
        Key::new(
            sm_krb::crypto::Etype::Aes256CtsHmacSha1_96,
            vec![0x5Au8; 32],
        )
        .unwrap()
    }

    #[test]
    fn bind_auth_pdu_shape() {
        let uuid = [0u8; 16];
        let token = vec![0xAAu8; 37]; // odd length to exercise the body 4-byte pad
        let pdu = build_bind_auth(
            &uuid,
            0,
            RPC_C_AUTHN_GSS_NEGOTIATE,
            RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            0,
            &token,
        );
        assert_eq!(pdu[2], ptype::BIND);
        assert_eq!(u16::from_le_bytes([pdu[8], pdu[9]]) as usize, pdu.len()); // frag_len
        assert_eq!(u16::from_le_bytes([pdu[10], pdu[11]]) as usize, token.len()); // auth_length
                                                                                  // sec_trailer sits right before the token.
        let st = pdu.len() - token.len() - SEC_TRAILER_LEN;
        assert_eq!(pdu[st], RPC_C_AUTHN_GSS_NEGOTIATE);
        assert_eq!(pdu[st + 1], RPC_C_AUTHN_LEVEL_PKT_PRIVACY);
    }

    #[test]
    fn sealed_request_shape() {
        let k = seal_key();
        let pdu = build_request_sealed(15, &[1u8, 2, 3, 4], &k, 0, 1, 0);
        assert_eq!(pdu[2], ptype::REQUEST);
        assert_eq!(u16::from_le_bytes([pdu[22], pdu[23]]), 15); // opnum
        let auth_len = u16::from_le_bytes([pdu[10], pdu[11]]) as usize;
        assert_eq!(auth_len, 60); // 16 header + RRC(28) + 16, EC=0
        assert_eq!(u16::from_le_bytes([pdu[8], pdu[9]]) as usize, pdu.len());
    }

    /// Build a sealed RESPONSE PDU the way the server would (initiator-flagged token here, so
    /// `unwrap_dce` selects the initiator usage and the round-trip closes) and confirm
    /// `parse_response_sealed` recovers the exact stub, pad stripped.
    #[test]
    fn sealed_response_round_trips() {
        let k = seal_key();
        let stub = vec![0xC3u8; 20]; // not 16-aligned → exercises auth_pad
        let pad = (SEAL_PAD_ALIGN - (stub.len() % SEAL_PAD_ALIGN)) % SEAL_PAD_ALIGN;
        let mut padded = stub.clone();
        padded.resize(stub.len() + pad, 0);
        let (sealed, auth_value) = gss::wrap_dce(&k, 0, &padded, false);

        let frag_len =
            (RESPONSE_STUB_OFFSET + sealed.len() + SEC_TRAILER_LEN + auth_value.len()) as u16;
        let mut resp = Vec::new();
        push_header_auth(
            &mut resp,
            ptype::RESPONSE,
            frag_len,
            auth_value.len() as u16,
            1,
        );
        push_u32(&mut resp, sealed.len() as u32); // alloc_hint
        push_u16(&mut resp, 0); // context_id
        resp.push(0); // cancel_count
        resp.push(0); // reserved
        resp.extend_from_slice(&sealed);
        push_sec_trailer(
            &mut resp,
            RPC_C_AUTHN_GSS_NEGOTIATE,
            RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            pad as u8,
            0,
        );
        resp.extend_from_slice(&auth_value);

        assert_eq!(parse_response_sealed(&resp, &k).unwrap(), stub);
    }

    #[test]
    fn sealed_response_surfaces_fault() {
        let k = seal_key();
        let mut p = vec![5, 0, ptype::FAULT, PFC_FIRST | PFC_LAST];
        p.extend_from_slice(&DREP);
        push_u16(&mut p, 32);
        push_u16(&mut p, 0);
        push_u32(&mut p, 1);
        push_u32(&mut p, 0);
        push_u16(&mut p, 0);
        p.push(0);
        p.push(0);
        push_u32(&mut p, 0x0000_0005); // status at offset 24
        match parse_response_sealed(&p, &k) {
            Err(DceError::Fault(0x5)) => {}
            other => panic!("expected fault, got {other:?}"),
        }
    }

    #[test]
    fn fault_in_fragment_is_surfaced() {
        let mut p = vec![5, 0, ptype::FAULT, PFC_FIRST | PFC_LAST];
        p.extend_from_slice(&DREP);
        push_u16(&mut p, 28); // frag_len
        push_u16(&mut p, 0); // auth_len
        push_u32(&mut p, 1); // call_id
        push_u32(&mut p, 0); // alloc_hint
        push_u16(&mut p, 0); // context_id
        p.push(0); // cancel_count
        p.push(0); // reserved
        push_u32(&mut p, 0x0000_0005); // status at offset 24
        match parse_response(&p) {
            Err(DceError::Fault(0x5)) => {}
            other => panic!("expected fault, got {other:?}"),
        }
    }
}
