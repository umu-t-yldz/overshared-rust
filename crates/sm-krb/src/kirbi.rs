//! Pass-the-ticket: parse (and build) a `.kirbi` — the `KRB-CRED` message (RFC 4120 §5.8.1) that
//! Rubeus and mimikatz export a ticket as — into a [`Tgt`] usable by [`crate::get_service_ticket`].
//!
//! A `.kirbi` is `KRB-CRED ::= [APPLICATION 22] SEQUENCE { pvno [0], msg-type [1], tickets [2]
//! SEQUENCE OF Ticket, enc-part [3] EncryptedData }`. For an exported ticket the `enc-part` is in
//! the clear (etype 0): its cipher bytes are an `EncKrbCredPart ::= [APPLICATION 29] SEQUENCE {
//! ticket-info [0] SEQUENCE OF KrbCredInfo, … }`, and each `KrbCredInfo` carries the session key
//! `[0]`, client realm/name `[1]`/`[2]` and service realm/name `[8]`/`[9]`. We take the first
//! ticket + its `KrbCredInfo` — for a TGT that is the `krbtgt/REALM` ticket and its TGS session key.
//!
//! Reuses the crate's hand-rolled [`crate::asn1`] DER codec; no new dependencies (a tiny standard
//! base64 decoder is included so Rubeus's base64 console output works as well as a raw `.kirbi`).

use crate::asn1::{
    application, application_tag, context, explicit, general_string, int, octet_string, sequence,
    tlv, Asn1Error, Der, TAG_SEQUENCE,
};
use crate::client::Tgt;
use crate::messages::{self, name_type};

/// KRB-CRED application tag number (`[APPLICATION 22]`).
const KRB_CRED: u8 = 22;
/// EncKrbCredPart application tag number (`[APPLICATION 29]`).
const ENC_KRB_CRED_PART: u8 = 29;

#[derive(Debug, thiserror::Error)]
pub enum KirbiError {
    #[error("ASN.1: {0}")]
    Asn1(#[from] Asn1Error),
    #[error("not a KRB-CRED (.kirbi) ticket")]
    NotKrbCred,
    #[error("KRB-CRED carries no tickets")]
    NoTickets,
    #[error("KRB-CRED enc-part is encrypted (etype {0}); only a cleartext (etype 0) .kirbi is supported")]
    Encrypted(i32),
    #[error("KRB-CRED missing {0}")]
    Missing(&'static str),
    #[error("ticket session key: {0}")]
    Key(String),
}

/// Parse a `.kirbi` (raw DER or Rubeus base64 text) into a [`Tgt`] for pass-the-ticket.
pub fn parse_kirbi(input: &[u8]) -> Result<Tgt, KirbiError> {
    // All-base64 (+ whitespace) text → Rubeus output; anything with a non-base64 byte (a long-form
    // DER length, raw key/ticket bytes) → a raw .kirbi. Fall back to a raw parse either way.
    let looks_base64 = !input.is_empty()
        && input.iter().all(|&c| {
            c.is_ascii_whitespace()
                || matches!(c, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'=')
        });
    if looks_base64 {
        if let Some(decoded) = base64_decode(input) {
            if let Ok(tgt) = parse_krb_cred(&decoded) {
                return Ok(tgt);
            }
        }
    }
    parse_krb_cred(input)
}

fn parse_krb_cred(bytes: &[u8]) -> Result<Tgt, KirbiError> {
    let mut top = Der::new(bytes);
    let mut app = top
        .enter(application_tag(KRB_CRED))
        .map_err(|_| KirbiError::NotKrbCred)?;
    let mut seq = app.enter(TAG_SEQUENCE)?;

    let mut tickets = None;
    let mut enc_part = None;
    while !seq.at_end() {
        let (tag, c) = seq.read_tlv()?;
        if tag == context(2) {
            tickets = Some(c);
        } else if tag == context(3) {
            enc_part = Some(c);
        }
    }
    let tickets = tickets.ok_or(KirbiError::Missing("tickets"))?;
    let enc_part = enc_part.ok_or(KirbiError::Missing("enc-part"))?;

    // tickets [2] = SEQUENCE OF Ticket — take the first as its full `[APPLICATION 1]` TLV, which is
    // exactly the shape `Tgt::ticket` holds (what a TGS-REQ embeds).
    let mut tl = Der::new(tickets);
    let mut tlist = tl.enter(TAG_SEQUENCE)?;
    if tlist.at_end() {
        return Err(KirbiError::NoTickets);
    }
    let (ttag, tbody) = tlist.read_tlv()?;
    let ticket_full = tlv(ttag, tbody);

    // enc-part [3] = EncryptedData; for an exported ticket it is etype 0 (cleartext EncKrbCredPart).
    let (etype, cipher) = parse_encrypted_data(enc_part)?;
    if etype != 0 {
        return Err(KirbiError::Encrypted(etype));
    }

    let mut ep = Der::new(&cipher);
    let mut ep_app = ep.enter(application_tag(ENC_KRB_CRED_PART))?;
    let mut ep_seq = ep_app.enter(TAG_SEQUENCE)?;
    let mut ticket_info = None;
    while !ep_seq.at_end() {
        let (tag, c) = ep_seq.read_tlv()?;
        if tag == context(0) {
            ticket_info = Some(c);
        }
    }
    let ticket_info = ticket_info.ok_or(KirbiError::Missing("ticket-info"))?;

    let mut il = Der::new(ticket_info);
    let mut ilist = il.enter(TAG_SEQUENCE)?; // SEQUENCE OF KrbCredInfo
    if ilist.at_end() {
        return Err(KirbiError::Missing("KrbCredInfo"));
    }
    let (_t, kci) = ilist.read_tlv()?; // first KrbCredInfo (a SEQUENCE)

    let mut f = Der::new(kci);
    let mut key = None;
    let mut prealm = None;
    let mut pname = None;
    let mut srealm = None;
    while !f.at_end() {
        let (tag, c) = f.read_tlv()?;
        if tag == context(0) {
            key = Some(
                messages::parse_encryption_key(c).map_err(|e| KirbiError::Key(e.to_string()))?,
            );
        } else if tag == context(1) {
            prealm = Der::new(c).read_general_string().ok();
        } else if tag == context(2) {
            pname = Some(read_principal_name(c)?);
        } else if tag == context(8) {
            srealm = Der::new(c).read_general_string().ok();
        }
    }

    let realm = prealm
        .or(srealm)
        .ok_or(KirbiError::Missing("client realm"))?;
    let client = pname
        .filter(|s| !s.is_empty())
        .ok_or(KirbiError::Missing("client name"))?;
    let session_key = key.ok_or(KirbiError::Missing("session key"))?;

    Ok(Tgt {
        realm,
        client,
        ticket: ticket_full,
        session_key,
    })
}

/// Serialize a [`Tgt`] as a cleartext (etype 0) `.kirbi` / KRB-CRED — the inverse of [`parse_kirbi`],
/// for exporting a ticket (and round-trip testing). The service name is set to `krbtgt/REALM`.
pub fn build_kirbi(tgt: &Tgt) -> Vec<u8> {
    let enc_key = sequence(&[
        explicit(0, &int(tgt.session_key.etype.id() as i64)),
        explicit(1, &octet_string(&tgt.session_key.bytes)),
    ]);
    let krb_cred_info = sequence(&[
        explicit(0, &enc_key),
        explicit(1, &general_string(&tgt.realm)),
        explicit(
            2,
            &messages::principal_name(name_type::PRINCIPAL, &[&tgt.client]),
        ),
        explicit(8, &general_string(&tgt.realm)),
        explicit(
            9,
            &messages::principal_name(name_type::SRV_INST, &["krbtgt", &tgt.realm]),
        ),
    ]);
    let enc_part_plain = application(
        ENC_KRB_CRED_PART,
        &sequence(&[explicit(0, &sequence(&[krb_cred_info]))]),
    );
    let enc_part = messages::encrypted_data(0, &enc_part_plain);
    application(
        KRB_CRED,
        &sequence(&[
            explicit(0, &int(messages::KRB_PVNO)),
            explicit(1, &int(KRB_CRED as i64)), // msg-type = 22
            explicit(2, &sequence(std::slice::from_ref(&tgt.ticket))),
            explicit(3, &enc_part),
        ]),
    )
}

/// Parse an `EncryptedData` SEQUENCE into `(etype, cipher)`.
fn parse_encrypted_data(bytes: &[u8]) -> Result<(i32, Vec<u8>), KirbiError> {
    let mut d = Der::new(bytes);
    let mut s = d.enter(TAG_SEQUENCE)?;
    let mut etype = None;
    let mut cipher = None;
    while !s.at_end() {
        let (tag, c) = s.read_tlv()?;
        if tag == context(0) {
            etype = Some(Der::new(c).read_u32()? as i32);
        } else if tag == context(2) {
            cipher = Some(Der::new(c).read_octet_string()?.to_vec());
        }
    }
    Ok((
        etype.ok_or(KirbiError::Missing("enc-part etype"))?,
        cipher.ok_or(KirbiError::Missing("enc-part cipher"))?,
    ))
}

/// Read a `PrincipalName` SEQUENCE and join its name-string components with `/`.
fn read_principal_name(bytes: &[u8]) -> Result<String, KirbiError> {
    let mut d = Der::new(bytes);
    let mut s = d.enter(TAG_SEQUENCE)?;
    let mut name = String::new();
    while !s.at_end() {
        let (tag, c) = s.read_tlv()?;
        if tag == context(1) {
            // name-string [1] = SEQUENCE OF GeneralString
            let mut ns = Der::new(c);
            let mut lst = ns.enter(TAG_SEQUENCE)?;
            let mut parts = Vec::new();
            while !lst.at_end() {
                parts.push(lst.read_general_string()?);
            }
            name = parts.join("/");
        }
    }
    Ok(name)
}

/// Minimal standard-alphabet base64 decoder (ignores whitespace; stops at `=` padding). Returns
/// `None` on any non-base64 byte.
fn base64_decode(input: &[u8]) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut nbits = 0u32;
    for &c in input {
        if c == b'=' {
            break;
        }
        if c.is_ascii_whitespace() {
            continue;
        }
        acc = (acc << 6) | val(c)? as u32;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Etype, Key};

    fn sample_tgt() -> Tgt {
        Tgt {
            realm: "LAB.LOCAL".to_string(),
            client: "smlab_da".to_string(),
            // A stand-in Ticket: a real `[APPLICATION 1]` TLV wrapping arbitrary bytes.
            ticket: application(1, &sequence(&[int(5), octet_string(b"ticket-bytes")])),
            session_key: Key::new(Etype::Aes256CtsHmacSha1_96, vec![0x42; 32]).unwrap(),
        }
    }

    #[test]
    fn build_then_parse_round_trips() {
        let tgt = sample_tgt();
        let kirbi = build_kirbi(&tgt);
        // Raw .kirbi starts with the KRB-CRED application tag 0x76.
        assert_eq!(kirbi[0], application_tag(KRB_CRED));
        let back = parse_kirbi(&kirbi).unwrap();
        assert_eq!(back.realm, "LAB.LOCAL");
        assert_eq!(back.client, "smlab_da");
        assert_eq!(back.ticket, tgt.ticket);
        assert_eq!(back.session_key.etype, Etype::Aes256CtsHmacSha1_96);
        assert_eq!(back.session_key.bytes, vec![0x42; 32]);
    }

    #[test]
    fn parses_base64_kirbi() {
        let tgt = sample_tgt();
        let kirbi = build_kirbi(&tgt);
        // Encode to standard base64 (as Rubeus prints) and parse the text form.
        let b64 = base64_encode(&kirbi);
        let back = parse_kirbi(b64.as_bytes()).unwrap();
        assert_eq!(back.client, "smlab_da");
        assert_eq!(back.session_key.bytes, vec![0x42; 32]);
        assert_eq!(back.ticket, tgt.ticket);
    }

    #[test]
    fn base64_with_whitespace_and_padding() {
        // "Man" -> "TWFu"; "Ma" -> "TWE="; embedded newlines/spaces ignored.
        assert_eq!(base64_decode(b"T W F u").unwrap(), b"Man");
        assert_eq!(base64_decode(b"TWE=").unwrap(), b"Ma");
        assert_eq!(base64_decode(b"TQ==").unwrap(), b"M");
    }

    #[test]
    fn rejects_non_krb_cred() {
        // A valid SEQUENCE but not a KRB-CRED application tag.
        let not_kirbi = sequence(&[int(1), int(2)]);
        assert!(matches!(
            parse_kirbi(&not_kirbi),
            Err(KirbiError::NotKrbCred)
        ));
    }

    #[test]
    fn rejects_encrypted_enc_part() {
        // Hand-build a KRB-CRED whose enc-part claims etype 18 (encrypted) → unsupported.
        let km = application(
            KRB_CRED,
            &sequence(&[
                explicit(0, &int(5)),
                explicit(1, &int(22)),
                explicit(2, &sequence(&[application(1, &sequence(&[int(0)]))])),
                explicit(3, &messages::encrypted_data(18, b"opaque")),
            ]),
        );
        assert!(matches!(parse_kirbi(&km), Err(KirbiError::Encrypted(18))));
    }

    /// Standard base64 encoder — test helper only (the library never emits base64).
    fn base64_encode(data: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            out.push(A[((n >> 18) & 0x3f) as usize] as char);
            out.push(A[((n >> 12) & 0x3f) as usize] as char);
            out.push(if chunk.len() > 1 {
                A[((n >> 6) & 0x3f) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                A[(n & 0x3f) as usize] as char
            } else {
                '='
            });
        }
        out
    }
}
