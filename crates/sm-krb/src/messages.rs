//! Kerberos v5 (RFC 4120) message building and parsing for the AS exchange — AS-REQ with
//! PA-ENC-TIMESTAMP pre-auth, and the AS-REP / KRB-ERROR responses — built on the [`crate::asn1`]
//! DER codec and encrypted with [`crate::crypto`].

use crate::asn1::{
    application, application_tag, bit_string, context, explicit, general_string, generalized_time,
    int, octet_string, sequence, Asn1Error, Der, TAG_SEQUENCE,
};
use crate::crypto::{Etype, Key};

// --- protocol constants ----------------------------------------------------------------------

pub const KRB_PVNO: i64 = 5;

pub mod msg_type {
    pub const AS_REQ: i64 = 10;
    pub const AS_REP: i64 = 11;
    pub const TGS_REQ: i64 = 12;
    pub const TGS_REP: i64 = 13;
    pub const KRB_ERROR: i64 = 30;
}

pub mod padata_type {
    pub const TGS_REQ: i64 = 1;
    pub const ENC_TIMESTAMP: i64 = 2;
    pub const ETYPE_INFO2: i64 = 19;
    pub const PAC_REQUEST: i64 = 128;
}

pub mod name_type {
    pub const PRINCIPAL: i64 = 1; // a user
    pub const SRV_INST: i64 = 2; // a service instance, e.g. krbtgt/REALM
}

pub mod key_usage {
    pub const AS_REQ_PA_ENC_TIMESTAMP: u32 = 1;
    pub const AS_REP_ENC_PART: u32 = 3;
}

pub mod err_code {
    pub const PREAUTH_REQUIRED: u32 = 25;
    pub const PREAUTH_FAILED: u32 = 24;
    pub const CLIENT_UNKNOWN: u32 = 6;
    pub const CLOCK_SKEW: u32 = 37;
}

/// The application tags the AS-REP encrypted part may carry (EncASRepPart = 25; some KDCs reuse
/// EncTGSRepPart = 26).
const ENC_AS_REP_PART: u8 = 25;
const ENC_TGS_REP_PART: u8 = 26;

// --- builders --------------------------------------------------------------------------------

/// `PrincipalName ::= SEQUENCE { name-type [0] Int32, name-string [1] SEQUENCE OF GeneralString }`.
pub fn principal_name(name_type: i64, parts: &[&str]) -> Vec<u8> {
    let strings: Vec<Vec<u8>> = parts.iter().map(|p| general_string(p)).collect();
    sequence(&[
        explicit(0, &int(name_type)),
        explicit(1, &sequence(&strings)),
    ])
}

/// `EncryptedData ::= SEQUENCE { etype [0] Int32, kvno [1] UInt32 OPTIONAL, cipher [2] OCTET STRING }`.
pub fn encrypted_data(etype: i32, cipher: &[u8]) -> Vec<u8> {
    sequence(&[
        explicit(0, &int(etype as i64)),
        explicit(2, &octet_string(cipher)),
    ])
}

/// A PA-DATA entry `SEQUENCE { padata-type [1] Int32, padata-value [2] OCTET STRING }`.
pub fn pa_data(padata_type: i64, value: &[u8]) -> Vec<u8> {
    sequence(&[
        explicit(1, &int(padata_type)),
        explicit(2, &octet_string(value)),
    ])
}

/// PA-ENC-TIMESTAMP padata: an [`encrypted_data`] of `PA-ENC-TS-ENC { patimestamp [0] }`, encrypted
/// with the client key under key-usage 1.
pub fn pa_enc_timestamp(key: &Key, timestamp: &str) -> Vec<u8> {
    let ts_enc = sequence(&[explicit(0, &generalized_time(timestamp))]);
    let cipher = key.encrypt(key_usage::AS_REQ_PA_ENC_TIMESTAMP, &ts_enc);
    let ed = encrypted_data(key.etype.id(), &cipher);
    pa_data(padata_type::ENC_TIMESTAMP, &ed)
}

/// PA-PAC-REQUEST padata `SEQUENCE { include-pac [0] BOOLEAN }`.
pub fn pa_pac_request(include: bool) -> Vec<u8> {
    let b = if include { 0xff } else { 0x00 };
    let boolean = crate::asn1::tlv(0x01, &[b]);
    let body = sequence(&[explicit(0, &boolean)]);
    pa_data(padata_type::PAC_REQUEST, &body)
}

/// forwardable | renewable | canonicalize | renewable-ok — a KDC-options set AD accepts.
pub(crate) const KDC_OPTIONS: u32 = 0x4081_0010;
/// Far-future expiry (`till`), as impacket uses.
pub(crate) const TILL: &str = "20370913024805Z";

/// `KDC-REQ-BODY`. `cname` is present for AS-REQ (the user) and omitted for TGS-REQ (identity comes
/// from the ticket).
#[allow(clippy::too_many_arguments)]
pub(crate) fn kdc_req_body(
    kdc_options: u32,
    cname: Option<&[u8]>,
    realm: &str,
    sname: &[u8],
    till: &str,
    nonce: u32,
    etypes: &[Etype],
) -> Vec<u8> {
    let ids: Vec<i32> = etypes.iter().map(|e| e.id()).collect();
    kdc_req_body_ids(kdc_options, cname, realm, sname, till, nonce, &ids)
}

/// As [`kdc_req_body`] but with raw etype IDs, so a request can advertise an etype the crypto core
/// does not implement (e.g. RC4 23 for AS-REP roasting, where the reply is never decrypted).
#[allow(clippy::too_many_arguments)]
pub(crate) fn kdc_req_body_ids(
    kdc_options: u32,
    cname: Option<&[u8]>,
    realm: &str,
    sname: &[u8],
    till: &str,
    nonce: u32,
    etype_ids: &[i32],
) -> Vec<u8> {
    let opts = kdc_options.to_be_bytes();
    let etype_items: Vec<Vec<u8>> = etype_ids.iter().map(|&id| int(id as i64)).collect();
    let mut fields = vec![explicit(0, &bit_string(&opts))];
    if let Some(c) = cname {
        fields.push(explicit(1, c));
    }
    fields.push(explicit(2, &general_string(realm)));
    fields.push(explicit(3, sname));
    fields.push(explicit(5, &generalized_time(till)));
    fields.push(explicit(7, &int(nonce as i64)));
    fields.push(explicit(8, &sequence(&etype_items)));
    sequence(&fields)
}

/// Build a bare (no-pre-auth) AS-REQ advertising `etype_ids`, for AS-REP roasting a
/// `DONT_REQ_PREAUTH` account. The reply's enc-part is returned encrypted (never decrypted here).
pub(crate) fn build_asrep_roast_req(
    realm: &str,
    client: &str,
    nonce: u32,
    etype_ids: &[i32],
) -> Vec<u8> {
    let cname = principal_name(name_type::PRINCIPAL, &[client]);
    let sname = principal_name(name_type::SRV_INST, &["krbtgt", realm]);
    let body = kdc_req_body_ids(
        KDC_OPTIONS,
        Some(&cname),
        realm,
        &sname,
        TILL,
        nonce,
        etype_ids,
    );
    application(
        10,
        &sequence(&[
            explicit(1, &int(KRB_PVNO)),
            explicit(2, &int(msg_type::AS_REQ)),
            explicit(4, &body),
        ]),
    )
}

/// Build a full AS-REQ (`[APPLICATION 10] KDC-REQ`). `padata` are complete PA-DATA entries (may be
/// empty for the initial pre-auth-probe leg).
pub fn build_as_req(
    realm: &str,
    client: &str,
    nonce: u32,
    etypes: &[Etype],
    padata: &[Vec<u8>],
) -> Vec<u8> {
    let cname = principal_name(name_type::PRINCIPAL, &[client]);
    let sname = principal_name(name_type::SRV_INST, &["krbtgt", realm]);
    let body = kdc_req_body(
        KDC_OPTIONS,
        Some(&cname),
        realm,
        &sname,
        TILL,
        nonce,
        etypes,
    );

    let mut fields = vec![
        explicit(1, &int(KRB_PVNO)),
        explicit(2, &int(msg_type::AS_REQ)),
    ];
    if !padata.is_empty() {
        fields.push(explicit(3, &sequence(padata)));
    }
    fields.push(explicit(4, &body));
    application(10, &sequence(&fields))
}

// --- parsed response types -------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum MsgError {
    #[error("DER: {0}")]
    Asn1(#[from] Asn1Error),
    #[error("response is neither AS-REP nor KRB-ERROR (tag {0:#04x})")]
    UnknownResponse(u8),
    #[error("missing required field in {0}")]
    MissingField(&'static str),
    #[error("empty response")]
    Empty,
}

#[derive(Debug, Clone)]
pub struct EncryptedDataParsed {
    pub etype: i32,
    pub cipher: Vec<u8>,
}

#[derive(Debug)]
pub struct AsRep {
    /// The raw TGT `Ticket` DER (`[APPLICATION 1]`), kept verbatim for the later TGS-REQ.
    pub ticket: Vec<u8>,
    pub enc_part: EncryptedDataParsed,
}

#[derive(Debug)]
pub struct KrbError {
    pub code: u32,
    pub text: Option<String>,
    pub edata: Option<Vec<u8>>,
}

#[derive(Debug)]
pub struct EtypeInfo2Entry {
    pub etype: i32,
    pub salt: Option<String>,
    pub s2kparams: Option<Vec<u8>>,
}

#[derive(Debug)]
pub struct EncKdcRepPart {
    pub session_key: Key,
    pub nonce: u32,
}

/// What a KDC returned on the AS exchange.
pub enum AsResponse {
    Rep(AsRep),
    Error(KrbError),
}

/// Classify and parse a raw KDC response.
pub fn parse_as_response(bytes: &[u8]) -> Result<AsResponse, MsgError> {
    match bytes.first().copied() {
        Some(t) if t == application_tag(msg_type::AS_REP as u8) => {
            Ok(AsResponse::Rep(parse_as_rep(bytes)?))
        }
        Some(t) if t == application_tag(msg_type::KRB_ERROR as u8) => {
            Ok(AsResponse::Error(parse_krb_error(bytes)?))
        }
        Some(t) => Err(MsgError::UnknownResponse(t)),
        None => Err(MsgError::Empty),
    }
}

fn parse_encrypted_data(wrapped: &[u8]) -> Result<EncryptedDataParsed, MsgError> {
    let mut d = Der::new(wrapped);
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
    Ok(EncryptedDataParsed {
        etype: etype.ok_or(MsgError::MissingField("EncryptedData.etype"))?,
        cipher: cipher.ok_or(MsgError::MissingField("EncryptedData.cipher"))?,
    })
}

fn parse_as_rep(bytes: &[u8]) -> Result<AsRep, MsgError> {
    parse_kdc_rep(bytes, application_tag(msg_type::AS_REP as u8))
}

/// Parse a KDC-REP (`[APPLICATION 11]` AS-REP or `[APPLICATION 13]` TGS-REP — same body shape),
/// extracting the ticket and encrypted part.
pub fn parse_kdc_rep(bytes: &[u8], app_tag: u8) -> Result<AsRep, MsgError> {
    let mut top = Der::new(bytes);
    let mut app = top.enter(app_tag)?;
    let mut seq = app.enter(TAG_SEQUENCE)?;
    let mut ticket = None;
    let mut enc_part = None;
    while !seq.at_end() {
        let (tag, c) = seq.read_tlv()?;
        if tag == context(5) {
            ticket = Some(c.to_vec()); // explicit [5] content == the full Ticket TLV
        } else if tag == context(6) {
            enc_part = Some(parse_encrypted_data(c)?);
        }
    }
    Ok(AsRep {
        ticket: ticket.ok_or(MsgError::MissingField("KDC-REP.ticket"))?,
        enc_part: enc_part.ok_or(MsgError::MissingField("KDC-REP.enc-part"))?,
    })
}

pub fn parse_krb_error(bytes: &[u8]) -> Result<KrbError, MsgError> {
    let mut top = Der::new(bytes);
    let mut app = top.enter(application_tag(msg_type::KRB_ERROR as u8))?;
    let mut seq = app.enter(TAG_SEQUENCE)?;
    let mut code = None;
    let mut text = None;
    let mut edata = None;
    while !seq.at_end() {
        let (tag, c) = seq.read_tlv()?;
        if tag == context(6) {
            code = Some(Der::new(c).read_u32()?);
        } else if tag == context(11) {
            text = Der::new(c).read_general_string().ok();
        } else if tag == context(12) {
            edata = Some(Der::new(c).read_octet_string()?.to_vec());
        }
    }
    Ok(KrbError {
        code: code.ok_or(MsgError::MissingField("KRB-ERROR.error-code"))?,
        text,
        edata,
    })
}

/// Parse PA-ETYPE-INFO2 entries out of a KRB-ERROR `e-data` (METHOD-DATA = SEQUENCE OF PA-DATA).
pub fn parse_etype_info2(edata: &[u8]) -> Result<Vec<EtypeInfo2Entry>, MsgError> {
    let mut d = Der::new(edata);
    let mut md = d.enter(TAG_SEQUENCE)?; // SEQUENCE OF PA-DATA
    while !md.at_end() {
        let (_tag, pa_fields) = md.read_tlv()?; // a PA-DATA SEQUENCE
        let mut pa = Der::new(pa_fields);
        let mut ptype = None;
        let mut pvalue: Option<&[u8]> = None;
        while !pa.at_end() {
            let (t, c) = pa.read_tlv()?;
            if t == context(1) {
                ptype = Some(Der::new(c).read_u32()?);
            } else if t == context(2) {
                pvalue = Some(Der::new(c).read_octet_string()?);
            }
        }
        if ptype == Some(padata_type::ETYPE_INFO2 as u32) {
            if let Some(v) = pvalue {
                return parse_etype_info2_body(v);
            }
        }
    }
    Ok(Vec::new())
}

fn parse_etype_info2_body(body: &[u8]) -> Result<Vec<EtypeInfo2Entry>, MsgError> {
    let mut d = Der::new(body);
    let mut lst = d.enter(TAG_SEQUENCE)?; // SEQUENCE OF ETYPE-INFO2-ENTRY
    let mut out = Vec::new();
    while !lst.at_end() {
        let (_t, entry) = lst.read_tlv()?;
        let mut e = Der::new(entry);
        let mut etype = None;
        let mut salt = None;
        let mut s2k = None;
        while !e.at_end() {
            let (tg, c) = e.read_tlv()?;
            if tg == context(0) {
                etype = Some(Der::new(c).read_u32()? as i32);
            } else if tg == context(1) {
                salt = Der::new(c).read_general_string().ok();
            } else if tg == context(2) {
                s2k = Some(Der::new(c).read_octet_string()?.to_vec());
            }
        }
        if let Some(etype) = etype {
            out.push(EtypeInfo2Entry {
                etype,
                salt,
                s2kparams: s2k,
            });
        }
    }
    Ok(out)
}

/// Decode an `EncKDCRepPart` plaintext (`[APPLICATION 25|26] SEQUENCE { key [0], … nonce [2] … }`),
/// recovering the TGT session key and the reply nonce.
pub fn parse_enc_kdc_rep_part(plaintext: &[u8]) -> Result<EncKdcRepPart, MsgError> {
    let mut top = Der::new(plaintext);
    let app_tag = match top.peek_tag() {
        Some(t) if t == application_tag(ENC_TGS_REP_PART) => application_tag(ENC_TGS_REP_PART),
        _ => application_tag(ENC_AS_REP_PART),
    };
    let mut app = top.enter(app_tag)?;
    let mut seq = app.enter(TAG_SEQUENCE)?;
    let mut key = None;
    let mut nonce = None;
    while !seq.at_end() {
        let (tag, c) = seq.read_tlv()?;
        if tag == context(0) {
            key = Some(parse_encryption_key(c)?);
        } else if tag == context(2) {
            nonce = Some(Der::new(c).read_u32()?);
        }
    }
    Ok(EncKdcRepPart {
        session_key: key.ok_or(MsgError::MissingField("EncKDCRepPart.key"))?,
        nonce: nonce.ok_or(MsgError::MissingField("EncKDCRepPart.nonce"))?,
    })
}

pub(crate) fn parse_encryption_key(wrapped: &[u8]) -> Result<Key, MsgError> {
    let mut d = Der::new(wrapped);
    let mut s = d.enter(TAG_SEQUENCE)?;
    let mut keytype = None;
    let mut keyvalue = None;
    while !s.at_end() {
        let (tag, c) = s.read_tlv()?;
        if tag == context(0) {
            keytype = Some(Der::new(c).read_u32()? as i32);
        } else if tag == context(1) {
            keyvalue = Some(Der::new(c).read_octet_string()?.to_vec());
        }
    }
    let keytype = keytype.ok_or(MsgError::MissingField("EncryptionKey.keytype"))?;
    let keyvalue = keyvalue.ok_or(MsgError::MissingField("EncryptionKey.keyvalue"))?;
    let etype = Etype::from_id(keytype).ok_or(MsgError::MissingField("EncryptionKey.keytype"))?;
    Key::new(etype, keyvalue).map_err(|_| MsgError::MissingField("EncryptionKey.keyvalue"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_req_structure_is_well_formed() {
        let req = build_as_req(
            "LAB.LOCAL",
            "smlab_da",
            0x1234_5678,
            &[Etype::Aes256CtsHmacSha1_96],
            &[],
        );
        // [APPLICATION 10]
        assert_eq!(req[0], 0x6A);
        // Parse it back far enough to confirm the shape.
        let mut top = Der::new(&req);
        let mut app = top.enter(application_tag(10)).unwrap();
        let mut seq = app.enter(TAG_SEQUENCE).unwrap();
        assert_eq!(seq.enter(context(1)).unwrap().read_u32().unwrap(), 5); // pvno
        assert_eq!(seq.enter(context(2)).unwrap().read_u32().unwrap(), 10); // msg-type AS-REQ
                                                                            // next field is the req-body [4] (no padata in this leg)
        let (tag, _) = seq.read_tlv().unwrap();
        assert_eq!(tag, context(4));
    }

    #[test]
    fn as_req_with_padata_includes_field_3() {
        let key = crate::crypto::string_to_key(
            Etype::Aes256CtsHmacSha1_96,
            b"pw",
            b"LAB.LOCALsmlab_da",
            4096,
        );
        let pa = vec![
            pa_enc_timestamp(&key, "20261211120000Z"),
            pa_pac_request(true),
        ];
        let req = build_as_req(
            "LAB.LOCAL",
            "smlab_da",
            1,
            &[Etype::Aes256CtsHmacSha1_96],
            &pa,
        );
        let mut top = Der::new(&req);
        let mut app = top.enter(application_tag(10)).unwrap();
        let mut seq = app.enter(TAG_SEQUENCE).unwrap();
        let _ = seq.read_tlv().unwrap(); // pvno
        let _ = seq.read_tlv().unwrap(); // msg-type
        let (tag, _) = seq.read_tlv().unwrap();
        assert_eq!(tag, context(3)); // padata present
    }

    // Build a spec-shaped KRB-ERROR(PREAUTH_REQUIRED) carrying PA-ETYPE-INFO2, then parse it.
    fn make_preauth_required_error(etype: i32, salt: &str) -> Vec<u8> {
        let entry = sequence(&[
            explicit(0, &int(etype as i64)),
            explicit(1, &general_string(salt)),
        ]);
        let info2 = sequence(&[entry]); // SEQUENCE OF ETYPE-INFO2-ENTRY
        let pa = pa_data(padata_type::ETYPE_INFO2, &info2);
        let method_data = sequence(&[pa]); // METHOD-DATA
        let fields = vec![
            explicit(0, &int(KRB_PVNO)),
            explicit(1, &int(msg_type::KRB_ERROR)),
            explicit(4, &generalized_time("20261211120000Z")), // stime
            explicit(5, &int(0)),                              // susec
            explicit(6, &int(err_code::PREAUTH_REQUIRED as i64)),
            explicit(9, &general_string("LAB.LOCAL")),
            explicit(
                10,
                &principal_name(name_type::SRV_INST, &["krbtgt", "LAB.LOCAL"]),
            ),
            explicit(12, &octet_string(&method_data)),
        ];
        application(30, &sequence(&fields))
    }

    #[test]
    fn parses_krb_error_and_etype_info2() {
        let raw = make_preauth_required_error(18, "LAB.LOCALsmlab_da");
        match parse_as_response(&raw).unwrap() {
            AsResponse::Error(e) => {
                assert_eq!(e.code, err_code::PREAUTH_REQUIRED);
                let entries = parse_etype_info2(e.edata.as_ref().unwrap()).unwrap();
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].etype, 18);
                assert_eq!(entries[0].salt.as_deref(), Some("LAB.LOCALsmlab_da"));
            }
            AsResponse::Rep(_) => panic!("expected KRB-ERROR"),
        }
    }

    // Build a spec-shaped AS-REP whose enc-part is a real EncASRepPart encrypted with `key`, then
    // round-trip it through parse_as_rep + decrypt + parse_enc_kdc_rep_part.
    #[test]
    fn as_rep_round_trip_decrypts_session_key() {
        let key = crate::crypto::string_to_key(
            Etype::Aes256CtsHmacSha1_96,
            b"pw",
            b"LAB.LOCALsmlab_da",
            4096,
        );
        let nonce = 0x0bad_f00d_u32;
        // Session key the KDC would hand back.
        let sk_bytes = vec![0x11u8; 32];
        let enc_key = sequence(&[
            explicit(0, &int(Etype::Aes256CtsHmacSha1_96.id() as i64)),
            explicit(1, &octet_string(&sk_bytes)),
        ]);
        let enc_kdc_rep = application(
            ENC_AS_REP_PART,
            &sequence(&[
                explicit(0, &enc_key),
                explicit(2, &int(nonce as i64)),
                explicit(4, &bit_string(&[0, 0, 0, 0])), // flags
                explicit(5, &generalized_time("20261211120000Z")), // authtime
                explicit(7, &generalized_time("20261211220000Z")), // endtime
                explicit(9, &general_string("LAB.LOCAL")),
                explicit(
                    10,
                    &principal_name(name_type::SRV_INST, &["krbtgt", "LAB.LOCAL"]),
                ),
            ]),
        );
        let cipher = key.encrypt(key_usage::AS_REP_ENC_PART, &enc_kdc_rep);
        let ticket = application(1, &octet_string(b"fake-ticket-der")); // [APPLICATION 1]
        let as_rep = application(
            msg_type::AS_REP as u8,
            &sequence(&[
                explicit(0, &int(KRB_PVNO)),
                explicit(1, &int(msg_type::AS_REP)),
                explicit(3, &general_string("LAB.LOCAL")), // crealm
                explicit(4, &principal_name(name_type::PRINCIPAL, &["smlab_da"])),
                explicit(5, &ticket),
                explicit(
                    6,
                    &encrypted_data(Etype::Aes256CtsHmacSha1_96.id(), &cipher),
                ),
            ]),
        );

        let parsed = match parse_as_response(&as_rep).unwrap() {
            AsResponse::Rep(r) => r,
            AsResponse::Error(_) => panic!("expected AS-REP"),
        };
        assert_eq!(parsed.ticket, ticket); // full Ticket DER preserved
        assert_eq!(parsed.enc_part.etype, 18);
        let plain = key
            .decrypt(key_usage::AS_REP_ENC_PART, &parsed.enc_part.cipher)
            .unwrap();
        let enc = parse_enc_kdc_rep_part(&plain).unwrap();
        assert_eq!(enc.nonce, nonce);
        assert_eq!(enc.session_key.bytes, sk_bytes);
        assert_eq!(enc.session_key.etype, Etype::Aes256CtsHmacSha1_96);
    }
}
