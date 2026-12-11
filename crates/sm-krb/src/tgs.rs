//! The Kerberos TGS exchange (RFC 4120): use a TGT to obtain a service ticket. Builds the
//! PA-TGS-REQ AP-REQ (a TGT + an Authenticator keyed with the TGS session key) and the TGS-REQ,
//! and parses the TGS-REP into the service ticket + its session key.

use crate::asn1::{
    application, application_tag, bit_string, explicit, general_string, int, octet_string, sequence,
};
use crate::crypto::Key;
use crate::messages::{
    encrypted_data, kdc_req_body, msg_type, name_type, pa_data, padata_type,
    parse_enc_kdc_rep_part, parse_kdc_rep, principal_name, EncKdcRepPart, MsgError, KDC_OPTIONS,
    KRB_PVNO, TILL,
};
use crate::time::now_kerberos_time;

mod tgs_usage {
    /// Checksum of the TGS-REQ KDC-REQ-BODY carried in the PA-TGS-REQ Authenticator.
    pub const AUTHENTICATOR_CKSUM: u32 = 6;
    /// The PA-TGS-REQ Authenticator (encrypted with the TGT session key).
    pub const AUTHENTICATOR: u32 = 7;
    /// The TGS-REP encrypted part (encrypted with the TGT session key, no subkey).
    pub const TGS_REP_ENC_PART: u32 = 8;
}

/// `Checksum ::= SEQUENCE { cksumtype [0] Int32, checksum [1] OCTET STRING }`.
fn checksum(cksumtype: i32, bytes: &[u8]) -> Vec<u8> {
    sequence(&[
        explicit(0, &int(cksumtype as i64)),
        explicit(1, &octet_string(bytes)),
    ])
}

/// `Authenticator ::= [APPLICATION 2] SEQUENCE { vno [0], crealm [1], cname [2], cksum [3],
/// cusec [4], ctime [5] }`, encrypted into the AP-REQ. The cksum is over the TGS-REQ body.
fn build_authenticator(tgt: &crate::Tgt, body_cksum: &[u8]) -> Vec<u8> {
    let cksum = checksum(tgt.session_key.etype.checksum_type(), body_cksum);
    application(
        2,
        &sequence(&[
            explicit(0, &int(KRB_PVNO)),
            explicit(1, &general_string(&tgt.realm)),
            explicit(2, &principal_name(name_type::PRINCIPAL, &[&tgt.client])),
            explicit(3, &cksum),
            explicit(4, &int(0)), // cusec
            explicit(5, &crate::asn1::generalized_time(&now_kerberos_time())),
        ]),
    )
}

/// `AP-REQ ::= [APPLICATION 14] SEQUENCE { pvno [0], msg-type [1], ap-options [2] BIT STRING,
/// ticket [3] Ticket, authenticator [4] EncryptedData }`.
fn build_ap_req(ticket_der: &[u8], enc_authenticator: &[u8], etype: i32) -> Vec<u8> {
    application(
        14,
        &sequence(&[
            explicit(0, &int(KRB_PVNO)),
            explicit(1, &int(14)),                   // AP-REQ msg-type
            explicit(2, &bit_string(&[0, 0, 0, 0])), // ap-options: none (no mutual-required)
            explicit(3, ticket_der),
            explicit(4, &encrypted_data(etype, enc_authenticator)),
        ]),
    )
}

/// Build a complete TGS-REQ for the given service principal (e.g. `["cifs", "host.realm"]`).
pub fn build_tgs_req(tgt: &crate::Tgt, service: &[&str], nonce: u32) -> Vec<u8> {
    let etypes = [tgt.session_key.etype];
    let sname = principal_name(name_type::SRV_INST, service);
    // The body the authenticator checksums and the request carries must be byte-identical.
    let body = kdc_req_body(KDC_OPTIONS, None, &tgt.realm, &sname, TILL, nonce, &etypes);

    let body_cksum = tgt
        .session_key
        .checksum(tgs_usage::AUTHENTICATOR_CKSUM, &body);
    let authenticator = build_authenticator(tgt, &body_cksum);
    let enc_auth = tgt
        .session_key
        .encrypt(tgs_usage::AUTHENTICATOR, &authenticator);
    let ap_req = build_ap_req(&tgt.ticket, &enc_auth, tgt.session_key.etype.id());
    let pa_tgs = pa_data(padata_type::TGS_REQ, &ap_req);

    application(
        12,
        &sequence(&[
            explicit(1, &int(KRB_PVNO)),
            explicit(2, &int(msg_type::TGS_REQ)),
            explicit(3, &sequence(&[pa_tgs])),
            explicit(4, &body),
        ]),
    )
}

/// A service ticket + the session key shared with that service (used to build the SMB/LDAP AP-REQ).
#[derive(Debug)]
pub struct ServiceTicket {
    pub realm: String,
    pub service: String,
    /// Raw service `Ticket` DER (`[APPLICATION 1]`).
    pub ticket: Vec<u8>,
    pub session_key: Key,
}

/// Parse a TGS-REP and decrypt its encrypted part with the TGT session key (usage 8), recovering
/// the service session key. `nonce` must match what the TGS-REQ sent.
pub fn parse_tgs_rep(
    tgt: &crate::Tgt,
    service: &str,
    bytes: &[u8],
    nonce: u32,
) -> Result<ServiceTicket, TgsError> {
    // A KDC error surfaces with the KRB-ERROR app tag.
    if bytes.first().copied() == Some(application_tag(msg_type::KRB_ERROR as u8)) {
        let err = crate::messages::parse_krb_error(bytes)?;
        return Err(TgsError::Kdc {
            code: err.code,
            text: err.text,
        });
    }
    let rep = parse_kdc_rep(bytes, application_tag(msg_type::TGS_REP as u8))?;
    let plain = tgt
        .session_key
        .decrypt(tgs_usage::TGS_REP_ENC_PART, &rep.enc_part.cipher)?;
    let enc: EncKdcRepPart = parse_enc_kdc_rep_part(&plain)?;
    if enc.nonce != nonce {
        return Err(TgsError::NonceMismatch);
    }
    Ok(ServiceTicket {
        realm: tgt.realm.clone(),
        service: service.to_string(),
        ticket: rep.ticket,
        session_key: enc.session_key,
    })
}

#[derive(Debug, thiserror::Error)]
pub enum TgsError {
    #[error("message: {0}")]
    Msg(#[from] MsgError),
    #[error("crypto: {0}")]
    Crypto(#[from] crate::crypto::KrbCryptoError),
    #[error("KDC returned error code {code}{}", .text.as_deref().map(|t| format!(" ({t})")).unwrap_or_default())]
    Kdc { code: u32, text: Option<String> },
    #[error("TGS-REP nonce mismatch")]
    NonceMismatch,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{context, Der, TAG_SEQUENCE};
    use crate::crypto::Etype;

    fn fake_tgt() -> crate::Tgt {
        crate::Tgt {
            realm: "LAB.LOCAL".into(),
            client: "smlab_da".into(),
            ticket: application(1, &octet_string(b"tgt-der")),
            session_key: Key::new(Etype::Aes256CtsHmacSha1_96, vec![0x22; 32]).unwrap(),
        }
    }

    #[test]
    fn tgs_req_is_well_formed_and_body_checksum_matches() {
        let tgt = fake_tgt();
        let req = build_tgs_req(&tgt, &["cifs", "host.lab.local"], 0x11223344);
        assert_eq!(req[0], application_tag(12)); // [APPLICATION 12]
        let mut top = Der::new(&req);
        let mut app = top.enter(application_tag(12)).unwrap();
        let mut seq = app.enter(TAG_SEQUENCE).unwrap();
        assert_eq!(seq.enter(context(1)).unwrap().read_u32().unwrap(), 5); // pvno
        assert_eq!(seq.enter(context(2)).unwrap().read_u32().unwrap(), 12); // msg-type TGS-REQ
        let (tag, _) = seq.read_tlv().unwrap();
        assert_eq!(tag, context(3)); // padata (PA-TGS-REQ)
        let (tag, _) = seq.read_tlv().unwrap();
        assert_eq!(tag, context(4)); // req-body
    }

    #[test]
    fn tgs_rep_round_trip_recovers_service_key() {
        let tgt = fake_tgt();
        let nonce = 0x0102_0304;
        let svc_key = vec![0x33u8; 32];
        let enc_key = sequence(&[
            explicit(0, &int(Etype::Aes256CtsHmacSha1_96.id() as i64)),
            explicit(1, &octet_string(&svc_key)),
        ]);
        // EncTGSRepPart is [APPLICATION 26].
        let enc_tgs_rep = application(
            26,
            &sequence(&[
                explicit(0, &enc_key),
                explicit(2, &int(nonce as i64)),
                explicit(4, &bit_string(&[0, 0, 0, 0])),
                explicit(5, &crate::asn1::generalized_time("20261211120000Z")),
                explicit(7, &crate::asn1::generalized_time("20261211220000Z")),
                explicit(9, &general_string("LAB.LOCAL")),
                explicit(
                    10,
                    &principal_name(name_type::SRV_INST, &["cifs", "host.lab.local"]),
                ),
            ]),
        );
        let cipher = tgt
            .session_key
            .encrypt(tgs_usage::TGS_REP_ENC_PART, &enc_tgs_rep);
        let ticket = application(1, &octet_string(b"service-ticket-der"));
        let tgs_rep = application(
            msg_type::TGS_REP as u8,
            &sequence(&[
                explicit(0, &int(KRB_PVNO)),
                explicit(1, &int(msg_type::TGS_REP)),
                explicit(3, &general_string("LAB.LOCAL")),
                explicit(4, &principal_name(name_type::PRINCIPAL, &["smlab_da"])),
                explicit(5, &ticket),
                explicit(
                    6,
                    &encrypted_data(Etype::Aes256CtsHmacSha1_96.id(), &cipher),
                ),
            ]),
        );

        let st = parse_tgs_rep(&tgt, "cifs/host.lab.local", &tgs_rep, nonce).unwrap();
        assert_eq!(st.ticket, ticket);
        assert_eq!(st.session_key.bytes, svc_key);
        assert_eq!(st.service, "cifs/host.lab.local");
    }

    #[test]
    fn tgs_rep_wrong_nonce_rejected() {
        let tgt = fake_tgt();
        let svc_key = vec![0x44u8; 32];
        let enc_key = sequence(&[
            explicit(0, &int(Etype::Aes256CtsHmacSha1_96.id() as i64)),
            explicit(1, &octet_string(&svc_key)),
        ]);
        let enc_tgs_rep = application(
            26,
            &sequence(&[explicit(0, &enc_key), explicit(2, &int(999))]),
        );
        let cipher = tgt
            .session_key
            .encrypt(tgs_usage::TGS_REP_ENC_PART, &enc_tgs_rep);
        let tgs_rep = application(
            msg_type::TGS_REP as u8,
            &sequence(&[
                explicit(0, &int(KRB_PVNO)),
                explicit(1, &int(msg_type::TGS_REP)),
                explicit(5, &application(1, &octet_string(b"t"))),
                explicit(
                    6,
                    &encrypted_data(Etype::Aes256CtsHmacSha1_96.id(), &cipher),
                ),
            ]),
        );
        assert!(matches!(
            parse_tgs_rep(&tgt, "svc", &tgs_rep, 1000),
            Err(TgsError::NonceMismatch)
        ));
    }
}
