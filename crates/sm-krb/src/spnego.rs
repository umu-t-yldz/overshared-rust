//! SPNEGO (RFC 4178) + GSS-API (RFC 4121/1964) framing of a Kerberos AP-REQ, for the SMB
//! SESSION_SETUP security buffer — and a parser for the server's `NegTokenResp` reply.
//!
//! Produces the `NegTokenInit` blob a client puts in the first SESSION_SETUP: a GSS-API
//! `InitialContextToken` carrying the SPNEGO OID and, as its mechToken, the Kerberos GSS wrapper
//! (`0x60` ‖ krb5 OID ‖ `01 00` AP-REQ token-id ‖ the AP-REQ DER). The AP-REQ's Authenticator uses
//! the GSS channel-binding/flags checksum (cksumtype `0x8003`, RFC 4121 §4.1.1) and is encrypted
//! with the service session key under key-usage 11.

use crate::asn1::{
    application, bit_string, context, explicit, general_string, int, octet_string, sequence, Der,
    TAG_SEQUENCE,
};
use crate::crypto::Key;
use crate::messages::{name_type, principal_name, MsgError, KRB_PVNO};
use crate::tgs::ServiceTicket;
use crate::time::now_kerberos_time;
use crate::Tgt;

/// SPNEGO mechanism OID 1.3.6.1.5.5.2.
const SPNEGO_OID: [u64; 7] = [1, 3, 6, 1, 5, 5, 2];
/// Kerberos v5 GSS-API mechanism OID 1.2.840.113554.1.2.2.
const KRB5_OID: [u64; 7] = [1, 2, 840, 113554, 1, 2, 2];
/// GSS checksum type for the AP-REQ Authenticator channel-binding/flags structure (RFC 4121).
const GSS_CKSUM_TYPE: i64 = 0x8003;
/// AP-REQ Authenticator in the AP exchange is encrypted under this key usage.
const AP_REQ_AUTHENTICATOR: u32 = 11;
/// AP-options: empty. We deliberately do NOT set MUTUAL-REQUIRED — with it, Windows returns an
/// AP-REP carrying an *acceptor subkey* that becomes the GSS/SMB session key, which we'd then have
/// to decrypt from the response. Empty ap-options makes the server use the ticket session key
/// directly as the SMB2 session key (what impacket does), so signing matches without the AP-REP.
const AP_OPTIONS_NONE: [u8; 4] = [0, 0, 0, 0];

/// GSS context flags (RFC 2744). SMB requests mutual auth + replay/sequence + integrity/conf.
pub mod gss_flag {
    pub const DELEG: u32 = 0x01;
    pub const MUTUAL: u32 = 0x02;
    pub const REPLAY: u32 = 0x04;
    pub const SEQUENCE: u32 = 0x08;
    pub const CONF: u32 = 0x10;
    pub const INTEG: u32 = 0x20;
    /// The default SMB set: replay + sequence + conf + integ (0x3C) — deliberately WITHOUT
    /// `MUTUAL`. The GSS mutual flag (like ap-options MUTUAL-REQUIRED) makes Windows run a two-leg
    /// exchange and derive the session key from an acceptor subkey; omitting it keeps the exchange
    /// one-shot with the ticket session key as the SMB2 session key.
    pub const SMB_DEFAULT: u32 = REPLAY | SEQUENCE | CONF | INTEG;
}

/// The RFC 4121 §4.1.1 GSS checksum value: Lgth(4, LE)=16 ‖ channel-binding(16 zero bytes) ‖
/// flags(4, LE). No delegation ⇒ no Dlgth/Deleg trailer.
fn gss_checksum_value(flags: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(24);
    v.extend_from_slice(&16u32.to_le_bytes()); // Bnd length
    v.extend_from_slice(&[0u8; 16]); // channel bindings (none)
    v.extend_from_slice(&flags.to_le_bytes());
    v
}

/// `Checksum ::= SEQUENCE { cksumtype [0] Int32, checksum [1] OCTET STRING }`.
fn checksum(cksumtype: i64, bytes: &[u8]) -> Vec<u8> {
    sequence(&[
        explicit(0, &int(cksumtype)),
        explicit(1, &octet_string(bytes)),
    ])
}

/// Build the AP-REQ Authenticator (`[APPLICATION 2]`) carrying the GSS checksum.
fn build_authenticator(realm: &str, client: &str, flags: u32) -> Vec<u8> {
    let cksum = checksum(GSS_CKSUM_TYPE, &gss_checksum_value(flags));
    application(
        2,
        &sequence(&[
            explicit(0, &int(KRB_PVNO)),
            explicit(1, &general_string(realm)),
            explicit(2, &principal_name(name_type::PRINCIPAL, &[client])),
            explicit(3, &cksum),
            explicit(4, &int(0)), // cusec
            explicit(5, &crate::asn1::generalized_time(&now_kerberos_time())),
        ]),
    )
}

/// `AP-REQ ::= [APPLICATION 14] SEQUENCE { pvno, msg-type, ap-options, ticket, authenticator }`.
fn build_ap_req(ticket_der: &[u8], enc_authenticator: &[u8], etype: i32) -> Vec<u8> {
    application(
        14,
        &sequence(&[
            explicit(0, &int(KRB_PVNO)),
            explicit(1, &int(14)),
            explicit(2, &bit_string(&AP_OPTIONS_NONE)),
            explicit(3, ticket_der),
            explicit(
                4,
                &crate::messages::encrypted_data(etype, enc_authenticator),
            ),
        ]),
    )
}

/// The raw Kerberos GSS token: `0x60 ‖ krb5 OID ‖ 01 00 ‖ AP-REQ DER` (RFC 1964 §1.1).
fn gss_krb5_token(ap_req: &[u8]) -> Vec<u8> {
    let mut inner = crate::asn1::oid(&KRB5_OID);
    inner.extend_from_slice(&[0x01, 0x00]); // TOK_ID for an AP-REQ
    inner.extend_from_slice(ap_req);
    application(0, &inner)
}

/// Build the SPNEGO `NegTokenInit` for the SMB SESSION_SETUP security buffer, authenticating as the
/// holder of `ticket`. Returns the token bytes; the caller derives the SMB session key from
/// [`ServiceTicket::session_key`] (see [`smb_session_key`]).
pub fn build_spnego_ap_req(tgt: &Tgt, ticket: &ServiceTicket, flags: u32) -> Vec<u8> {
    let authenticator = build_authenticator(&tgt.realm, &tgt.client, flags);
    let enc_auth = ticket
        .session_key
        .encrypt(AP_REQ_AUTHENTICATOR, &authenticator);
    let ap_req = build_ap_req(&ticket.ticket, &enc_auth, ticket.session_key.etype.id());
    let mech_token = gss_krb5_token(&ap_req);

    let neg_token_init = explicit(
        0,
        &sequence(&[
            explicit(0, &sequence(&[crate::asn1::oid(&KRB5_OID)])), // mechTypes
            explicit(2, &octet_string(&mech_token)),                // mechToken
        ]),
    );
    let mut inner = crate::asn1::oid(&SPNEGO_OID);
    inner.extend_from_slice(&neg_token_init);
    application(0, &inner)
}

/// The SMB2 session key derived from a Kerberos service session key: the first 16 bytes (MS-SMB2
/// truncates the GSS key to 128 bits for the signing/encryption KDFs), zero-padded if shorter.
pub fn smb_session_key(service_key: &Key) -> [u8; 16] {
    let mut out = [0u8; 16];
    let n = service_key.bytes.len().min(16);
    out[..n].copy_from_slice(&service_key.bytes[..n]);
    out
}

/// A parsed SPNEGO `NegTokenResp` (the server's SESSION_SETUP reply).
#[derive(Debug, Default)]
pub struct NegTokenResp {
    /// 0 = accept-completed, 1 = accept-incomplete, 2 = reject.
    pub neg_state: Option<u32>,
    /// The response token (an AP-REP for mutual auth), if present.
    pub response_token: Option<Vec<u8>>,
}

/// Parse a server `NegTokenResp` (`negTokenResp [1]` CHOICE, so the blob starts with `0xA1`).
pub fn parse_neg_token_resp(bytes: &[u8]) -> Result<NegTokenResp, MsgError> {
    let mut top = Der::new(bytes);
    let mut choice = top.enter(context(1))?; // negTokenResp [1]
    let mut seq = choice.enter(TAG_SEQUENCE)?;
    let mut out = NegTokenResp::default();
    while !seq.at_end() {
        let (tag, c) = seq.read_tlv()?;
        if tag == context(0) {
            // negState [0] ENUMERATED (tag 0x0A inside)
            let mut inner = Der::new(c);
            let (t, v) = inner.read_tlv()?;
            if t == 0x0A && !v.is_empty() {
                out.neg_state = Some(v[v.len() - 1] as u32);
            }
        } else if tag == context(2) {
            out.response_token = Some(Der::new(c).read_octet_string()?.to_vec());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{application_tag, tlv};
    use crate::crypto::Etype;

    fn fixtures() -> (Tgt, ServiceTicket) {
        let tgt = Tgt {
            realm: "LAB.LOCAL".into(),
            client: "smlab_da".into(),
            ticket: application(1, &octet_string(b"tgt")),
            session_key: Key::new(Etype::Aes256CtsHmacSha1_96, vec![0x22; 32]).unwrap(),
        };
        let st = ServiceTicket {
            realm: "LAB.LOCAL".into(),
            service: "cifs/host.lab.local".into(),
            ticket: application(1, &octet_string(b"service-ticket")),
            session_key: Key::new(Etype::Aes256CtsHmacSha1_96, vec![0x33; 32]).unwrap(),
        };
        (tgt, st)
    }

    #[test]
    fn gss_checksum_layout() {
        let v = gss_checksum_value(gss_flag::SMB_DEFAULT);
        assert_eq!(v.len(), 24);
        assert_eq!(&v[0..4], &[0x10, 0, 0, 0]); // Bnd length 16
        assert_eq!(&v[4..20], &[0u8; 16]); // channel bindings
        assert_eq!(&v[20..24], &0x3Cu32.to_le_bytes()); // flags (no MUTUAL)
    }

    #[test]
    fn smb_session_key_takes_first_16_bytes() {
        let k = Key::new(Etype::Aes256CtsHmacSha1_96, (0u8..32).collect()).unwrap();
        assert_eq!(
            smb_session_key(&k),
            core::array::from_fn::<u8, 16, _>(|i| i as u8)
        );
    }

    #[test]
    fn spnego_token_is_well_formed() {
        let (tgt, st) = fixtures();
        let token = build_spnego_ap_req(&tgt, &st, gss_flag::SMB_DEFAULT);
        // Outer GSSAPI InitialContextToken.
        assert_eq!(token[0], application_tag(0)); // 0x60
        let mut d = Der::new(&token);
        let mut inner = d.enter(application_tag(0)).unwrap();
        assert_eq!(inner.read_oid().unwrap(), SPNEGO_OID.to_vec());
        // negTokenInit [0] SEQUENCE { mechTypes [0], mechToken [2] }
        let mut nti = inner.enter(context(0)).unwrap();
        let mut seq = nti.enter(TAG_SEQUENCE).unwrap();
        let mut mechtypes = seq.enter(context(0)).unwrap();
        let mut mt_seq = mechtypes.enter(TAG_SEQUENCE).unwrap();
        assert_eq!(mt_seq.read_oid().unwrap(), KRB5_OID.to_vec()); // krb5 mech
        let mech_token = seq.expect(context(2)).unwrap();
        // mechToken is an OCTET STRING whose content is the krb5 GSS token (0x60 ‖ krb5 OID ‖ 01 00 …)
        let gss = Der::new(mech_token).read_octet_string().unwrap();
        assert_eq!(gss[0], application_tag(0));
        let mut g = Der::new(gss);
        let mut gi = g.enter(application_tag(0)).unwrap();
        assert_eq!(gi.read_oid().unwrap(), KRB5_OID.to_vec());
        // After the OID: the AP-REQ token-id 01 00, then the AP-REQ ([APPLICATION 14] = 0x6E).
        assert!(gss.windows(2).any(|w| w == [0x01, 0x00]));
        assert!(gss.contains(&application_tag(14)));
    }

    #[test]
    fn parse_server_neg_token_resp() {
        // Build a NegTokenResp [1] SEQUENCE { negState [0] ENUM(0), responseToken [2] OCTET STRING }
        let ap_rep = application(15, &octet_string(b"ap-rep")); // [APPLICATION 15] AP-REP
        let enum0 = tlv(0x0A, &[0x00]); // ENUMERATED accept-completed
        let resp = tlv(
            context(1),
            &sequence(&[explicit(0, &enum0), explicit(2, &octet_string(&ap_rep))]),
        );
        let parsed = parse_neg_token_resp(&resp).unwrap();
        assert_eq!(parsed.neg_state, Some(0));
        assert_eq!(parsed.response_token.as_deref(), Some(ap_rep.as_slice()));
    }
}
