//! Minimal LDAP (RFC 4511) wire codec: only the messages the GSS-SPNEGO discovery path needs.
//!
//! The `ldap3` crate drives plaintext/LDAPS binds today, but its only C-free SASL entry point
//! (`sasl_external_bind`) cannot negotiate a GSS sign/seal security layer, and its GSSAPI path
//! pulls `cross-krb5` (C libraries). To do a GSS-SPNEGO bind that signs LDAP traffic over 389 with
//! our pure-Rust Kerberos stack, we encode/parse the handful of LDAP PDUs ourselves and reuse
//! [`sm_krb::asn1`] for the BER/DER primitives. LDAP uses IMPLICIT tagging, so a protocol-op
//! APPLICATION tag replaces the universal SEQUENCE tag and most fields are context-tagged directly.
//!
//! This layer is pure encode/decode with no network; the transport, the SASL handshake and the
//! RFC 4121 per-message wrap/unwrap build on top of it in later steps.

use sm_krb::asn1::{
    application, application_tag, context, int, octet_string, sequence, tlv, Der, TAG_INTEGER,
    TAG_SEQUENCE,
};

/// Universal SET tag (constructed): attribute value lists in a search result entry.
const TAG_SET: u8 = 0x31;
/// ENUMERATED tag (same content rules as INTEGER).
const TAG_ENUMERATED: u8 = 0x0a;
/// BOOLEAN tag.
const TAG_BOOLEAN: u8 = 0x01;

/// LDAP protocol-op APPLICATION tags (constructed; e.g. bindRequest [APPLICATION 0] = 0x60).
pub const OP_BIND_REQUEST: u8 = application_tag(0);
pub const OP_BIND_RESPONSE: u8 = application_tag(1);
pub const OP_SEARCH_REQUEST: u8 = application_tag(3);
pub const OP_SEARCH_RESULT_ENTRY: u8 = application_tag(4);
pub const OP_SEARCH_RESULT_DONE: u8 = application_tag(5);

/// Search scope values (RFC 4511 4.5.1.2).
pub mod scope {
    pub const BASE_OBJECT: u8 = 0;
    pub const SINGLE_LEVEL: u8 = 1;
    pub const WHOLE_SUBTREE: u8 = 2;
}

/// A primitive context-class tag [n] (class 0b10, primitive): e.g. filter present [7] = 0x87.
const fn ctx_prim(n: u8) -> u8 {
    0x80 | n
}

/// ENUMERATED v, reusing the INTEGER content encoding (identical rules) then retagging.
fn enumerated(v: i64) -> Vec<u8> {
    let mut e = int(v);
    e[0] = TAG_ENUMERATED;
    e
}

/// BOOLEAN (DER canonical: 0xff for true, 0x00 for false).
fn boolean(b: bool) -> Vec<u8> {
    tlv(TAG_BOOLEAN, &[if b { 0xff } else { 0x00 }])
}

// ---- encoders -------------------------------------------------------------------------------

/// Wrap a protocol-op in an LDAPMessage SEQUENCE { messageID INTEGER, protocolOp } (controls omitted).
pub fn ldap_message(message_id: i64, protocol_op: &[u8]) -> Vec<u8> {
    sequence(&[int(message_id), protocol_op.to_vec()])
}

/// bindRequest [APPLICATION 0] SEQUENCE { version INTEGER (3), name LDAPDN,
/// authentication CHOICE { sasl [3] SEQUENCE { mechanism LDAPString, credentials OCTET STRING OPTIONAL } } }.
/// The bind DN is empty for a SASL bind.
pub fn bind_request_sasl(mechanism: &str, credentials: Option<&[u8]>) -> Vec<u8> {
    let mut sasl = octet_string(mechanism.as_bytes());
    if let Some(c) = credentials {
        sasl.extend_from_slice(&octet_string(c));
    }
    // authentication CHOICE sasl [3] (IMPLICIT SEQUENCE, so a constructed context tag).
    let auth = tlv(context(3), &sasl);
    let mut fields = int(3);
    fields.extend_from_slice(&octet_string(b""));
    fields.extend_from_slice(&auth);
    application(0, &fields)
}

/// bindRequest [APPLICATION 0] SEQUENCE { version INTEGER (3), name LDAPDN, simple [0] OCTET STRING }:
/// a classic simple bind (used for anonymous rootDSE reads and plaintext testing).
pub fn bind_request_simple(dn: &str, password: &str) -> Vec<u8> {
    let mut fields = int(3);
    fields.extend_from_slice(&octet_string(dn.as_bytes()));
    fields.extend_from_slice(&tlv(ctx_prim(0), password.as_bytes()));
    application(0, &fields)
}

/// searchRequest [APPLICATION 3] SEQUENCE { baseObject LDAPDN, scope ENUMERATED,
/// derefAliases ENUMERATED (neverDerefAliases), sizeLimit INTEGER, timeLimit INTEGER,
/// typesOnly BOOLEAN (false), filter Filter, attributes SEQUENCE OF LDAPString }.
pub fn search_request(
    base: &str,
    scope: u8,
    size_limit: i64,
    filter: &[u8],
    attrs: &[&str],
) -> Vec<u8> {
    let attr_items: Vec<Vec<u8>> = attrs.iter().map(|a| octet_string(a.as_bytes())).collect();
    let mut f = octet_string(base.as_bytes());
    f.extend_from_slice(&enumerated(scope as i64));
    f.extend_from_slice(&enumerated(0)); // derefAliases: neverDerefAliases
    f.extend_from_slice(&int(size_limit));
    f.extend_from_slice(&int(0)); // timeLimit: no limit
    f.extend_from_slice(&boolean(false)); // typesOnly
    f.extend_from_slice(filter);
    f.extend_from_slice(&sequence(&attr_items));
    application(3, &f)
}

/// unbindRequest [APPLICATION 2] NULL (primitive): empty content.
pub fn unbind_request() -> Vec<u8> {
    tlv(0x40 | 2, &[])
}

// ---- filters (RFC 4511 4.5.1.7) -------------------------------------------------------------

/// present [7] AttributeDescription (primitive): (attr=*).
pub fn filter_present(attr: &str) -> Vec<u8> {
    tlv(ctx_prim(7), attr.as_bytes())
}

/// equalityMatch [3] SEQUENCE { attributeDesc, assertionValue }: (attr=value).
pub fn filter_equality(attr: &str, value: &[u8]) -> Vec<u8> {
    let mut inner = octet_string(attr.as_bytes());
    inner.extend_from_slice(&octet_string(value));
    tlv(context(3), &inner)
}

/// and [0] SET OF Filter.
pub fn filter_and(filters: &[Vec<u8>]) -> Vec<u8> {
    let mut inner = Vec::new();
    for f in filters {
        inner.extend_from_slice(f);
    }
    tlv(context(0), &inner)
}

/// or [1] SET OF Filter.
pub fn filter_or(filters: &[Vec<u8>]) -> Vec<u8> {
    let mut inner = Vec::new();
    for f in filters {
        inner.extend_from_slice(f);
    }
    tlv(context(1), &inner)
}

/// not [2] Filter.
pub fn filter_not(inner: &[u8]) -> Vec<u8> {
    tlv(context(2), inner)
}

/// extensibleMatch [9] SEQUENCE { matchingRule [1] OPTIONAL, type [2] OPTIONAL, matchValue [3],
/// dnAttributes [4] BOOLEAN DEFAULT FALSE } - the form AD uses for the bit-AND rule, e.g.
/// (userAccountControl:1.2.840.113556.1.4.803:=524288).
pub fn filter_extensible(
    matching_rule: Option<&str>,
    attr_type: Option<&str>,
    value: &[u8],
) -> Vec<u8> {
    let mut inner = Vec::new();
    if let Some(mr) = matching_rule {
        inner.extend_from_slice(&tlv(ctx_prim(1), mr.as_bytes()));
    }
    if let Some(t) = attr_type {
        inner.extend_from_slice(&tlv(ctx_prim(2), t.as_bytes()));
    }
    inner.extend_from_slice(&tlv(ctx_prim(3), value));
    tlv(context(9), &inner)
}

/// A backend-independent LDAP filter, built once per query then rendered either to a BER TLV (for
/// the pure-Rust LdapTcp search) or to an RFC 4515 string (for the ldap3 path), so a query is
/// written once and cannot drift between the two encodings.
#[derive(Clone, Debug)]
pub enum Filter {
    /// (attr=value)
    Equality(String, Vec<u8>),
    /// (attr=*)
    Present(String),
    /// (&(..)(..))
    And(Vec<Filter>),
    /// (|(..)(..))
    Or(Vec<Filter>),
    /// (!(..))
    Not(Box<Filter>),
    /// (attr:1.2.840.113556.1.4.803:=bits), the LDAP_MATCHING_RULE_BIT_AND bitwise match on UAC etc.
    BitAnd(String, u32),
}

impl Filter {
    pub fn eq(attr: &str, value: impl AsRef<[u8]>) -> Filter {
        Filter::Equality(attr.to_string(), value.as_ref().to_vec())
    }
    pub fn present(attr: &str) -> Filter {
        Filter::Present(attr.to_string())
    }
    pub fn and(parts: Vec<Filter>) -> Filter {
        Filter::And(parts)
    }
    pub fn or(parts: Vec<Filter>) -> Filter {
        Filter::Or(parts)
    }
    pub fn negate(inner: Filter) -> Filter {
        Filter::Not(Box::new(inner))
    }
    pub fn bit_and(attr: &str, bits: u32) -> Filter {
        Filter::BitAnd(attr.to_string(), bits)
    }

    /// Encode to a BER TLV accepted by LdapTcp::search.
    pub fn to_ber(&self) -> Vec<u8> {
        match self {
            Filter::Equality(a, v) => filter_equality(a, v),
            Filter::Present(a) => filter_present(a),
            Filter::And(parts) => filter_and(&parts.iter().map(Filter::to_ber).collect::<Vec<_>>()),
            Filter::Or(parts) => filter_or(&parts.iter().map(Filter::to_ber).collect::<Vec<_>>()),
            Filter::Not(inner) => filter_not(&inner.to_ber()),
            Filter::BitAnd(a, bits) => filter_extensible(
                Some("1.2.840.113556.1.4.803"),
                Some(a),
                bits.to_string().as_bytes(),
            ),
        }
    }

    /// Render to an RFC 4515 filter string for ldap3.
    pub fn to_ldap3_string(&self) -> String {
        match self {
            Filter::Equality(a, v) => format!("({}={})", a, escape_assertion(v)),
            Filter::Present(a) => format!("({a}=*)"),
            Filter::And(parts) => format!(
                "(&{})",
                parts
                    .iter()
                    .map(Filter::to_ldap3_string)
                    .collect::<String>()
            ),
            Filter::Or(parts) => format!(
                "(|{})",
                parts
                    .iter()
                    .map(Filter::to_ldap3_string)
                    .collect::<String>()
            ),
            Filter::Not(inner) => format!("(!{})", inner.to_ldap3_string()),
            Filter::BitAnd(a, bits) => format!("({a}:1.2.840.113556.1.4.803:={bits})"),
        }
    }
}

/// RFC 4515 section 3 escaping of an assertion value (also hex-escapes non-printable bytes).
fn escape_assertion(v: &[u8]) -> String {
    let mut s = String::with_capacity(v.len());
    for &b in v {
        match b {
            b'*' | b'(' | b')' | b'\\' | 0 => s.push_str(&format!("\\{b:02x}")),
            0x20..=0x7e => s.push(b as char),
            _ => s.push_str(&format!("\\{b:02x}")),
        }
    }
    s
}

#[cfg(test)]
mod filter_tests {
    use super::*;

    #[test]
    fn to_ber_matches_primitive_builders() {
        assert_eq!(
            Filter::eq("cn", "bob").to_ber(),
            filter_equality("cn", b"bob")
        );
        assert_eq!(Filter::present("cn").to_ber(), filter_present("cn"));
        let and = Filter::and(vec![Filter::present("a"), Filter::eq("b", "c")]);
        assert_eq!(
            and.to_ber(),
            filter_and(&[filter_present("a"), filter_equality("b", b"c")])
        );
        assert_eq!(
            Filter::negate(Filter::present("x")).to_ber(),
            filter_not(&filter_present("x"))
        );
        assert_eq!(
            Filter::bit_and("userAccountControl", 2).to_ber(),
            filter_extensible(
                Some("1.2.840.113556.1.4.803"),
                Some("userAccountControl"),
                b"2"
            )
        );
    }

    #[test]
    fn to_ldap3_string_renders_rfc4515() {
        assert_eq!(Filter::eq("cn", "bob").to_ldap3_string(), "(cn=bob)");
        assert_eq!(Filter::present("cn").to_ldap3_string(), "(cn=*)");
        assert_eq!(
            Filter::and(vec![
                Filter::eq("a", "1"),
                Filter::negate(Filter::eq("b", "2"))
            ])
            .to_ldap3_string(),
            "(&(a=1)(!(b=2)))"
        );
        assert_eq!(
            Filter::bit_and("userAccountControl", 0x40_0000).to_ldap3_string(),
            "(userAccountControl:1.2.840.113556.1.4.803:=4194304)"
        );
    }

    #[test]
    fn escape_assertion_escapes_special_bytes() {
        assert_eq!(
            Filter::eq("cn", "a*b(c)").to_ldap3_string(),
            "(cn=a\\2ab\\28c\\29)"
        );
    }
}

// ---- parsers --------------------------------------------------------------------------------

/// A parsed LDAPMessage: the message id and its protocol-op (APPLICATION tag + content slice).
#[derive(Debug)]
pub struct ResponseMessage<'a> {
    pub message_id: u32,
    pub op_tag: u8,
    pub content: &'a [u8],
}

/// Parse one LDAPMessage from the start of bytes (the caller handles stream framing).
pub fn parse_message(bytes: &[u8]) -> anyhow::Result<ResponseMessage<'_>> {
    let mut top = Der::new(bytes);
    let mut seq = top.enter(TAG_SEQUENCE)?;
    let message_id = seq.read_u32()?;
    let (op_tag, content) = seq.read_tlv()?;
    Ok(ResponseMessage {
        message_id,
        op_tag,
        content,
    })
}

/// Read an ENUMERATED/INTEGER as a u32 (result codes, scopes - all small and non-negative).
fn int_like(tag: u8, content: &[u8]) -> anyhow::Result<u32> {
    if tag != TAG_ENUMERATED && tag != TAG_INTEGER {
        anyhow::bail!("expected ENUMERATED/INTEGER, got tag {tag:#x}");
    }
    let mut v: u32 = 0;
    for &b in content {
        v = (v << 8) | b as u32;
    }
    Ok(v)
}

/// A parsed bindResponse: the result code (0 = success, 14 = saslBindInProgress) and any
/// serverSaslCreds [7] (the server's SASL token for the next leg).
#[derive(Debug, Default)]
pub struct BindResponse {
    pub result_code: u32,
    pub diagnostic: String,
    pub sasl_creds: Option<Vec<u8>>,
}

/// Parse a bindResponse protocol-op content (the [APPLICATION 1] tag already stripped).
pub fn parse_bind_response(content: &[u8]) -> anyhow::Result<BindResponse> {
    let mut d = Der::new(content);
    let (t, v) = d.read_tlv()?;
    let result_code = int_like(t, v)?;
    let _matched_dn = d.read_octet_string()?;
    let diagnostic = String::from_utf8_lossy(d.read_octet_string()?).into_owned();
    let mut out = BindResponse {
        result_code,
        diagnostic,
        sasl_creds: None,
    };
    while !d.at_end() {
        let (tag, val) = d.read_tlv()?;
        if tag == ctx_prim(7) {
            out.sasl_creds = Some(val.to_vec());
        }
    }
    Ok(out)
}

/// A parsed searchResultEntry: the DN and its attributes (each a name plus raw values).
#[derive(Debug)]
pub struct SearchEntry {
    pub object_name: String,
    pub attributes: Vec<(String, Vec<Vec<u8>>)>,
}

impl SearchEntry {
    /// All string values of name (UTF-8 lossy), or empty if absent.
    pub fn values(&self, name: &str) -> Vec<String> {
        self.attributes
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, vals)| {
                vals.iter()
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The first string value of name, if any.
    pub fn first(&self, name: &str) -> Option<String> {
        self.values(name).into_iter().next()
    }

    /// The first raw (binary) value of name, if any (for security descriptors etc.).
    pub fn first_raw(&self, name: &str) -> Option<&[u8]> {
        self.attributes
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .and_then(|(_, vals)| vals.first())
            .map(|v| v.as_slice())
    }
}

/// Parse a searchResultEntry protocol-op content (the [APPLICATION 4] tag already stripped).
pub fn parse_search_entry(content: &[u8]) -> anyhow::Result<SearchEntry> {
    let mut d = Der::new(content);
    let object_name = String::from_utf8_lossy(d.read_octet_string()?).into_owned();
    let mut attrs = d.enter(TAG_SEQUENCE)?;
    let mut attributes = Vec::new();
    while !attrs.at_end() {
        let mut pa = attrs.enter(TAG_SEQUENCE)?;
        let name = String::from_utf8_lossy(pa.read_octet_string()?).into_owned();
        let mut set = pa.enter(TAG_SET)?;
        let mut vals = Vec::new();
        while !set.at_end() {
            vals.push(set.read_octet_string()?.to_vec());
        }
        attributes.push((name, vals));
    }
    Ok(SearchEntry {
        object_name,
        attributes,
    })
}

/// Parse the leading resultCode of a response that begins with one (e.g. searchResultDone).
pub fn parse_result_code(content: &[u8]) -> anyhow::Result<u32> {
    let mut d = Der::new(content);
    let (t, v) = d.read_tlv()?;
    int_like(t, v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitives_encode_canonically() {
        assert_eq!(enumerated(2), vec![0x0a, 0x01, 0x02]);
        assert_eq!(enumerated(0), vec![0x0a, 0x01, 0x00]);
        assert_eq!(boolean(false), vec![0x01, 0x01, 0x00]);
        assert_eq!(boolean(true), vec![0x01, 0x01, 0xff]);
    }

    #[test]
    fn filters_use_the_right_tags() {
        assert_eq!(filter_present("objectClass")[0], 0x87);
        assert_eq!(filter_equality("cn", b"bob")[0], context(3));
        assert_eq!(
            filter_extensible(
                Some("1.2.840.113556.1.4.803"),
                Some("userAccountControl"),
                b"524288"
            )[0],
            context(9)
        );
        assert_eq!(filter_and(&[filter_present("a")])[0], context(0));
        assert_eq!(filter_or(&[filter_present("a")])[0], context(1));
    }

    #[test]
    fn bind_request_sasl_round_trips_through_parse_message() {
        let token = b"spnego-ap-req-bytes";
        let req = ldap_message(1, &bind_request_sasl("GSS-SPNEGO", Some(token)));
        let msg = parse_message(&req).unwrap();
        assert_eq!(msg.message_id, 1);
        assert_eq!(msg.op_tag, OP_BIND_REQUEST);
        let mut d = Der::new(msg.content);
        assert_eq!(d.read_u32().unwrap(), 3);
        assert_eq!(d.read_octet_string().unwrap(), b"");
        let mut sasl = d.enter(context(3)).unwrap();
        assert_eq!(sasl.read_octet_string().unwrap(), b"GSS-SPNEGO");
        assert_eq!(sasl.read_octet_string().unwrap(), token);
    }

    #[test]
    fn search_request_round_trips_tag_and_base() {
        let filter = filter_and(&[
            filter_equality("objectCategory", b"computer"),
            filter_present("dNSHostName"),
        ]);
        let req = ldap_message(
            2,
            &search_request(
                "DC=lab,DC=local",
                scope::WHOLE_SUBTREE,
                0,
                &filter,
                &["cn", "operatingSystem"],
            ),
        );
        let msg = parse_message(&req).unwrap();
        assert_eq!(msg.message_id, 2);
        assert_eq!(msg.op_tag, OP_SEARCH_REQUEST);
        let mut d = Der::new(msg.content);
        assert_eq!(d.read_octet_string().unwrap(), b"DC=lab,DC=local");
        let (st, sv) = d.read_tlv().unwrap();
        assert_eq!(st, TAG_ENUMERATED);
        assert_eq!(sv, &[0x02]);
    }

    #[test]
    fn parse_bind_response_reads_code_and_sasl_creds() {
        let server_token = b"server-sasl-token";
        let mut fields = enumerated(14);
        fields.extend_from_slice(&octet_string(b""));
        fields.extend_from_slice(&octet_string(b""));
        fields.extend_from_slice(&tlv(ctx_prim(7), server_token));
        let msg_bytes = ldap_message(1, &application(1, &fields));
        let msg = parse_message(&msg_bytes).unwrap();
        assert_eq!(msg.op_tag, OP_BIND_RESPONSE);
        let br = parse_bind_response(msg.content).unwrap();
        assert_eq!(br.result_code, 14);
        assert_eq!(br.sasl_creds.as_deref(), Some(server_token.as_slice()));
    }

    #[test]
    fn parse_search_entry_reads_dn_and_attributes() {
        let attr1 = sequence(&[octet_string(b"cn"), tlv(TAG_SET, &octet_string(b"WS01"))]);
        let two_vals = {
            let mut s = octet_string(b"a");
            s.extend_from_slice(&octet_string(b"b"));
            tlv(TAG_SET, &s)
        };
        let attr2 = sequence(&[octet_string(b"servicePrincipalName"), two_vals]);
        let mut fields = octet_string(b"CN=WS01,DC=lab,DC=local");
        fields.extend_from_slice(&sequence(&[attr1, attr2]));
        let msg_bytes = ldap_message(2, &application(4, &fields));
        let msg = parse_message(&msg_bytes).unwrap();
        assert_eq!(msg.op_tag, OP_SEARCH_RESULT_ENTRY);
        let e = parse_search_entry(msg.content).unwrap();
        assert_eq!(e.object_name, "CN=WS01,DC=lab,DC=local");
        assert_eq!(e.first("cn").as_deref(), Some("WS01"));
        assert_eq!(
            e.values("servicePrincipalName"),
            vec!["a".to_string(), "b".to_string()]
        );
        assert_eq!(e.first("missing"), None);
    }

    #[test]
    fn parse_result_code_reads_leading_enum() {
        let done = application(5, &{
            let mut f = enumerated(0);
            f.extend_from_slice(&octet_string(b""));
            f.extend_from_slice(&octet_string(b""));
            f
        });
        let bytes = ldap_message(3, &done);
        let msg = parse_message(&bytes).unwrap();
        assert_eq!(msg.op_tag, OP_SEARCH_RESULT_DONE);
        assert_eq!(parse_result_code(msg.content).unwrap(), 0);
    }
}
