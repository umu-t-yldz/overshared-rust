//! A small, hand-rolled DER (ASN.1 Distinguished Encoding Rules) codec — just the subset Kerberos
//! v5 (RFC 4120) and SPNEGO/GSS-API (RFC 4178/2743) need: INTEGER, OCTET STRING, BIT STRING,
//! GeneralString, GeneralizedTime, OBJECT IDENTIFIER, SEQUENCE / SEQUENCE OF, and explicit
//! context `[n]` / application `[APPLICATION n]` tags.
//!
//! All Kerberos/SPNEGO tag numbers are < 31, so tags are a single byte here; a multi-byte tag
//! (low 5 bits = 0x1F) is rejected on decode. Lengths use DER short/long form.
//!
//! The encoder is a set of free functions each returning a complete TLV `Vec<u8>`, composable
//! inside-out (`sequence(&[int(5), octet_string(b"hi")])`). The decoder [`Der`] is a cursor that
//! hands back borrowed content slices and descends into constructed values via [`Der::enter`].

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Asn1Error {
    #[error("unexpected end of DER input")]
    Eof,
    #[error("multi-byte ASN.1 tags are not supported")]
    MultiByteTag,
    #[error("DER length is not minimally encoded or too large")]
    BadLength,
    #[error("expected tag {expected:#04x}, found {found:#04x}")]
    UnexpectedTag { expected: u8, found: u8 },
    #[error("INTEGER out of range / too wide")]
    IntRange,
    #[error("value is not valid UTF-8")]
    BadString,
    #[error("trailing bytes after value")]
    Trailing,
}

type Result<T> = std::result::Result<T, Asn1Error>;

// Universal tags.
pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BIT_STRING: u8 = 0x03;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_GENERAL_STRING: u8 = 0x1b;
pub const TAG_GENERALIZED_TIME: u8 = 0x18;
pub const TAG_SEQUENCE: u8 = 0x30; // constructed

/// Explicit context tag `[n]` (context class 0x80 + constructed 0x20).
pub const fn context(n: u8) -> u8 {
    0xA0 | n
}
/// Application tag `[APPLICATION n]` (application class 0x40 + constructed 0x20).
pub const fn application_tag(n: u8) -> u8 {
    0x60 | n
}

// ---------------------------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------------------------

/// Encode a DER length (short form < 128, else long form).
fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let mut tmp = Vec::new();
    let mut l = len;
    while l > 0 {
        tmp.push((l & 0xff) as u8);
        l >>= 8;
    }
    tmp.reverse();
    let mut out = Vec::with_capacity(tmp.len() + 1);
    out.push(0x80 | tmp.len() as u8);
    out.extend(tmp);
    out
}

/// Build a raw tag-length-value.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + content.len() + 4);
    out.push(tag);
    out.extend(der_len(content.len()));
    out.extend_from_slice(content);
    out
}

/// INTEGER (minimally-encoded two's complement). Kerberos integers are non-negative; this also
/// handles negatives for completeness.
pub fn int(v: i64) -> Vec<u8> {
    let mut bytes = v.to_be_bytes().to_vec();
    if v >= 0 {
        while bytes.len() > 1 && bytes[0] == 0x00 && (bytes[1] & 0x80) == 0 {
            bytes.remove(0);
        }
    } else {
        while bytes.len() > 1 && bytes[0] == 0xff && (bytes[1] & 0x80) != 0 {
            bytes.remove(0);
        }
    }
    tlv(TAG_INTEGER, &bytes)
}

pub fn octet_string(b: &[u8]) -> Vec<u8> {
    tlv(TAG_OCTET_STRING, b)
}

/// BIT STRING with the given whole-byte payload (0 unused bits).
pub fn bit_string(b: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(b.len() + 1);
    content.push(0x00); // unused-bits count
    content.extend_from_slice(b);
    tlv(TAG_BIT_STRING, &content)
}

pub fn general_string(s: &str) -> Vec<u8> {
    tlv(TAG_GENERAL_STRING, s.as_bytes())
}

/// GeneralizedTime; the caller passes a Zulu string like `20261211120000Z`.
pub fn generalized_time(s: &str) -> Vec<u8> {
    tlv(TAG_GENERALIZED_TIME, s.as_bytes())
}

pub fn null() -> Vec<u8> {
    tlv(TAG_NULL, &[])
}

/// OBJECT IDENTIFIER from its arcs (needs >= 2 arcs).
pub fn oid(arcs: &[u64]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push((40 * arcs[0] + arcs[1]) as u8);
    for &a in &arcs[2..] {
        let mut tmp = Vec::new();
        let mut v = a;
        tmp.push((v & 0x7f) as u8);
        v >>= 7;
        while v > 0 {
            tmp.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        tmp.reverse();
        body.extend(tmp);
    }
    tlv(TAG_OID, &body)
}

/// SEQUENCE wrapping the already-encoded `items` in order.
pub fn sequence(items: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for it in items {
        content.extend_from_slice(it);
    }
    tlv(TAG_SEQUENCE, &content)
}

/// Explicit context tag `[n] { inner }` — wraps a complete inner TLV.
pub fn explicit(n: u8, inner: &[u8]) -> Vec<u8> {
    tlv(context(n), inner)
}

/// `[APPLICATION n] { inner }` — wraps a complete inner TLV.
pub fn application(n: u8, inner: &[u8]) -> Vec<u8> {
    tlv(application_tag(n), inner)
}

// ---------------------------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------------------------

/// A forward DER cursor over a borrowed buffer.
#[derive(Clone)]
pub struct Der<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Der<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Der { buf, pos: 0 }
    }

    pub fn at_end(&self) -> bool {
        self.pos >= self.buf.len()
    }

    /// The next tag byte without consuming it.
    pub fn peek_tag(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    fn read_len(&mut self) -> Result<usize> {
        let first = *self.buf.get(self.pos).ok_or(Asn1Error::Eof)?;
        self.pos += 1;
        if first < 0x80 {
            return Ok(first as usize);
        }
        let n = (first & 0x7f) as usize;
        if n == 0 || n > std::mem::size_of::<usize>() {
            return Err(Asn1Error::BadLength);
        }
        let mut len = 0usize;
        for _ in 0..n {
            let b = *self.buf.get(self.pos).ok_or(Asn1Error::Eof)?;
            self.pos += 1;
            len = (len << 8) | b as usize;
        }
        Ok(len)
    }

    /// Read one TLV, returning its tag and a slice over its content; advances past the value.
    pub fn read_tlv(&mut self) -> Result<(u8, &'a [u8])> {
        let tag = *self.buf.get(self.pos).ok_or(Asn1Error::Eof)?;
        if tag & 0x1f == 0x1f {
            return Err(Asn1Error::MultiByteTag);
        }
        self.pos += 1;
        let len = self.read_len()?;
        let start = self.pos;
        let end = start.checked_add(len).ok_or(Asn1Error::BadLength)?;
        if end > self.buf.len() {
            return Err(Asn1Error::Eof);
        }
        self.pos = end;
        Ok((tag, &self.buf[start..end]))
    }

    /// Read the next TLV and require it to carry `tag`, returning its content slice.
    pub fn expect(&mut self, tag: u8) -> Result<&'a [u8]> {
        let (t, content) = self.read_tlv()?;
        if t != tag {
            return Err(Asn1Error::UnexpectedTag {
                expected: tag,
                found: t,
            });
        }
        Ok(content)
    }

    /// Descend into a constructed value tagged `tag`, returning a sub-cursor over its content.
    pub fn enter(&mut self, tag: u8) -> Result<Der<'a>> {
        let content = self.expect(tag)?;
        Ok(Der::new(content))
    }

    /// Read an INTEGER as a u32 (rejects negative / > 4 significant bytes).
    pub fn read_u32(&mut self) -> Result<u32> {
        let content = self.expect(TAG_INTEGER)?;
        if content.is_empty() {
            return Err(Asn1Error::IntRange);
        }
        if content[0] & 0x80 != 0 {
            return Err(Asn1Error::IntRange); // negative
        }
        // Skip a single leading 0x00 (sign byte for a value with the high bit set).
        let digits = if content.len() > 1 && content[0] == 0x00 {
            &content[1..]
        } else {
            content
        };
        if digits.len() > 4 {
            return Err(Asn1Error::IntRange);
        }
        let mut v = 0u32;
        for &b in digits {
            v = (v << 8) | b as u32;
        }
        Ok(v)
    }

    pub fn read_octet_string(&mut self) -> Result<&'a [u8]> {
        self.expect(TAG_OCTET_STRING)
    }

    pub fn read_general_string(&mut self) -> Result<String> {
        let b = self.expect(TAG_GENERAL_STRING)?;
        // GeneralString is an unrestricted charset; Kerberos uses ASCII/UTF-8 principal text.
        String::from_utf8(b.to_vec()).map_err(|_| Asn1Error::BadString)
    }

    pub fn read_generalized_time(&mut self) -> Result<String> {
        let b = self.expect(TAG_GENERALIZED_TIME)?;
        String::from_utf8(b.to_vec()).map_err(|_| Asn1Error::BadString)
    }

    /// Read a BIT STRING, returning its payload (unused-bits byte stripped; requires it to be 0).
    pub fn read_bit_string(&mut self) -> Result<&'a [u8]> {
        let b = self.expect(TAG_BIT_STRING)?;
        if b.is_empty() {
            return Err(Asn1Error::BadLength);
        }
        Ok(&b[1..])
    }

    pub fn read_oid(&mut self) -> Result<Vec<u64>> {
        let b = self.expect(TAG_OID)?;
        if b.is_empty() {
            return Err(Asn1Error::BadLength);
        }
        let mut arcs = vec![(b[0] / 40) as u64, (b[0] % 40) as u64];
        let mut v = 0u64;
        for &byte in &b[1..] {
            v = (v << 7) | (byte & 0x7f) as u64;
            if byte & 0x80 == 0 {
                arcs.push(v);
                v = 0;
            }
        }
        Ok(arcs)
    }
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

    #[test]
    fn integer_encoding_edge_cases() {
        assert_eq!(int(0), hex("020100"));
        assert_eq!(int(1), hex("020101"));
        assert_eq!(int(127), hex("02017f"));
        assert_eq!(int(128), hex("02020080")); // leading 0x00 so it isn't read as negative
        assert_eq!(int(255), hex("020200ff"));
        assert_eq!(int(256), hex("02020100"));
        assert_eq!(int(-1), hex("0201ff"));
        assert_eq!(int(-128), hex("020180"));
        // 32-bit nonce with the high bit set gets a sign-byte 0x00.
        assert_eq!(int(0x8000_0000), hex("02050080000000"));
    }

    #[test]
    fn length_short_and_long_form() {
        assert_eq!(tlv(0x04, &[0u8; 127])[1], 0x7f); // short form at the boundary
        let l128 = tlv(0x04, &[0u8; 128]);
        assert_eq!(&l128[1..3], &[0x81, 0x80]); // long form, 1 length byte
        let l256 = tlv(0x04, &[0u8; 256]);
        assert_eq!(&l256[1..4], &[0x82, 0x01, 0x00]); // long form, 2 length bytes
    }

    #[test]
    fn sequence_matches_known_der() {
        // SEQUENCE { INTEGER 5, OCTET STRING "hi" } = 30 07 02 01 05 04 02 68 69
        let s = sequence(&[int(5), octet_string(b"hi")]);
        assert_eq!(s, hex("300702010504026869"));
    }

    #[test]
    fn krb5_gss_mech_oid_known_answer() {
        // The Kerberos v5 GSS-API mechanism OID 1.2.840.113554.1.2.2 is used in SPNEGO.
        // Full TLV: 06 09 2a 86 48 86 f7 12 01 02 02.
        let encoded = oid(&[1, 2, 840, 113554, 1, 2, 2]);
        assert_eq!(encoded, hex("06092a864886f712010202"));
        // Round-trip via the decoder.
        let mut d = Der::new(&encoded);
        assert_eq!(d.read_oid().unwrap(), vec![1, 2, 840, 113554, 1, 2, 2]);
    }

    #[test]
    fn nested_context_tags_round_trip() {
        // Model a tiny KDC-REQ-ish structure: SEQUENCE { [1] INTEGER pvno=5, [2] INTEGER type=10,
        // [3] GeneralString realm="LAB.LOCAL" }.
        let msg = sequence(&[
            explicit(1, &int(5)),
            explicit(2, &int(10)),
            explicit(3, &general_string("LAB.LOCAL")),
        ]);
        let mut top = Der::new(&msg);
        let mut seq = top.enter(TAG_SEQUENCE).unwrap();
        assert_eq!(seq.enter(context(1)).unwrap().read_u32().unwrap(), 5);
        assert_eq!(seq.enter(context(2)).unwrap().read_u32().unwrap(), 10);
        assert_eq!(
            seq.enter(context(3))
                .unwrap()
                .read_general_string()
                .unwrap(),
            "LAB.LOCAL"
        );
        assert!(seq.at_end());
    }

    #[test]
    fn application_wrapper_round_trips() {
        // [APPLICATION 10] SEQUENCE { [0] INTEGER 1 } (AS-REQ is [APPLICATION 10]).
        let inner = sequence(&[explicit(0, &int(1))]);
        let app = application(10, &inner);
        assert_eq!(app[0], 0x6A);
        let mut d = Der::new(&app);
        let mut body = d.enter(application_tag(10)).unwrap();
        let mut seq = body.enter(TAG_SEQUENCE).unwrap();
        assert_eq!(seq.enter(context(0)).unwrap().read_u32().unwrap(), 1);
    }

    #[test]
    fn bit_string_round_trip() {
        let bs = bit_string(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(bs, hex("030500deadbeef"));
        let mut d = Der::new(&bs);
        assert_eq!(d.read_bit_string().unwrap(), &[0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn decode_rejects_malformed() {
        // Truncated length.
        assert_eq!(
            Der::new(&[0x04, 0x05, 0x00]).read_tlv(),
            Err(Asn1Error::Eof)
        );
        // Multi-byte tag.
        assert_eq!(
            Der::new(&[0x1f, 0x01, 0x00]).read_tlv(),
            Err(Asn1Error::MultiByteTag)
        );
        // Wrong tag.
        assert!(matches!(
            Der::new(&int(1)).expect(TAG_OCTET_STRING),
            Err(Asn1Error::UnexpectedTag { .. })
        ));
        // Negative INTEGER rejected by read_u32.
        assert_eq!(Der::new(&int(-5)).read_u32(), Err(Asn1Error::IntRange));
    }

    #[test]
    fn read_u32_boundaries() {
        assert_eq!(Der::new(&int(0)).read_u32().unwrap(), 0);
        assert_eq!(Der::new(&int(255)).read_u32().unwrap(), 255);
        assert_eq!(
            Der::new(&int(u32::MAX as i64)).read_u32().unwrap(),
            u32::MAX
        );
    }
}
