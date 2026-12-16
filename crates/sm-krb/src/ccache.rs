//! MIT Kerberos credential cache (ccache) FILE parser (versions 1 to 4, little/big endian).
//!
//! Lets a TGT or service ticket be loaded from a ccache (as produced by kinit or impacket) the
//! same way the KRB-CRED (.kirbi) path loads one: the stored ticket is already the raw Ticket DER
//! (APPLICATION 1) and the keyblock is the session key, so both map straight onto crate::Tgt and
//! crate::ServiceTicket with no re-encoding. Pair with KRB5CCNAME via from_env.

use crate::crypto::{Etype, Key};
use crate::{ServiceTicket, Tgt};
use std::path::Path;

/// Errors from parsing or resolving a ccache.
#[derive(Debug, thiserror::Error)]
pub enum CcacheError {
    #[error("ccache i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("ccache truncated: needed {needed} at offset {at}, only {have} left")]
    Truncated {
        needed: usize,
        at: usize,
        have: usize,
    },
    #[error("not a ccache file (bad magic {0:02x?})")]
    BadMagic([u8; 2]),
    #[error("unsupported ccache version {0:#06x}")]
    UnsupportedVersion(u16),
    #[error("ccache field {field} length {len} exceeds {remaining} remaining bytes")]
    LengthOverflow {
        field: &'static str,
        len: u64,
        remaining: usize,
    },
    #[error("ccache string field is not valid utf-8")]
    NotUtf8,
    #[error("no TGT in ccache (realm {0:?})")]
    NoTgt(Option<String>),
    #[error("no service ticket for {0} in ccache")]
    NoServiceTicket(String),
    #[error("ccache keyblock has an etype this build does not support (id {0})")]
    UnknownEtype(i32),
    #[error("KRB5CCNAME points at a {0} cache, only FILE ccaches are supported")]
    NotAFileCcache(String),
}

/// A decoded principal: name-type, realm, and the ordered components.
#[derive(Debug, Clone)]
pub struct PrincipalName {
    pub name_type: i32,
    pub realm: String,
    pub components: Vec<String>,
}

impl PrincipalName {
    /// The display form "comp0/comp1@REALM".
    pub fn to_spn(&self) -> String {
        format!("{}@{}", self.components.join("/"), self.realm)
    }
    /// True when the first component is krbtgt (a ticket-granting ticket).
    pub fn is_krbtgt(&self) -> bool {
        self.components
            .first()
            .is_some_and(|c| c.eq_ignore_ascii_case("krbtgt"))
    }
    /// True for the X-CACHECONF pseudo-credentials MIT and impacket store in the cache.
    pub fn is_config(&self) -> bool {
        self.realm.starts_with("X-CACHECONF")
            || self
                .components
                .first()
                .is_some_and(|c| c == "krb5_ccache_conf_data")
    }
    /// Case-insensitive match of this server principal against a requested SPN. Accepts an exact
    /// match and a realm-insensitive match (service/host equal, realm ignored on either side).
    pub fn matches_spn(&self, spn: &str) -> bool {
        let have = self.to_spn();
        if have.eq_ignore_ascii_case(spn) {
            return true;
        }
        let have_svc = have.split('@').next().unwrap_or("");
        let want_svc = spn.split('@').next().unwrap_or("");
        have_svc.eq_ignore_ascii_case(want_svc)
    }
}

/// A ccache keyblock: the enctype id and the raw key bytes.
#[derive(Debug, Clone)]
pub struct KeyBlock {
    pub keytype: i32,
    pub key: Vec<u8>,
}

/// The four lifetime timestamps (Unix epoch seconds) of a credential.
#[derive(Debug, Clone, Copy)]
pub struct Times {
    pub authtime: u32,
    pub starttime: u32,
    pub endtime: u32,
    pub renew_till: u32,
}

/// One cached credential (a ticket plus its session key and metadata).
#[derive(Debug, Clone)]
pub struct Credential {
    pub client: PrincipalName,
    pub server: PrincipalName,
    pub key: KeyBlock,
    pub times: Times,
    pub is_skey: bool,
    pub ticket_flags: u32,
    pub addresses: Vec<(u16, Vec<u8>)>,
    pub authdata: Vec<(u16, Vec<u8>)>,
    pub ticket: Vec<u8>,
    pub second_ticket: Vec<u8>,
}

impl Credential {
    /// The session key as a crate Key. Built from the raw keyblock bytes directly (not via
    /// Key::new) so a cache key of any length round-trips; errors on an unsupported etype.
    pub fn session_key(&self) -> Result<Key, CcacheError> {
        let etype =
            Etype::from_id(self.key.keytype).ok_or(CcacheError::UnknownEtype(self.key.keytype))?;
        Ok(Key {
            etype,
            bytes: self.key.key.clone(),
        })
    }
}

/// A parsed ccache: version, default principal, and the real credentials (config entries dropped).
#[derive(Debug, Clone)]
pub struct Ccache {
    pub version: u16,
    pub default_principal: PrincipalName,
    pub credentials: Vec<Credential>,
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    be: bool,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8], be: bool) -> Self {
        Reader { buf, pos: 0, be }
    }
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    fn eof(&self) -> bool {
        self.pos >= self.buf.len()
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], CcacheError> {
        if self.remaining() < n {
            return Err(CcacheError::Truncated {
                needed: n,
                at: self.pos,
                have: self.remaining(),
            });
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, CcacheError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, CcacheError> {
        let b = self.take(2)?;
        let a = [b[0], b[1]];
        Ok(if self.be {
            u16::from_be_bytes(a)
        } else {
            u16::from_le_bytes(a)
        })
    }
    fn u32(&mut self) -> Result<u32, CcacheError> {
        let b = self.take(4)?;
        let a = [b[0], b[1], b[2], b[3]];
        Ok(if self.be {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        })
    }
    fn i32(&mut self) -> Result<i32, CcacheError> {
        Ok(self.u32()? as i32)
    }
    fn counted(&mut self, field: &'static str) -> Result<Vec<u8>, CcacheError> {
        let len = self.u32()? as usize;
        if len > self.remaining() {
            return Err(CcacheError::LengthOverflow {
                field,
                len: len as u64,
                remaining: self.remaining(),
            });
        }
        Ok(self.take(len)?.to_vec())
    }
    fn counted_str(&mut self, field: &'static str) -> Result<String, CcacheError> {
        String::from_utf8(self.counted(field)?).map_err(|_| CcacheError::NotUtf8)
    }
}

fn parse_principal(r: &mut Reader, version: u16) -> Result<PrincipalName, CcacheError> {
    // name-type is absent in v1 (0x0501).
    let name_type = if version == 0x0501 { 0 } else { r.i32()? };
    let mut num = r.u32()? as usize;
    // In v1 the component count includes the realm; every later version counts components only.
    if version == 0x0501 && num > 0 {
        num -= 1;
    }
    let realm = r.counted_str("realm")?;
    let mut components = Vec::with_capacity(num);
    for _ in 0..num {
        components.push(r.counted_str("component")?);
    }
    Ok(PrincipalName {
        name_type,
        realm,
        components,
    })
}

fn parse_keyblock(r: &mut Reader, version: u16) -> Result<KeyBlock, CcacheError> {
    let keytype = r.u16()? as i32;
    // v3 carries a duplicated enctype u16 before the key; ignore it.
    if version == 0x0503 {
        let _ = r.u16()?;
    }
    let key = r.counted("key")?;
    Ok(KeyBlock { keytype, key })
}

fn parse_credential(r: &mut Reader, version: u16) -> Result<Credential, CcacheError> {
    let client = parse_principal(r, version)?;
    let server = parse_principal(r, version)?;
    let key = parse_keyblock(r, version)?;
    let times = Times {
        authtime: r.u32()?,
        starttime: r.u32()?,
        endtime: r.u32()?,
        renew_till: r.u32()?,
    };
    let is_skey = r.u8()? != 0;
    let ticket_flags = r.u32()?;
    let num_addr = r.u32()? as usize;
    let mut addresses = Vec::with_capacity(num_addr);
    for _ in 0..num_addr {
        let t = r.u16()?;
        let d = r.counted("address")?;
        addresses.push((t, d));
    }
    let num_ad = r.u32()? as usize;
    let mut authdata = Vec::with_capacity(num_ad);
    for _ in 0..num_ad {
        let t = r.u16()?;
        let d = r.counted("authdata")?;
        authdata.push((t, d));
    }
    let ticket = r.counted("ticket")?;
    let second_ticket = r.counted("second_ticket")?;
    Ok(Credential {
        client,
        server,
        key,
        times,
        is_skey,
        ticket_flags,
        addresses,
        authdata,
        ticket,
        second_ticket,
    })
}

fn parse_inner(bytes: &[u8], be: bool) -> Result<Ccache, CcacheError> {
    let mut r = Reader::new(bytes, be);
    let magic = r.take(2)?;
    let version = 0x0500u16 | magic[1] as u16;
    if version == 0x0504 {
        let header_len = r.u16()? as usize;
        // The only defined tag is DeltaTime; treat the whole block as opaque.
        let _ = r.take(header_len)?;
    }
    let default_principal = parse_principal(&mut r, version)?;
    let mut credentials = Vec::new();
    while !r.eof() {
        let c = parse_credential(&mut r, version)?;
        if !c.server.is_config() {
            credentials.push(c);
        }
    }
    Ok(Ccache {
        version,
        default_principal,
        credentials,
    })
}

/// Parse a ccache from raw bytes.
pub fn parse(bytes: &[u8]) -> Result<Ccache, CcacheError> {
    if bytes.len() < 2 {
        return Err(CcacheError::Truncated {
            needed: 2,
            at: 0,
            have: bytes.len(),
        });
    }
    if bytes[0] != 0x05 {
        return Err(CcacheError::BadMagic([bytes[0], bytes[1]]));
    }
    match bytes[1] {
        // v1/v2 use the writer's native byte order; try little-endian, fall back to big-endian.
        1 | 2 => parse_inner(bytes, false).or_else(|_| parse_inner(bytes, true)),
        3 | 4 => parse_inner(bytes, true),
        other => Err(CcacheError::UnsupportedVersion(0x0500 | other as u16)),
    }
}

/// Load and parse a ccache from a file path.
pub fn load(path: &Path) -> Result<Ccache, CcacheError> {
    let bytes = std::fs::read(path)?;
    parse(&bytes)
}

/// Resolve KRB5CCNAME. Returns None when it is unset; strips a leading FILE: scheme and rejects the
/// DIR:/KCM:/KEYRING:/MEMORY: schemes (only the FILE format is supported here).
pub fn from_env() -> Option<Result<Ccache, CcacheError>> {
    let raw = std::env::var("KRB5CCNAME").ok()?;
    let path = if let Some(rest) = raw.strip_prefix("FILE:") {
        rest.to_string()
    } else if let Some((scheme, _)) = raw.split_once(':') {
        if scheme.chars().all(|c| c.is_ascii_uppercase()) && scheme.len() > 1 {
            return Some(Err(CcacheError::NotAFileCcache(scheme.to_string())));
        }
        raw.clone()
    } else {
        raw.clone()
    };
    Some(load(Path::new(&path)))
}

impl Ccache {
    /// The first real credential whose server is krbtgt, as a Tgt.
    pub fn tgt(&self) -> Result<Tgt, CcacheError> {
        self.tgt_credential(None)
    }
    /// The TGT whose service realm (the krbtgt second component) matches realm.
    pub fn tgt_for_realm(&self, realm: &str) -> Result<Tgt, CcacheError> {
        self.tgt_credential(Some(realm))
    }
    fn tgt_credential(&self, realm: Option<&str>) -> Result<Tgt, CcacheError> {
        let cred = self
            .credentials
            .iter()
            .find(|c| {
                c.server.is_krbtgt()
                    && match realm {
                        None => true,
                        Some(want) => c
                            .server
                            .components
                            .get(1)
                            .is_some_and(|r| r.eq_ignore_ascii_case(want)),
                    }
            })
            .ok_or_else(|| CcacheError::NoTgt(realm.map(str::to_string)))?;
        Ok(Tgt {
            realm: cred.client.realm.clone(),
            client: cred.client.components.join("/"),
            ticket: cred.ticket.clone(),
            session_key: cred.session_key()?,
        })
    }
    /// A credential whose server matches spn (exact or realm-insensitive).
    pub fn find(&self, spn: &str) -> Option<&Credential> {
        self.credentials.iter().find(|c| c.server.matches_spn(spn))
    }
    /// The service ticket for spn, as a ServiceTicket.
    pub fn service_ticket(&self, spn: &str) -> Result<ServiceTicket, CcacheError> {
        let cred = self
            .find(spn)
            .ok_or_else(|| CcacheError::NoServiceTicket(spn.to_string()))?;
        Ok(ServiceTicket {
            realm: cred.server.realm.clone(),
            service: cred.server.to_spn(),
            ticket: cred.ticket.clone(),
            session_key: cred.session_key()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE_V4: &[u8] = &[
        0x05, 0x04, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0b, 0x45, 0x58,
        0x41, 0x4d, 0x50, 0x4c, 0x45, 0x2e, 0x43, 0x4f, 0x4d, 0x00, 0x00, 0x00, 0x04, 0x75, 0x73,
        0x65, 0x72, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0b, 0x45,
        0x58, 0x41, 0x4d, 0x50, 0x4c, 0x45, 0x2e, 0x43, 0x4f, 0x4d, 0x00, 0x00, 0x00, 0x04, 0x75,
        0x73, 0x65, 0x72, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0b,
        0x45, 0x58, 0x41, 0x4d, 0x50, 0x4c, 0x45, 0x2e, 0x43, 0x4f, 0x4d, 0x00, 0x00, 0x00, 0x06,
        0x6b, 0x72, 0x62, 0x74, 0x67, 0x74, 0x00, 0x00, 0x00, 0x0b, 0x45, 0x58, 0x41, 0x4d, 0x50,
        0x4c, 0x45, 0x2e, 0x43, 0x4f, 0x4d, 0x00, 0x12, 0x00, 0x00, 0x00, 0x08, 0x41, 0x42, 0x43,
        0x44, 0x45, 0x46, 0x47, 0x48, 0x5e, 0x00, 0x00, 0x00, 0x5e, 0x00, 0x00, 0x00, 0x5e, 0x00,
        0x84, 0x60, 0x5e, 0x09, 0x00, 0x00, 0x00, 0x50, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x61, 0x04, 0x01, 0x02, 0x03, 0x04, 0x00,
        0x00, 0x00, 0x00,
    ];

    #[test]
    fn parses_v4_tgt_fixture() {
        let cc = parse(FIXTURE_V4).expect("parse");
        assert_eq!(cc.version, 0x0504);
        assert_eq!(cc.default_principal.to_spn(), "user@EXAMPLE.COM");
        assert_eq!(cc.credentials.len(), 1);
        let c = &cc.credentials[0];
        assert_eq!(c.client.to_spn(), "user@EXAMPLE.COM");
        assert_eq!(c.server.to_spn(), "krbtgt/EXAMPLE.COM@EXAMPLE.COM");
        assert!(c.server.is_krbtgt());
        assert_eq!(c.key.keytype, 18);
        assert_eq!(c.key.key, b"ABCDEFGH");
        assert_eq!(c.ticket_flags, 0x50E0_0000);
        assert_eq!(c.times.endtime, 0x5E00_8460);
        assert_eq!(c.ticket, &[0x61, 0x04, 0x01, 0x02, 0x03, 0x04]);
        assert!(c.second_ticket.is_empty());
    }

    #[test]
    fn maps_to_tgt_and_key() {
        let cc = parse(FIXTURE_V4).unwrap();
        let tgt = cc.tgt().expect("tgt");
        assert_eq!(tgt.realm, "EXAMPLE.COM");
        assert_eq!(tgt.client, "user");
        assert_eq!(tgt.ticket, vec![0x61, 0x04, 0x01, 0x02, 0x03, 0x04]);
        assert_eq!(tgt.session_key.bytes, b"ABCDEFGH");
        assert_eq!(tgt.session_key.etype, Etype::Aes256CtsHmacSha1_96);
    }

    #[test]
    fn tgt_for_realm_matches_case_insensitively() {
        let cc = parse(FIXTURE_V4).unwrap();
        assert!(cc.tgt_for_realm("example.com").is_ok());
        assert!(cc.tgt_for_realm("OTHER.COM").is_err());
    }

    #[test]
    fn rejects_bad_magic() {
        assert!(matches!(
            parse(&[0x00, 0x00, 0x00]),
            Err(CcacheError::BadMagic(_))
        ));
    }

    #[test]
    fn truncation_is_an_error() {
        assert!(parse(&FIXTURE_V4[..FIXTURE_V4.len() - 3]).is_err());
    }
}
