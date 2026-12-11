//! MS-LSAT SID→name resolution over the `\lsarpc` named pipe (DCERPC): `LsarOpenPolicy2`
//! (opnum 44) → `LsarLookupSids` (opnum 15) → `LsarClose` (opnum 0).
//!
//! Used to turn the *custom* domain SIDs that appear in a DC's share ACLs — principals with
//! RID ≥ 1000 that the static well-known table can't name (`sd::well_known_name` returns `None`)
//! — into `DOMAIN\name`. One batched lookup resolves every unresolved SID a host surfaced.
//! Little-endian NDR, 4-byte aligned; built on the same DCERPC/pipe primitives as `srvsvc`.

use std::collections::HashMap;

use crate::dcerpc::{self, DceError};
use crate::ops;
use crate::session::SessionError;
use crate::transport::Connection;
use crate::wire::FileId;

/// lsarpc interface UUID (12345778-1234-abcd-ef00-0123456789ab) v0.0, wire-encoded.
const LSARPC_UUID: [u8; 16] = [
    0x78, 0x57, 0x34, 0x12, 0x34, 0x12, 0xcd, 0xab, 0xef, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
];
const LSARPC_VER: u32 = 0;

const OPNUM_LSAR_CLOSE: u16 = 0;
const OPNUM_LSAR_LOOKUP_SIDS: u16 = 15;
const OPNUM_LSAR_OPEN_POLICY2: u16 = 44;

/// Least-privilege policy right that still permits `LsarLookupSids`.
const POLICY_LOOKUP_NAMES: u32 = 0x0000_0800;
/// `LsapLookupWksta` — resolve against this machine's view (incl. the domain for a DC).
const LOOKUP_LEVEL_WKSTA: u16 = 1;

/// Informational status: at least one SID resolved, some did not — the data is still present.
const STATUS_SOME_NOT_MAPPED: u32 = 0x0000_0107;
/// Error status: none of the SIDs resolved. Not fatal here — every entry maps to `None`.
const STATUS_NONE_MAPPED: u32 = 0xC000_0073;

#[derive(Debug, thiserror::Error)]
pub enum LsatError {
    #[error(transparent)]
    Session(#[from] SessionError),
    #[error("dcerpc: {0}")]
    Dce(#[from] DceError),
    #[error("NDR decode: {0}")]
    Ndr(&'static str),
    #[error("LSAT call returned status 0x{0:08x}")]
    Status(u32),
    #[error("malformed SID string")]
    BadSid,
}

// --- NDR reader -------------------------------------------------------------------------------

struct Ndr<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Ndr<'a> {
    fn new(b: &'a [u8]) -> Self {
        Ndr { b, pos: 0 }
    }
    fn align(&mut self, n: usize) {
        while !self.pos.is_multiple_of(n) {
            self.pos += 1;
        }
    }
    fn u8(&mut self) -> Result<u8, LsatError> {
        let v = *self.b.get(self.pos).ok_or(LsatError::Ndr("u8 oob"))?;
        self.pos += 1;
        Ok(v)
    }
    fn u16(&mut self) -> Result<u16, LsatError> {
        self.align(2);
        let s = self
            .b
            .get(self.pos..self.pos + 2)
            .ok_or(LsatError::Ndr("u16 oob"))?;
        self.pos += 2;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32, LsatError> {
        self.align(4);
        let s = self
            .b
            .get(self.pos..self.pos + 4)
            .ok_or(LsatError::Ndr("u32 oob"))?;
        self.pos += 4;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    /// A conformant+varying wide string (`max_count, offset, actual_count`, then UTF-16 units).
    /// Reused for an `RPC_UNICODE_STRING` buffer, whose counts are in characters.
    fn wstring(&mut self) -> Result<String, LsatError> {
        let _max = self.u32()?;
        let _off = self.u32()?;
        let actual = self.u32()? as usize;
        let n = actual
            .checked_mul(2)
            .ok_or(LsatError::Ndr("wstring len overflow"))?;
        let bytes = self
            .b
            .get(self.pos..self.pos + n)
            .ok_or(LsatError::Ndr("wstring oob"))?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        self.pos += n;
        let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
        Ok(String::from_utf16_lossy(&units[..end]))
    }
    /// Consume (without decoding) a deferred conformant `RPC_SID`, to keep the cursor aligned for
    /// the data that follows a referenced-domain entry.
    fn skip_sid(&mut self) -> Result<(), LsatError> {
        let max_count = self.u32()? as usize; // conformant prefix = SubAuthorityCount
        let _rev = self.u8()?;
        let _sub_count = self.u8()?;
        // 6-byte identifier authority.
        self.b
            .get(self.pos..self.pos + 6)
            .ok_or(LsatError::Ndr("sid authority oob"))?;
        self.pos += 6;
        for _ in 0..max_count {
            self.u32()?;
        }
        Ok(())
    }
}

// --- IN stubs ---------------------------------------------------------------------------------

fn push_u16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn push_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn pad4(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
}

/// `LsarOpenPolicy2` IN: NULL SystemName, zeroed ObjectAttributes (all inner pointers NULL),
/// `POLICY_LOOKUP_NAMES`.
fn build_open_policy2_stub() -> Vec<u8> {
    let mut s = Vec::new();
    push_u32(&mut s, 0); // SystemName: unique ptr = NULL
                         // ObjectAttributes (inline ref): Length, RootDirectory, ObjectName,
                         // Attributes, SecurityDescriptor, SecurityQualityOfService — all 0/NULL.
    for _ in 0..6 {
        push_u32(&mut s, 0);
    }
    push_u32(&mut s, POLICY_LOOKUP_NAMES); // DesiredAccess
    s
}

/// Parse `LsarOpenPolicy2` OUT → the 20-byte policy handle (fails on non-zero status).
fn parse_open_policy2(stub: &[u8]) -> Result<[u8; 20], LsatError> {
    if stub.len() < 24 {
        return Err(LsatError::Ndr("open_policy2 short"));
    }
    let status = u32::from_le_bytes([stub[20], stub[21], stub[22], stub[23]]);
    if status != 0 {
        return Err(LsatError::Status(status));
    }
    let mut h = [0u8; 20];
    h.copy_from_slice(&stub[..20]);
    Ok(h)
}

/// Encode a SID string (`S-R-auth-sub-sub-…`) as a deferred conformant `RPC_SID`: a 4-byte
/// max-count prefix, then Revision, SubAuthorityCount, the 6-byte big-endian authority, and the
/// little-endian sub-authorities. Returns `None` for a malformed SID.
fn encode_sid(sid: &str) -> Option<Vec<u8>> {
    let mut it = sid.split('-');
    if it.next()? != "S" {
        return None;
    }
    let rev: u8 = it.next()?.parse().ok()?;
    let authority: u64 = it.next()?.parse().ok()?;
    let subs: Vec<u32> = it.map(|p| p.parse::<u32>().ok()).collect::<Option<_>>()?;
    if subs.is_empty() || subs.len() > 15 {
        return None;
    }
    let mut v = Vec::with_capacity(12 + subs.len() * 4);
    push_u32(&mut v, subs.len() as u32); // conformant max_count
    v.push(rev);
    v.push(subs.len() as u8);
    v.extend_from_slice(&authority.to_be_bytes()[2..8]); // low 48 bits, big-endian
    for s in &subs {
        push_u32(&mut v, *s);
    }
    Some(v)
}

/// `LsarLookupSids` IN: the policy handle, a `SID_ENUM_BUFFER` of the SIDs, an empty in/out
/// `TRANSLATED_NAMES`, `LsapLookupWksta`, and a zero `MappedCount`.
fn build_lookup_sids_stub(handle: &[u8; 20], sids: &[String]) -> Result<Vec<u8>, LsatError> {
    let n = sids.len() as u32;
    let mut s = Vec::new();
    s.extend_from_slice(handle); // PolicyHandle (ref, inline)

    // LSAPR_SID_ENUM_BUFFER
    push_u32(&mut s, n); // Entries
    push_u32(&mut s, 0x0002_0000); // SidInfo: unique ptr (non-null)
    push_u32(&mut s, n); // conformant array max_count
    let mut ref_id = 0x0002_0004u32;
    for _ in sids {
        push_u32(&mut s, ref_id); // per-entry Sid: unique ptr (non-null, distinct)
        ref_id += 4;
    }
    for sid in sids {
        let enc = encode_sid(sid).ok_or(LsatError::BadSid)?;
        s.extend_from_slice(&enc);
        pad4(&mut s); // RPC_SID is a multiple of 4; keep alignment defensively
    }

    // LSAPR_TRANSLATED_NAMES (in): empty
    push_u32(&mut s, 0); // Entries
    push_u32(&mut s, 0); // Names: NULL

    push_u16(&mut s, LOOKUP_LEVEL_WKSTA); // LookupLevel (2-byte enum)
    pad4(&mut s);
    push_u32(&mut s, 0); // MappedCount
    Ok(s)
}

// --- OUT decode -------------------------------------------------------------------------------

/// SID_NAME_USE: resolve a translated entry to a display name, or `None` when unmapped.
fn build_name(use_: u16, name: String, domain_index: i32, domains: &[String]) -> Option<String> {
    // 7 = SidTypeInvalid, 8 = SidTypeUnknown.
    if use_ == 7 || use_ == 8 {
        return None;
    }
    let domain = if domain_index >= 0 {
        domains
            .get(domain_index as usize)
            .cloned()
            .unwrap_or_default()
    } else {
        String::new()
    };
    match (domain.is_empty(), name.is_empty()) {
        (true, true) => None,
        (false, true) => Some(domain), // the domain object itself
        (true, false) => Some(name),
        (false, false) => Some(format!("{domain}\\{name}")),
    }
}

/// Parse `LsarLookupSids` OUT into one entry per requested SID, plus the trailing status.
fn parse_lookup_sids(stub: &[u8], n: usize) -> Result<(Vec<Option<String>>, u32), LsatError> {
    let mut nd = Ndr::new(stub);

    // [out] ReferencedDomains: pointer to LSAPR_REFERENCED_DOMAIN_LIST.
    let mut domains: Vec<String> = Vec::new();
    if nd.u32()? != 0 {
        let entries = nd.u32()? as usize;
        let domains_ref = nd.u32()?;
        let _max_entries = nd.u32()?;
        if domains_ref != 0 {
            let max = nd.u32()? as usize;
            let count = entries.min(max);
            // Fixed parts: LSAPR_TRUST_INFORMATION { Name: RPC_UNICODE_STRING, Sid: ptr }.
            let mut meta = Vec::with_capacity(count);
            for _ in 0..count {
                let _len = nd.u16()?;
                let _maxlen = nd.u16()?;
                let name_ref = nd.u32()?;
                let sid_ref = nd.u32()?;
                meta.push((name_ref, sid_ref));
            }
            // Deferred data, element order: Name buffer, then the domain SID.
            for (name_ref, sid_ref) in meta {
                let name = if name_ref != 0 {
                    nd.wstring()?
                } else {
                    String::new()
                };
                if sid_ref != 0 {
                    nd.skip_sid()?;
                }
                domains.push(name);
            }
        }
    }

    // [in,out] TranslatedNames: LSAPR_TRANSLATED_NAMES (inline).
    let tn_entries = nd.u32()? as usize;
    let names_ref = nd.u32()?;
    let mut out: Vec<Option<String>> = Vec::with_capacity(n);
    if names_ref != 0 {
        let max = nd.u32()? as usize;
        let count = tn_entries.min(max);
        // Fixed parts: LSAPR_TRANSLATED_NAME { Use(enum,2), Name: RPC_UNICODE_STRING, DomainIndex }.
        let mut meta = Vec::with_capacity(count);
        for _ in 0..count {
            let use_ = nd.u16()?;
            let _len = nd.u16()?;
            let _maxlen = nd.u16()?;
            let name_ref = nd.u32()?;
            let domain_index = nd.u32()? as i32;
            meta.push((use_, name_ref, domain_index));
        }
        for (use_, name_ref, domain_index) in meta {
            let name = if name_ref != 0 {
                nd.wstring()?
            } else {
                String::new()
            };
            out.push(build_name(use_, name, domain_index, &domains));
        }
    }
    // MappedCount + return status (lenient: payload above is the real result).
    let _mapped = nd.u32().unwrap_or(0);
    let status = nd.u32().unwrap_or(0);

    while out.len() < n {
        out.push(None);
    }
    out.truncate(n);
    Ok((out, status))
}

fn parse_lookup_sids_checked(stub: &[u8], n: usize) -> Result<Vec<Option<String>>, LsatError> {
    let (out, status) = parse_lookup_sids(stub, n)?;
    match status {
        0 | STATUS_SOME_NOT_MAPPED | STATUS_NONE_MAPPED => Ok(out),
        other => Err(LsatError::Status(other)),
    }
}

// --- client -----------------------------------------------------------------------------------

/// A DCERPC client bound to `lsarpc` with an open policy handle. Reuses one pipe for many lookups.
pub struct LsarpcClient {
    tree_id: u32,
    fid: FileId,
    policy: [u8; 20],
}

impl LsarpcClient {
    /// Open `\lsarpc` on the IPC$ tree, bind, and `LsarOpenPolicy2`.
    pub async fn open(conn: &mut Connection, ipc_tree_id: u32) -> Result<LsarpcClient, LsatError> {
        let fid = ops::create_pipe(conn, ipc_tree_id, "lsarpc").await?;
        let bind = dcerpc::build_bind(&LSARPC_UUID, LSARPC_VER);
        let ack = ops::pipe_transceive(conn, ipc_tree_id, fid, &bind).await?;
        dcerpc::check_bind_ack(&ack)?;
        let mut cli = LsarpcClient {
            tree_id: ipc_tree_id,
            fid,
            policy: [0u8; 20],
        };
        let resp = cli
            .call(conn, OPNUM_LSAR_OPEN_POLICY2, &build_open_policy2_stub())
            .await?;
        cli.policy = parse_open_policy2(&resp)?;
        Ok(cli)
    }

    async fn call(
        &self,
        conn: &mut Connection,
        opnum: u16,
        stub: &[u8],
    ) -> Result<Vec<u8>, LsatError> {
        let req = dcerpc::build_request(opnum, stub);
        let resp = ops::pipe_transceive(conn, self.tree_id, self.fid, &req).await?;
        Ok(dcerpc::parse_response(&resp)?)
    }

    /// Resolve `sids` to `DOMAIN\name` (or a bare name/domain), one entry per input (`None` if the
    /// server could not map it).
    pub async fn lookup_sids(
        &self,
        conn: &mut Connection,
        sids: &[String],
    ) -> Result<Vec<Option<String>>, LsatError> {
        if sids.is_empty() {
            return Ok(Vec::new());
        }
        let stub = build_lookup_sids_stub(&self.policy, sids)?;
        let resp = self.call(conn, OPNUM_LSAR_LOOKUP_SIDS, &stub).await?;
        parse_lookup_sids_checked(&resp, sids.len())
    }

    /// `LsarClose` the policy handle, then close the pipe (best-effort).
    pub async fn close(self, conn: &mut Connection) {
        let _ = self.call(conn, OPNUM_LSAR_CLOSE, &self.policy).await;
        let _ = ops::close(conn, self.tree_id, self.fid).await;
    }
}

/// Convenience: resolve `sids` over a one-shot `lsarpc` pipe on the IPC$ tree, returning a map of
/// just the SIDs that resolved. Best-effort — an LSAT failure yields an error the caller can drop.
pub async fn resolve_sids(
    conn: &mut Connection,
    ipc_tree_id: u32,
    sids: &[String],
) -> Result<HashMap<String, String>, LsatError> {
    if sids.is_empty() {
        return Ok(HashMap::new());
    }
    let cli = LsarpcClient::open(conn, ipc_tree_id).await?;
    let names = cli.lookup_sids(conn, sids).await;
    cli.close(conn).await;
    let names = names?;
    let mut map = HashMap::new();
    for (sid, name) in sids.iter().zip(names) {
        if let Some(n) = name {
            map.insert(sid.clone(), n);
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_policy2_stub_shape() {
        let s = build_open_policy2_stub();
        assert_eq!(s.len(), 8 * 4); // SystemName + 6 ObjAttr DWORDs + DesiredAccess
        assert_eq!(
            u32::from_le_bytes([s[28], s[29], s[30], s[31]]),
            POLICY_LOOKUP_NAMES
        );
    }

    #[test]
    fn open_policy2_parse_handle_and_status() {
        let mut stub = vec![7u8; 20]; // handle
        stub.extend_from_slice(&0u32.to_le_bytes()); // status OK
        assert_eq!(parse_open_policy2(&stub).unwrap(), [7u8; 20]);

        let mut bad = vec![0u8; 20];
        bad.extend_from_slice(&0xC000_0022u32.to_le_bytes()); // STATUS_ACCESS_DENIED
        assert!(matches!(
            parse_open_policy2(&bad),
            Err(LsatError::Status(0xC000_0022))
        ));
    }

    #[test]
    fn encode_sid_layout() {
        let v = encode_sid("S-1-5-21-1-2-3-1126").unwrap();
        // 5 sub-authorities: 21, 1, 2, 3, 1126
        assert_eq!(u32::from_le_bytes([v[0], v[1], v[2], v[3]]), 5);
        assert_eq!(v[4], 1); // revision
        assert_eq!(v[5], 5); // sub-authority count
        assert_eq!(&v[6..12], &[0, 0, 0, 0, 0, 5]); // authority = 5, big-endian
        assert_eq!(u32::from_le_bytes([v[12], v[13], v[14], v[15]]), 21); // first subauth
                                                                          // last subauth = 1126
        let last = v.len() - 4;
        assert_eq!(
            u32::from_le_bytes([v[last], v[last + 1], v[last + 2], v[last + 3]]),
            1126
        );
        assert!(encode_sid("not-a-sid").is_none());
        assert!(encode_sid("S-1-5").is_none()); // no sub-authorities
    }

    #[test]
    fn lookup_sids_stub_has_handle_and_entries() {
        let handle = [9u8; 20];
        let sids = vec![
            "S-1-5-21-1-2-3-1126".to_string(),
            "S-1-5-21-1-2-3-513".into(),
        ];
        let s = build_lookup_sids_stub(&handle, &sids).unwrap();
        assert_eq!(&s[..20], &handle);
        assert_eq!(u32::from_le_bytes([s[20], s[21], s[22], s[23]]), 2); // Entries
    }

    /// Hand-build a spec-shaped `LsarLookupSids` OUT stub: one referenced domain "LAB", two
    /// translated names — a group `smlab_dom_users` (domain 0) and one Unknown — then status OK.
    fn out_stub() -> Vec<u8> {
        let mut p = Vec::new();
        let u16e = |p: &mut Vec<u8>, x: u16| p.extend_from_slice(&x.to_le_bytes());
        let u32e = |p: &mut Vec<u8>, x: u32| p.extend_from_slice(&x.to_le_bytes());
        // RPC_UNICODE_STRING buffer (conformant+varying, no NUL): max, offset, actual, units.
        let wbuf = |p: &mut Vec<u8>, s: &str| {
            let u: Vec<u16> = s.encode_utf16().collect();
            u32e(p, u.len() as u32);
            u32e(p, 0);
            u32e(p, u.len() as u32);
            for c in &u {
                p.extend_from_slice(&c.to_le_bytes());
            }
            while !p.len().is_multiple_of(4) {
                p.push(0);
            }
        };

        // ReferencedDomains
        u32e(&mut p, 0x0002_0000); // non-null list ptr
        u32e(&mut p, 1); // Entries
        u32e(&mut p, 0x0002_0004); // Domains array ptr
        u32e(&mut p, 32); // MaxEntries
        u32e(&mut p, 1); // array max_count
        let lab: Vec<u16> = "LAB".encode_utf16().collect();
        u16e(&mut p, (lab.len() * 2) as u16); // Name.Length (bytes)
        u16e(&mut p, (lab.len() * 2) as u16); // Name.MaximumLength
        u32e(&mut p, 0x0002_0008); // Name.Buffer ptr
        u32e(&mut p, 0x0002_000c); // Sid ptr
        wbuf(&mut p, "LAB"); // deferred Name buffer
                             // deferred domain SID: S-1-5-21-1-2-3 (3 subauths)
        u32e(&mut p, 3); // max_count
        p.push(1); // rev
        p.push(3); // sub count
        p.extend_from_slice(&[0, 0, 0, 0, 0, 5]); // authority
        u32e(&mut p, 1);
        u32e(&mut p, 2);
        u32e(&mut p, 3);

        // TranslatedNames
        u32e(&mut p, 2); // Entries
        u32e(&mut p, 0x0002_0010); // Names array ptr
        u32e(&mut p, 2); // array max_count
                         // element 0: group, domain 0
        u16e(&mut p, 2); // Use = SidTypeGroup
        let g: Vec<u16> = "smlab_dom_users".encode_utf16().collect();
        u16e(&mut p, (g.len() * 2) as u16);
        u16e(&mut p, (g.len() * 2) as u16);
        u16e(&mut p, 0); // NDR pad (Use+Length+MaxLength = 6 bytes → align the u32 ptr to 4)
        u32e(&mut p, 0x0002_0014); // Name.Buffer ptr
        u32e(&mut p, 0); // DomainIndex = 0
                         // element 1: unknown
        u16e(&mut p, 8); // Use = SidTypeUnknown
        u16e(&mut p, 0);
        u16e(&mut p, 0);
        u16e(&mut p, 0); // NDR pad
        u32e(&mut p, 0); // Name.Buffer = NULL
        u32e(&mut p, 0xffff_ffff); // DomainIndex = -1
                                   // deferred name buffers, element order (only element 0 has one)
        wbuf(&mut p, "smlab_dom_users");

        u32e(&mut p, 1); // MappedCount
        u32e(&mut p, 0); // status OK
        p
    }

    #[test]
    fn parse_translated_names_with_domain_prefix() {
        let (names, status) = parse_lookup_sids(&out_stub(), 2).unwrap();
        assert_eq!(status, 0);
        assert_eq!(names.len(), 2);
        assert_eq!(names[0].as_deref(), Some("LAB\\smlab_dom_users"));
        assert_eq!(names[1], None); // SidTypeUnknown → unmapped
    }

    #[test]
    fn none_mapped_status_yields_all_none() {
        // Minimal OUT: null ReferencedDomains, empty TranslatedNames, NONE_MAPPED status.
        let mut p = Vec::new();
        let u32e = |p: &mut Vec<u8>, x: u32| p.extend_from_slice(&x.to_le_bytes());
        u32e(&mut p, 0); // ReferencedDomains = NULL
        u32e(&mut p, 0); // TranslatedNames.Entries = 0
        u32e(&mut p, 0); // TranslatedNames.Names = NULL
        u32e(&mut p, 0); // MappedCount
        u32e(&mut p, STATUS_NONE_MAPPED);
        let got = parse_lookup_sids_checked(&p, 3).unwrap();
        assert_eq!(got, vec![None, None, None]);
    }
}
