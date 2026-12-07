//! MS-SRVS `NetrShareEnum` (opnum 15, level 1) over DCERPC: enumerate a host's shares
//! (netname, type, remark) using the pure-Rust SMB2 + DCERPC stack.
//!
//! Level 1 is readable by authenticated users; share security descriptors (level 502, admin)
//! come in a later increment. NDR is little-endian, 4-byte aligned.

use crate::dcerpc::{self, DceError};
use crate::ops;
use crate::session::SessionError;
use crate::transport::Connection;

/// srvsvc interface UUID (4b324fc8-1670-01d3-1278-5a47bf6ee188) v3.0, wire-encoded.
const SRVSVC_UUID: [u8; 16] = [
    0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88,
];
const SRVSVC_VER: u32 = 3;
const OPNUM_NETR_SHARE_ENUM: u16 = 15;
const OPNUM_NETR_SHARE_GET_INFO: u16 = 16;
const MAX_PREFERRED_LENGTH: u32 = 0xFFFF_FFFF;

use crate::wire::FileId;

#[derive(Debug, thiserror::Error)]
pub enum SrvError {
    #[error(transparent)]
    Session(#[from] SessionError),
    #[error("dcerpc: {0}")]
    Dce(#[from] DceError),
    #[error("NDR decode: {0}")]
    Ndr(&'static str),
    #[error("NetrShareEnum returned status 0x{0:08x}")]
    Status(u32),
}

/// A share from a level-1 enumeration.
#[derive(Debug, Clone)]
pub struct ShareInfo1 {
    pub netname: String,
    pub share_type: u32,
    pub remark: String,
}

impl ShareInfo1 {
    /// True for the special/admin share flag (STYPE_SPECIAL = 0x80000000) or hidden `$` shares.
    pub fn is_special(&self) -> bool {
        self.share_type & 0x8000_0000 != 0
    }
    /// The base type (strip the special/temporary flags).
    pub fn base_type(&self) -> u32 {
        self.share_type & 0x0000_00FF
    }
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
    fn u32(&mut self) -> Result<u32, SrvError> {
        self.align(4);
        let s = self
            .b
            .get(self.pos..self.pos + 4)
            .ok_or(SrvError::Ndr("u32 oob"))?;
        self.pos += 4;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], SrvError> {
        let s = self
            .b
            .get(self.pos..self.pos + n)
            .ok_or(SrvError::Ndr("bytes oob"))?;
        self.pos += n;
        Ok(s)
    }
    /// A conformant+varying wide string: max_count, offset, actual_count, then UTF-16 units.
    fn wstring(&mut self) -> Result<String, SrvError> {
        let _max = self.u32()?;
        let _off = self.u32()?;
        let actual = self.u32()? as usize;
        let bytes = actual
            .checked_mul(2)
            .and_then(|n| self.b.get(self.pos..self.pos + n))
            .ok_or(SrvError::Ndr("wstring oob"))?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        self.pos += actual * 2;
        // Drop a single trailing NUL if present.
        let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
        Ok(String::from_utf16_lossy(&units[..end]))
    }
}

/// Build the NDR IN stub for `NetrShareEnum` level 1 with a NULL ServerName and
/// MAX_PREFERRED_LENGTH (fetch all).
fn build_enum_stub() -> Vec<u8> {
    let mut s = Vec::new();
    let p32 = |s: &mut Vec<u8>, x: u32| s.extend_from_slice(&x.to_le_bytes());
    p32(&mut s, 0x0000_0000); // ServerName: unique ptr = NULL (local)
    p32(&mut s, 1); // SHARE_ENUM_STRUCT.Level = 1
    p32(&mut s, 1); // union switch = 1
    p32(&mut s, 0x0002_0000); // Level1 container: unique ptr (non-null referent)
    p32(&mut s, 0); // container.EntriesRead = 0
    p32(&mut s, 0x0000_0000); // container.Buffer = NULL (IN)
    p32(&mut s, MAX_PREFERRED_LENGTH); // PreferedMaximumLength
    p32(&mut s, 0x0002_0004); // ResumeHandle: unique ptr (non-null)
    p32(&mut s, 0); // *ResumeHandle = 0
    s
}

/// Parse the NDR OUT stub of `NetrShareEnum` level 1 → the shares.
fn parse_enum_stub(stub: &[u8]) -> Result<Vec<ShareInfo1>, SrvError> {
    let mut n = Ndr::new(stub);
    let _level = n.u32()?; // 1
    let _switch = n.u32()?; // 1
    let container_ref = n.u32()?;
    if container_ref == 0 {
        return Ok(Vec::new());
    }
    let entries = n.u32()? as usize; // EntriesRead
    let buffer_ref = n.u32()?;
    if buffer_ref == 0 || entries == 0 {
        // Still consume TotalEntries / resume / status best-effort, then return empty.
        return Ok(Vec::new());
    }
    let max_count = n.u32()? as usize; // conformant array size
    let count = entries.min(max_count);

    // Array of SHARE_INFO_1: (netname_ref, type, remark_ref) per element.
    let mut refs: Vec<(u32, u32, u32)> = Vec::with_capacity(count);
    for _ in 0..count {
        let netname_ref = n.u32()?;
        let stype = n.u32()?;
        let remark_ref = n.u32()?;
        refs.push((netname_ref, stype, remark_ref));
    }

    // Deferred string data, element order, netname then remark.
    let mut out = Vec::with_capacity(count);
    for (netname_ref, stype, remark_ref) in refs {
        let netname = if netname_ref != 0 {
            n.wstring()?
        } else {
            String::new()
        };
        let remark = if remark_ref != 0 {
            n.wstring()?
        } else {
            String::new()
        };
        out.push(ShareInfo1 {
            netname,
            share_type: stype,
            remark,
        });
    }
    Ok(out)
}

/// Build the NDR IN stub for `NetrShareGetInfo` level 502 for a single share.
fn build_get_info_502_stub(name: &str) -> Vec<u8> {
    let mut s = Vec::new();
    let p32 = |s: &mut Vec<u8>, x: u32| s.extend_from_slice(&x.to_le_bytes());
    p32(&mut s, 0); // ServerName: unique ptr = NULL
                    // NetName [in,string] (ref): conformant+varying wstring inline.
    let mut u: Vec<u16> = name.encode_utf16().collect();
    u.push(0);
    p32(&mut s, u.len() as u32); // max_count
    p32(&mut s, 0); // offset
    p32(&mut s, u.len() as u32); // actual_count
    for c in &u {
        s.extend_from_slice(&c.to_le_bytes());
    }
    while s.len() % 4 != 0 {
        s.push(0);
    }
    p32(&mut s, 502); // Level
    s
}

/// Parse the OUT stub of `NetrShareGetInfo` level 502, returning the raw security descriptor
/// bytes (empty if the server denied access / returned no SD).
fn parse_get_info_502_sd(stub: &[u8]) -> Result<Vec<u8>, SrvError> {
    let mut n = Ndr::new(stub);
    let _switch = n.u32()?; // 502
    let info_ptr = n.u32()?;
    if info_ptr == 0 {
        return Ok(Vec::new()); // NULL => access denied or no info
    }
    // SHARE_INFO_502 members (pointers deferred).
    let netname_ref = n.u32()?;
    let _type = n.u32()?;
    let remark_ref = n.u32()?;
    let _permissions = n.u32()?;
    let _max_uses = n.u32()?;
    let _current_uses = n.u32()?;
    let path_ref = n.u32()?;
    let passwd_ref = n.u32()?;
    let sd_len = n.u32()? as usize; // reserved = SD length in bytes
    let sd_ref = n.u32()?;
    // Deferred strings, member order.
    if netname_ref != 0 {
        let _ = n.wstring()?;
    }
    if remark_ref != 0 {
        let _ = n.wstring()?;
    }
    if path_ref != 0 {
        let _ = n.wstring()?;
    }
    if passwd_ref != 0 {
        let _ = n.wstring()?;
    }
    if sd_ref == 0 || sd_len == 0 {
        return Ok(Vec::new());
    }
    // Security descriptor: conformant byte array (max_count then the bytes).
    let _max = n.u32()?;
    Ok(n.bytes(sd_len)?.to_vec())
}

/// A DCERPC client bound to `srvsvc` over an open pipe. Reuses one pipe + bind for many calls.
pub struct SrvsvcClient {
    tree_id: u32,
    fid: FileId,
}

impl SrvsvcClient {
    /// Open `\srvsvc` on the IPC$ tree and bind to the interface.
    pub async fn open(conn: &mut Connection, ipc_tree_id: u32) -> Result<SrvsvcClient, SrvError> {
        let fid = ops::create_pipe(conn, ipc_tree_id, "srvsvc").await?;
        let bind = dcerpc::build_bind(&SRVSVC_UUID, SRVSVC_VER);
        let ack = ops::pipe_transceive(conn, ipc_tree_id, fid, &bind).await?;
        dcerpc::check_bind_ack(&ack)?;
        Ok(SrvsvcClient {
            tree_id: ipc_tree_id,
            fid,
        })
    }

    async fn call(
        &self,
        conn: &mut Connection,
        opnum: u16,
        stub: &[u8],
    ) -> Result<Vec<u8>, SrvError> {
        let req = dcerpc::build_request(opnum, stub);
        let resp = ops::pipe_transceive(conn, self.tree_id, self.fid, &req).await?;
        Ok(dcerpc::parse_response(&resp)?)
    }

    /// Enumerate shares (level 1).
    pub async fn enum_shares(&self, conn: &mut Connection) -> Result<Vec<ShareInfo1>, SrvError> {
        let stub = self
            .call(conn, OPNUM_NETR_SHARE_ENUM, &build_enum_stub())
            .await?;
        parse_enum_stub(&stub)
    }

    /// Fetch a share's DACL (level 502; requires admin). Empty if denied.
    pub async fn share_dacl(
        &self,
        conn: &mut Connection,
        name: &str,
    ) -> Result<Vec<crate::sd::Ace>, SrvError> {
        let stub = self
            .call(
                conn,
                OPNUM_NETR_SHARE_GET_INFO,
                &build_get_info_502_stub(name),
            )
            .await?;
        let sd = parse_get_info_502_sd(&stub)?;
        if sd.is_empty() {
            return Ok(Vec::new());
        }
        crate::sd::parse_dacl(&sd).map_err(|_| SrvError::Ndr("security descriptor parse"))
    }

    /// Close the pipe (best-effort).
    pub async fn close(self, conn: &mut Connection) {
        let _ = ops::close(conn, self.tree_id, self.fid).await;
    }
}

/// Convenience: enumerate shares on a host behind `conn` over a one-shot pipe.
pub async fn enum_shares(
    conn: &mut Connection,
    ipc_tree_id: u32,
) -> Result<Vec<ShareInfo1>, SrvError> {
    let cli = SrvsvcClient::open(conn, ipc_tree_id).await?;
    let shares = cli.enum_shares(conn).await;
    cli.close(conn).await;
    shares
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_is_well_formed() {
        let s = build_enum_stub();
        assert_eq!(s.len(), 9 * 4);
        assert_eq!(u32::from_le_bytes([s[4], s[5], s[6], s[7]]), 1); // Level
    }

    #[test]
    fn parse_two_shares() {
        // Hand-build a minimal NDR OUT stub with two shares: "IPC$"(type 3) and "data"(type 0).
        let mut p = Vec::new();
        let u32e = |p: &mut Vec<u8>, x: u32| p.extend_from_slice(&x.to_le_bytes());
        let wstr = |p: &mut Vec<u8>, s: &str| {
            let mut u: Vec<u16> = s.encode_utf16().collect();
            u.push(0);
            u32e(p, u.len() as u32); // max
            u32e(p, 0); // offset
            u32e(p, u.len() as u32); // actual
            for c in &u {
                p.extend_from_slice(&c.to_le_bytes());
            }
            while !p.len().is_multiple_of(4) {
                p.push(0);
            }
        };
        u32e(&mut p, 1); // Level
        u32e(&mut p, 1); // switch
        u32e(&mut p, 0x20000); // container ref
        u32e(&mut p, 2); // EntriesRead
        u32e(&mut p, 0x20004); // Buffer ref
        u32e(&mut p, 2); // max_count
                         // elements
        u32e(&mut p, 0x20008); // netname ref
        u32e(&mut p, 3); // type
        u32e(&mut p, 0x2000c); // remark ref
        u32e(&mut p, 0x20010); // netname ref
        u32e(&mut p, 0); // type
        u32e(&mut p, 0x20014); // remark ref
                               // deferred strings
        wstr(&mut p, "IPC$");
        wstr(&mut p, "Remote IPC");
        wstr(&mut p, "data");
        wstr(&mut p, "");
        let shares = parse_enum_stub(&p).unwrap();
        assert_eq!(shares.len(), 2);
        assert_eq!(shares[0].netname, "IPC$");
        assert_eq!(shares[0].share_type, 3);
        assert_eq!(shares[0].remark, "Remote IPC");
        assert_eq!(shares[1].netname, "data");
        assert_eq!(shares[1].remark, "");
    }
}
