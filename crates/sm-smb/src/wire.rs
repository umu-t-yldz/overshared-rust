//! Byte-accurate SMB2 wire primitives: a bounds-checked little-endian reader/writer, the
//! Direct-TCP transport framing, the SMB2 packet header, and the NEGOTIATE request/response.
//!
//! All structures follow [MS-SMB2]. This layer is runtime-free (no async, no I/O): it turns
//! messages into bytes and back so it can be unit-tested and fuzzed in isolation. The async
//! transport and the authenticated session are layered on top in later modules.

use std::io::{Read, Write};

/// `0xFE 'S' 'M' 'B'` — the SMB2 protocol id.
pub const SMB2_MAGIC: [u8; 4] = [0xFE, 0x53, 0x4D, 0x42];
/// Fixed SMB2 header size.
pub const HEADER_LEN: usize = 64;

#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("buffer truncated: needed {needed} more byte(s) at offset {offset}")]
    Truncated { offset: usize, needed: usize },
    #[error("bad SMB2 magic")]
    BadMagic,
    #[error("unexpected structure size: got {got}, expected {expected}")]
    BadStructureSize { got: u16, expected: u16 },
    #[error("field out of bounds: {0}")]
    OutOfBounds(&'static str),
    #[error("transport frame too large: {0} bytes")]
    FrameTooLarge(usize),
}

type Result<T> = std::result::Result<T, WireError>;

// ---------------------------------------------------------------------------------------------
// Little-endian cursor
// ---------------------------------------------------------------------------------------------

/// A bounds-checked little-endian reader over a byte slice.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }
    pub fn pos(&self) -> usize {
        self.pos
    }
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(WireError::Truncated {
                offset: self.pos,
                needed: n - self.remaining(),
            });
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    pub fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        self.take(n)
    }
    pub fn array16(&mut self) -> Result<[u8; 16]> {
        let b = self.take(16)?;
        let mut a = [0u8; 16];
        a.copy_from_slice(b);
        Ok(a)
    }
    pub fn skip(&mut self, n: usize) -> Result<()> {
        self.take(n)?;
        Ok(())
    }
    /// Full underlying buffer (for slicing by absolute offset, e.g. security buffers).
    pub fn full(&self) -> &'a [u8] {
        self.buf
    }
}

/// A little-endian writer backed by a `Vec<u8>`.
#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Writer { buf: Vec::new() }
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    pub fn bytes(&mut self, v: &[u8]) {
        self.buf.extend_from_slice(v);
    }
    pub fn zeros(&mut self, n: usize) {
        self.buf.resize(self.buf.len() + n, 0);
    }
    /// Pad with zero bytes until the length is a multiple of `align`.
    pub fn align(&mut self, align: usize) {
        while !self.buf.len().is_multiple_of(align) {
            self.buf.push(0);
        }
    }
    /// Overwrite `len` bytes at `offset` (used to backfill offsets/lengths).
    pub fn patch(&mut self, offset: usize, data: &[u8]) {
        self.buf[offset..offset + data.len()].copy_from_slice(data);
    }
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

// ---------------------------------------------------------------------------------------------
// Direct-TCP transport framing  (MS-SMB2 2.1)
// ---------------------------------------------------------------------------------------------

/// Max SMB2 message size we will frame/accept (24-bit length field; capped well below it).
pub const MAX_FRAME: usize = 16 * 1024 * 1024;

/// Prepend the 4-byte Direct-TCP length header (`0x00` + 24-bit big-endian length) and write
/// the whole frame to `w`.
pub fn write_frame<W: Write>(w: &mut W, msg: &[u8]) -> Result<()> {
    if msg.len() > MAX_FRAME {
        return Err(WireError::FrameTooLarge(msg.len()));
    }
    let n = msg.len() as u32;
    let hdr = [0x00, (n >> 16) as u8, (n >> 8) as u8, n as u8];
    w.write_all(&hdr)
        .map_err(|_| WireError::OutOfBounds("frame header write"))?;
    w.write_all(msg)
        .map_err(|_| WireError::OutOfBounds("frame body write"))?;
    Ok(())
}

/// Read one Direct-TCP framed SMB2 message from `r`.
pub fn read_frame<R: Read>(r: &mut R) -> Result<Vec<u8>> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).map_err(|_| WireError::Truncated {
        offset: 0,
        needed: 4,
    })?;
    let len = ((hdr[1] as usize) << 16) | ((hdr[2] as usize) << 8) | hdr[3] as usize;
    if len > MAX_FRAME {
        return Err(WireError::FrameTooLarge(len));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).map_err(|_| WireError::Truncated {
        offset: 4,
        needed: len,
    })?;
    Ok(body)
}

// ---------------------------------------------------------------------------------------------
// SMB2 commands & header
// ---------------------------------------------------------------------------------------------

/// SMB2 command codes (MS-SMB2 2.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Command {
    Negotiate = 0x0000,
    SessionSetup = 0x0001,
    Logoff = 0x0002,
    TreeConnect = 0x0003,
    TreeDisconnect = 0x0004,
    Create = 0x0005,
    Close = 0x0006,
    Read = 0x0008,
    Write = 0x0009,
    Ioctl = 0x000B,
    QueryDirectory = 0x000E,
    QueryInfo = 0x0010,
}

impl Command {
    pub fn from_u16(v: u16) -> Option<Command> {
        use Command::*;
        Some(match v {
            0x0000 => Negotiate,
            0x0001 => SessionSetup,
            0x0002 => Logoff,
            0x0003 => TreeConnect,
            0x0004 => TreeDisconnect,
            0x0005 => Create,
            0x0006 => Close,
            0x0008 => Read,
            0x0009 => Write,
            0x000B => Ioctl,
            0x000E => QueryDirectory,
            0x0010 => QueryInfo,
            _ => return None,
        })
    }
}

/// Header flags (MS-SMB2 2.2.1.2).
pub mod flags {
    pub const SERVER_TO_REDIR: u32 = 0x0000_0001;
    pub const ASYNC_COMMAND: u32 = 0x0000_0002;
    pub const RELATED_OPERATIONS: u32 = 0x0000_0004;
    pub const SIGNED: u32 = 0x0000_0008;
    pub const PRIORITY_MASK: u32 = 0x0000_0070;
    pub const DFS_OPERATION: u32 = 0x1000_0000;
    pub const REPLAY_OPERATION: u32 = 0x2000_0000;
}

/// SMB2 dialect revisions.
pub mod dialect {
    pub const SMB_2_0_2: u16 = 0x0202;
    pub const SMB_2_1_0: u16 = 0x0210;
    pub const SMB_3_0_0: u16 = 0x0300;
    pub const SMB_3_0_2: u16 = 0x0302;
    pub const SMB_3_1_1: u16 = 0x0311;
}

/// The 64-byte synchronous SMB2 packet header (MS-SMB2 2.2.1.2).
#[derive(Debug, Clone)]
pub struct Header {
    pub command: u16,
    pub credit_charge: u16,
    /// Request: ChannelSequence+Reserved (sent as 0). Response: NTSTATUS.
    pub status: u32,
    pub credit_req_resp: u16,
    pub flags: u32,
    pub next_command: u32,
    pub message_id: u64,
    pub tree_id: u32,
    pub session_id: u64,
    pub signature: [u8; 16],
}

impl Header {
    pub fn request(command: Command, message_id: u64) -> Self {
        Header {
            command: command as u16,
            credit_charge: 1,
            status: 0,
            credit_req_resp: 1,
            flags: 0,
            next_command: 0,
            message_id,
            tree_id: 0,
            session_id: 0,
            signature: [0u8; 16],
        }
    }

    pub fn encode(&self, w: &mut Writer) {
        w.bytes(&SMB2_MAGIC);
        w.u16(HEADER_LEN as u16); // StructureSize
        w.u16(self.credit_charge);
        w.u32(self.status);
        w.u16(self.command);
        w.u16(self.credit_req_resp);
        w.u32(self.flags);
        w.u32(self.next_command);
        w.u64(self.message_id);
        w.u32(0); // Reserved (ProcessId)
        w.u32(self.tree_id);
        w.u64(self.session_id);
        w.bytes(&self.signature);
    }

    pub fn parse(r: &mut Reader) -> Result<Header> {
        let magic = r.bytes(4)?;
        if magic != SMB2_MAGIC {
            return Err(WireError::BadMagic);
        }
        let ssize = r.u16()?;
        if ssize != HEADER_LEN as u16 {
            return Err(WireError::BadStructureSize {
                got: ssize,
                expected: HEADER_LEN as u16,
            });
        }
        let credit_charge = r.u16()?;
        let status = r.u32()?;
        let command = r.u16()?;
        let credit_req_resp = r.u16()?;
        let flags = r.u32()?;
        let next_command = r.u32()?;
        let message_id = r.u64()?;
        let _reserved = r.u32()?;
        let tree_id = r.u32()?;
        let session_id = r.u64()?;
        let signature = r.array16()?;
        Ok(Header {
            command,
            credit_charge,
            status,
            credit_req_resp,
            flags,
            next_command,
            message_id,
            tree_id,
            session_id,
            signature,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// NEGOTIATE  (MS-SMB2 2.2.3 / 2.2.4)
// ---------------------------------------------------------------------------------------------

pub mod security_mode {
    pub const SIGNING_ENABLED: u16 = 0x0001;
    pub const SIGNING_REQUIRED: u16 = 0x0002;
}

/// SMB2 global capability flags (MS-SMB2 2.2.3).
pub mod cap {
    /// The client/server supports multi-credit (large MTU) operations: READ/WRITE/IOCTL above
    /// 64 KiB, bounded by the peer's MaxReadSize/MaxWriteSize. Honoured for dialect 2.1.0+.
    pub const LARGE_MTU: u32 = 0x0000_0004;
}

/// A NEGOTIATE request body. When 3.1.1 is offered (the default), a Preauth-Integrity
/// Capabilities negotiate context (SHA-512) is appended, which MS-SMB2 requires for that dialect.
#[derive(Debug, Clone)]
pub struct NegotiateRequest {
    pub dialects: Vec<u16>,
    pub security_mode: u16,
    pub capabilities: u32,
    pub client_guid: [u8; 16],
    /// Salt for the SMB 3.1.1 preauth-integrity context. When non-empty *and* 3.1.1 is in
    /// `dialects`, [`encode`](Self::encode) emits the negotiate context; otherwise it writes the
    /// legacy (<=3.0.2) body with a zero ClientStartTime.
    pub preauth_salt: Vec<u8>,
}

impl NegotiateRequest {
    /// Default client offer: 2.0.2 .. 3.1.1, signing enabled, with a random 32-byte salt for the
    /// 3.1.1 preauth-integrity context.
    pub fn new(client_guid: [u8; 16]) -> Self {
        let mut salt = [0u8; 32];
        // The salt need not be secret, only present and varied; a failure here is non-fatal.
        getrandom::getrandom(&mut salt).ok();
        NegotiateRequest {
            dialects: vec![
                dialect::SMB_2_0_2,
                dialect::SMB_2_1_0,
                dialect::SMB_3_0_0,
                dialect::SMB_3_0_2,
                dialect::SMB_3_1_1,
            ],
            security_mode: security_mode::SIGNING_ENABLED,
            // Advertise large-MTU so the server grants READs above 64 KiB (it is ignored by
            // 2.0.2, honoured from 2.1.0 on).
            capabilities: cap::LARGE_MTU,
            client_guid,
            preauth_salt: salt.to_vec(),
        }
    }

    /// Whether this offer carries the SMB 3.1.1 preauth-integrity negotiate context.
    pub fn offers_311(&self) -> bool {
        !self.preauth_salt.is_empty() && self.dialects.contains(&dialect::SMB_3_1_1)
    }

    /// Encode body (the caller prepends the 64-byte SMB2 header). Negotiate-context offsets are
    /// written relative to the start of that header.
    pub fn encode(&self, w: &mut Writer) {
        let offers_311 = self.offers_311();
        w.u16(36); // StructureSize (fixed part, per spec, even though dialects follow)
        w.u16(self.dialects.len() as u16);
        w.u16(self.security_mode);
        w.u16(0); // Reserved
        w.u32(self.capabilities);
        w.bytes(&self.client_guid);
        // For 3.1.1 this 8-byte slot becomes NegotiateContextOffset(4)+Count(2)+Reserved2(2);
        // otherwise it is ClientStartTime (0).
        let ctx_off_field = w.len();
        if offers_311 {
            w.u32(0); // NegotiateContextOffset — patched once the context position is known
            w.u16(2); // NegotiateContextCount: preauth-integrity + encryption
            w.u16(0); // Reserved2
        } else {
            w.u64(0); // ClientStartTime
        }
        for d in &self.dialects {
            w.u16(*d);
        }
        if offers_311 {
            // Contexts are 8-byte aligned from the message start; the header is 64 bytes (a
            // multiple of 8), so aligning the body length to 8 aligns the absolute offset too.
            w.align(8);
            let ctx_start = w.len();
            w.patch(
                ctx_off_field,
                &((HEADER_LEN + ctx_start) as u32).to_le_bytes(),
            );
            // Context 1 — SMB2_PREAUTH_INTEGRITY_CAPABILITIES (MS-SMB2 2.2.3.1.1), type 0x0001.
            let salt = &self.preauth_salt;
            let data_len = 2 + 2 + 2 + salt.len(); // HashAlgCount + SaltLength + 1 algo + salt
            w.u16(0x0001); // ContextType
            w.u16(data_len as u16); // DataLength
            w.u32(0); // Reserved
            w.u16(1); // HashAlgorithmCount
            w.u16(salt.len() as u16); // SaltLength
            w.u16(0x0001); // HashAlgorithm[0] = SHA-512 (the only defined value)
            w.bytes(salt);
            // Context 2 — SMB2_ENCRYPTION_CAPABILITIES (MS-SMB2 2.2.3.1.2), type 0x0002. Advertise
            // AES-128-GCM so the server will encrypt once we turn encryption on. Each context is
            // 8-byte aligned from the message start.
            w.align(8);
            w.u16(0x0002); // ContextType
            w.u16(2 + 2); // DataLength = CipherCount(2) + one cipher id(2)
            w.u32(0); // Reserved
            w.u16(1); // CipherCount
            w.u16(crate::crypt::CIPHER_AES128_GCM); // AES-128-GCM
        }
    }
}

/// Parsed NEGOTIATE response (MS-SMB2 2.2.4). `security_buffer` is the server's SPNEGO token.
#[derive(Debug, Clone)]
pub struct NegotiateResponse {
    pub security_mode: u16,
    pub dialect: u16,
    pub server_guid: [u8; 16],
    pub capabilities: u32,
    pub max_transact: u32,
    pub max_read: u32,
    pub max_write: u32,
    pub security_buffer: Vec<u8>,
    /// Cipher the server selected in its SMB2_ENCRYPTION_CAPABILITIES context (0 if none / not
    /// 3.1.1). [`crate::crypt::CIPHER_AES128_GCM`] when GCM was agreed.
    pub cipher: u16,
}

impl NegotiateResponse {
    /// Parse from a full SMB2 message (header + body). Security-buffer offset is from the start
    /// of the SMB2 header.
    pub fn parse(msg: &[u8]) -> Result<NegotiateResponse> {
        let mut r = Reader::new(msg);
        let _hdr = Header::parse(&mut r)?;
        let ssize = r.u16()?;
        if ssize != 65 {
            return Err(WireError::BadStructureSize {
                got: ssize,
                expected: 65,
            });
        }
        let security_mode = r.u16()?;
        let dialect = r.u16()?;
        let neg_ctx_count = r.u16()? as usize;
        let server_guid = r.array16()?;
        let capabilities = r.u32()?;
        let max_transact = r.u32()?;
        let max_read = r.u32()?;
        let max_write = r.u32()?;
        let _system_time = r.u64()?;
        let _server_start = r.u64()?;
        let sec_off = r.u16()? as usize;
        let sec_len = r.u16()? as usize;
        let neg_ctx_off = r.u32()? as usize;
        let full = r.full();
        if sec_off
            .checked_add(sec_len)
            .is_none_or(|end| end > full.len())
        {
            return Err(WireError::OutOfBounds("negotiate security buffer"));
        }
        let security_buffer = full[sec_off..sec_off + sec_len].to_vec();
        let cipher = parse_negotiate_cipher(full, dialect, neg_ctx_count, neg_ctx_off);
        Ok(NegotiateResponse {
            security_mode,
            dialect,
            server_guid,
            capabilities,
            max_transact,
            max_read,
            max_write,
            security_buffer,
            cipher,
        })
    }
}

/// Scan the NEGOTIATE response's negotiate-context list for the SMB2_ENCRYPTION_CAPABILITIES
/// context (type 0x0002) and return the single cipher the server selected, or 0 if absent. Each
/// context is `ContextType(2) + DataLength(2) + Reserved(4) + Data[DataLength]`, 8-byte aligned
/// from the message start (MS-SMB2 2.2.4). Bounds-checked; malformed input just yields 0.
fn parse_negotiate_cipher(full: &[u8], dialect: u16, count: usize, mut pos: usize) -> u16 {
    if dialect != dialect::SMB_3_1_1 || count == 0 || pos < HEADER_LEN {
        return 0;
    }
    for _ in 0..count {
        if pos + 8 > full.len() {
            break;
        }
        let ctype = u16::from_le_bytes([full[pos], full[pos + 1]]);
        let dlen = u16::from_le_bytes([full[pos + 2], full[pos + 3]]) as usize;
        let data = pos + 8;
        if data + dlen > full.len() {
            break;
        }
        // SMB2_ENCRYPTION_CAPABILITIES: CipherCount(2) then the selected Cipher(2).
        if ctype == 0x0002 && dlen >= 4 {
            return u16::from_le_bytes([full[data + 2], full[data + 3]]);
        }
        pos = (data + dlen + 7) & !7; // next context, 8-byte aligned
    }
    0
}

// ---------------------------------------------------------------------------------------------
// SESSION_SETUP  (MS-SMB2 2.2.5 / 2.2.6)
// ---------------------------------------------------------------------------------------------

/// NTSTATUS values we branch on.
pub mod status {
    pub const SUCCESS: u32 = 0x0000_0000;
    /// Interim async response: the server will follow up with the real response (MS-SMB2 3.3.4.1).
    pub const PENDING: u32 = 0x0000_0103;
    pub const MORE_PROCESSING_REQUIRED: u32 = 0xC000_0016;
    pub const LOGON_FAILURE: u32 = 0xC000_006D;
    pub const ACCESS_DENIED: u32 = 0xC000_0022;
    pub const USER_SESSION_DELETED: u32 = 0xC000_00DF;
}

/// SESSION_SETUP request (2.2.5). The security buffer carries the GSS/NTLM token.
pub struct SessionSetupRequest<'a> {
    pub security_mode: u8,
    pub security_buffer: &'a [u8],
}

impl SessionSetupRequest<'_> {
    pub fn encode(&self, w: &mut Writer) {
        // Fixed part is 24 bytes (StructureSize announces 25 per SMB2 convention). The security
        // buffer follows at HEADER_LEN + 24 from the start of the SMB2 header.
        const SEC_OFFSET: u16 = HEADER_LEN as u16 + 24;
        w.u16(25); // StructureSize
        w.u8(0); // Flags
        w.u8(self.security_mode);
        w.u32(0); // Capabilities
        w.u32(0); // Channel
        w.u16(SEC_OFFSET); // SecurityBufferOffset
        w.u16(self.security_buffer.len() as u16); // SecurityBufferLength
        w.u64(0); // PreviousSessionId
        w.bytes(self.security_buffer);
    }
}

/// Parsed SESSION_SETUP response (2.2.6). The session id is in the SMB2 header, not here.
#[derive(Debug, Clone)]
pub struct SessionSetupResponse {
    pub session_flags: u16,
    pub security_buffer: Vec<u8>,
}

impl SessionSetupResponse {
    pub fn parse(msg: &[u8]) -> Result<SessionSetupResponse> {
        let mut r = Reader::new(msg);
        let _hdr = Header::parse(&mut r)?;
        let ssize = r.u16()?;
        if ssize != 9 {
            return Err(WireError::BadStructureSize {
                got: ssize,
                expected: 9,
            });
        }
        let session_flags = r.u16()?;
        let sec_off = r.u16()? as usize;
        let sec_len = r.u16()? as usize;
        let full = r.full();
        let security_buffer = if sec_len == 0 {
            Vec::new()
        } else {
            full.get(sec_off..sec_off + sec_len)
                .ok_or(WireError::OutOfBounds("session-setup security buffer"))?
                .to_vec()
        };
        Ok(SessionSetupResponse {
            session_flags,
            security_buffer,
        })
    }
}

/// Read just the header status + session id from a received message (for branching).
pub fn peek_status_session(msg: &[u8]) -> Result<(u32, u64)> {
    let mut r = Reader::new(msg);
    let h = Header::parse(&mut r)?;
    Ok((h.status, h.session_id))
}

/// Read the full header of a received message.
pub fn peek_header(msg: &[u8]) -> Result<Header> {
    let mut r = Reader::new(msg);
    Header::parse(&mut r)
}

/// Encode a string as UTF-16LE (SMB2 paths, names).
pub fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

// ---------------------------------------------------------------------------------------------
// TREE_CONNECT  (MS-SMB2 2.2.9 / 2.2.10)
// ---------------------------------------------------------------------------------------------

/// Share types in a TREE_CONNECT response.
pub mod share_type {
    pub const DISK: u8 = 0x01;
    pub const PIPE: u8 = 0x02;
    pub const PRINT: u8 = 0x03;
}

/// TREE_CONNECT request (2.2.9). `path_utf16` is the full UNC (`\\host\share`) in UTF-16LE.
pub struct TreeConnectRequest<'a> {
    pub path_utf16: &'a [u8],
}

impl TreeConnectRequest<'_> {
    pub fn encode(&self, w: &mut Writer) {
        const PATH_OFFSET: u16 = HEADER_LEN as u16 + 8; // fixed part is 8 bytes
        w.u16(9); // StructureSize
        w.u16(0); // Flags/Reserved (0 for <3.1.1)
        w.u16(PATH_OFFSET);
        w.u16(self.path_utf16.len() as u16);
        w.bytes(self.path_utf16);
    }
}

/// `SMB2_SHAREFLAG_ENCRYPT_DATA` (MS-SMB2 2.2.10): the share requires every message on its tree to
/// be encrypted. A client that sees it must turn on SMB3 encryption before further I/O.
pub const SHAREFLAG_ENCRYPT_DATA: u32 = 0x0000_8000;

/// Parsed TREE_CONNECT response (2.2.10). The tree id is in the SMB2 header.
#[derive(Debug, Clone)]
pub struct TreeConnectResponse {
    pub share_type: u8,
    pub share_flags: u32,
    pub capabilities: u32,
    pub maximal_access: u32,
}

impl TreeConnectResponse {
    pub fn parse(msg: &[u8]) -> Result<TreeConnectResponse> {
        let mut r = Reader::new(msg);
        let _hdr = Header::parse(&mut r)?;
        let ssize = r.u16()?;
        if ssize != 16 {
            return Err(WireError::BadStructureSize {
                got: ssize,
                expected: 16,
            });
        }
        let share_type = r.u8()?;
        let _reserved = r.u8()?;
        let share_flags = r.u32()?;
        let capabilities = r.u32()?;
        let maximal_access = r.u32()?;
        Ok(TreeConnectResponse {
            share_type,
            share_flags,
            capabilities,
            maximal_access,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// CREATE / IOCTL / CLOSE  (MS-SMB2 2.2.13/14, 2.2.31/32, 2.2.15/16) — enough for named pipes
// ---------------------------------------------------------------------------------------------

/// `FSCTL_PIPE_TRANSCEIVE` — write a request to and read a response from a pipe in one IOCTL.
pub const FSCTL_PIPE_TRANSCEIVE: u32 = 0x0011_C017;
/// Partial-data status (output buffer too small); treated as success with truncation.
pub const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;

/// An SMB2 file handle (persistent + volatile).
pub type FileId = [u8; 16];

/// CREATE request to open a named pipe (e.g. `srvsvc`) on an IPC$ tree.
pub struct CreatePipeRequest<'a> {
    pub name_utf16: &'a [u8],
}

impl CreatePipeRequest<'_> {
    pub fn encode(&self, w: &mut Writer) {
        const NAME_OFFSET: u16 = HEADER_LEN as u16 + 56; // fixed part is 56 bytes
        w.u16(57); // StructureSize
        w.u8(0); // SecurityFlags
        w.u8(0); // RequestedOplockLevel = none
        w.u32(2); // ImpersonationLevel = Impersonation
        w.u64(0); // SmbCreateFlags
        w.u64(0); // Reserved
        w.u32(0x0012_019F); // DesiredAccess (read/write/execute on the pipe)
        w.u32(0); // FileAttributes
        w.u32(3); // ShareAccess = READ | WRITE
        w.u32(1); // CreateDisposition = FILE_OPEN
        w.u32(0); // CreateOptions
        w.u16(NAME_OFFSET);
        w.u16(self.name_utf16.len() as u16);
        w.u32(0); // CreateContextsOffset
        w.u32(0); // CreateContextsLength
        w.bytes(self.name_utf16);
    }
}

/// Extract the FileId from a CREATE response (2.2.14).
pub fn parse_create_file_id(msg: &[u8]) -> Result<FileId> {
    let mut r = Reader::new(msg);
    let _hdr = Header::parse(&mut r)?;
    let ssize = r.u16()?;
    if ssize != 89 {
        return Err(WireError::BadStructureSize {
            got: ssize,
            expected: 89,
        });
    }
    // Skip to FileId: Oplock(1)+Flags(1)+CreateAction(4)+4 timestamps(32)+Alloc(8)+EoF(8)
    // +FileAttributes(4)+Reserved2(4) = 62 bytes after StructureSize.
    r.skip(62)?;
    r.array16()
}

/// IOCTL request (2.2.31), used with `FSCTL_PIPE_TRANSCEIVE`.
pub struct IoctlRequest<'a> {
    pub ctl_code: u32,
    pub file_id: FileId,
    pub input: &'a [u8],
    pub max_output: u32,
}

impl IoctlRequest<'_> {
    pub fn encode(&self, w: &mut Writer) {
        const INPUT_OFFSET: u32 = HEADER_LEN as u32 + 56; // fixed part is 56 bytes
        w.u16(57); // StructureSize
        w.u16(0); // Reserved
        w.u32(self.ctl_code);
        w.bytes(&self.file_id);
        w.u32(INPUT_OFFSET);
        w.u32(self.input.len() as u32);
        w.u32(0); // MaxInputResponse
        w.u32(0); // OutputOffset
        w.u32(0); // OutputCount
        w.u32(self.max_output);
        w.u32(1); // Flags = SMB2_0_IOCTL_IS_FSCTL
        w.u32(0); // Reserved2
        w.bytes(self.input);
    }
}

/// Extract the output buffer from an IOCTL response (2.2.32). Returns `(status, output)`.
pub fn parse_ioctl_output(msg: &[u8]) -> Result<(u32, Vec<u8>)> {
    let mut r = Reader::new(msg);
    let hdr = Header::parse(&mut r)?;
    let ssize = r.u16()?;
    if ssize == 9 {
        // SMB2 ERROR response (StructureSize 9) — or an interim/async response — carries no IOCTL
        // output; the reason is in the header status. Surface it so the caller can branch on it
        // (e.g. STATUS_PENDING, STATUS_ACCESS_DENIED) instead of failing opaquely on the size.
        return Ok((hdr.status, Vec::new()));
    }
    if ssize != 49 {
        return Err(WireError::BadStructureSize {
            got: ssize,
            expected: 49,
        });
    }
    r.skip(2)?; // Reserved
    r.skip(4)?; // CtlCode
    r.skip(16)?; // FileId
    r.skip(4)?; // InputOffset
    r.skip(4)?; // InputCount
    let out_off = r.u32()? as usize;
    let out_cnt = r.u32()? as usize;
    let full = r.full();
    let output = if out_cnt == 0 {
        Vec::new()
    } else {
        full.get(out_off..out_off + out_cnt)
            .ok_or(WireError::OutOfBounds("ioctl output buffer"))?
            .to_vec()
    };
    Ok((hdr.status, output))
}

/// CREATE option/access/disposition constants (MS-SMB2 / MS-DTYP).
pub mod create {
    pub const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
    pub const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
    pub const DISPOSITION_OPEN: u32 = 1;
    pub const SHARE_RWD: u32 = 0x0000_0007; // READ | WRITE | DELETE
                                            // Desired-access bits.
    pub const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;
    pub const FILE_READ_DATA: u32 = 0x0000_0001;
    pub const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    /// Read the object's security descriptor (DACL/owner/group) — required in DesiredAccess for a
    /// QUERY_INFO SECURITY on the handle, or the server returns STATUS_ACCESS_DENIED.
    pub const READ_CONTROL: u32 = 0x0002_0000;
    /// Read the SACL — needs `SeSecurityPrivilege`; not requested by default (SACL is skipped).
    pub const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
}

/// `STATUS_NO_MORE_FILES` — end of a directory enumeration.
pub const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;
/// `FileDirectoryInformation` class for QUERY_DIRECTORY.
pub const FILE_DIRECTORY_INFORMATION: u8 = 1;
/// `SMB2_RESTART_SCANS` flag for the first QUERY_DIRECTORY call.
pub const SMB2_RESTART_SCANS: u8 = 0x01;

/// General CREATE request (2.2.13). `name_utf16` is relative to the share root (empty = root).
pub struct CreateRequest<'a> {
    pub desired_access: u32,
    pub file_attributes: u32,
    pub share_access: u32,
    pub create_disposition: u32,
    pub create_options: u32,
    pub name_utf16: &'a [u8],
}

impl CreateRequest<'_> {
    pub fn encode(&self, w: &mut Writer) {
        const NAME_OFFSET: u16 = HEADER_LEN as u16 + 56;
        w.u16(57);
        w.u8(0); // SecurityFlags
        w.u8(0); // RequestedOplockLevel
        w.u32(2); // ImpersonationLevel = Impersonation
        w.u64(0); // SmbCreateFlags
        w.u64(0); // Reserved
        w.u32(self.desired_access);
        w.u32(self.file_attributes);
        w.u32(self.share_access);
        w.u32(self.create_disposition);
        w.u32(self.create_options);
        if self.name_utf16.is_empty() {
            // Share root: no name. Windows still wants NameOffset at the fixed location and the
            // mandatory 1-byte buffer that StructureSize (57 = 56 + 1) accounts for.
            w.u16(NAME_OFFSET); // NameOffset
            w.u16(0); // NameLength
            w.u32(0); // CreateContextsOffset
            w.u32(0); // CreateContextsLength
            w.u8(0); // mandatory buffer byte
        } else {
            w.u16(NAME_OFFSET);
            w.u16(self.name_utf16.len() as u16);
            w.u32(0); // CreateContextsOffset
            w.u32(0); // CreateContextsLength
            w.bytes(self.name_utf16);
        }
    }
}

/// QUERY_DIRECTORY request (2.2.33).
pub struct QueryDirectoryRequest<'a> {
    pub info_class: u8,
    pub flags: u8,
    pub file_id: FileId,
    pub pattern_utf16: &'a [u8],
    pub output_len: u32,
}

impl QueryDirectoryRequest<'_> {
    pub fn encode(&self, w: &mut Writer) {
        const NAME_OFFSET: u16 = HEADER_LEN as u16 + 32;
        w.u16(33); // StructureSize
        w.u8(self.info_class);
        w.u8(self.flags);
        w.u32(0); // FileIndex
        w.bytes(&self.file_id);
        w.u16(NAME_OFFSET);
        w.u16(self.pattern_utf16.len() as u16);
        w.u32(self.output_len);
        if self.pattern_utf16.is_empty() {
            // The buffer must have at least one byte per SMB2; pad a zero.
            w.u8(0);
        } else {
            w.bytes(self.pattern_utf16);
        }
    }
}

/// One parsed directory entry (from `FileDirectoryInformation`).
#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub size: u64,
    pub attributes: u32,
    pub created: u64,
    pub modified: u64,
    pub accessed: u64,
}

impl DirEntry {
    pub fn is_dir(&self) -> bool {
        self.attributes & create::FILE_ATTRIBUTE_DIRECTORY != 0
    }
}

/// Parse a QUERY_DIRECTORY response (2.2.34) buffer of `FileDirectoryInformation` records.
pub fn parse_dir_entries(msg: &[u8]) -> Result<Vec<DirEntry>> {
    let mut r = Reader::new(msg);
    let _hdr = Header::parse(&mut r)?;
    let ssize = r.u16()?;
    if ssize != 9 {
        return Err(WireError::BadStructureSize {
            got: ssize,
            expected: 9,
        });
    }
    let buf_off = r.u16()? as usize;
    let buf_len = r.u32()? as usize;
    let full = r.full();
    let buf = full
        .get(buf_off..buf_off + buf_len)
        .ok_or(WireError::OutOfBounds("query-directory buffer"))?;

    let mut out = Vec::new();
    let mut p = 0usize;
    loop {
        if p + 64 > buf.len() {
            break;
        }
        let next = u32::from_le_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]]) as usize;
        let rd8 = |o: usize| {
            let mut a = [0u8; 8];
            a.copy_from_slice(&buf[p + o..p + o + 8]);
            u64::from_le_bytes(a)
        };
        let rd4 = |o: usize| {
            u32::from_le_bytes([buf[p + o], buf[p + o + 1], buf[p + o + 2], buf[p + o + 3]])
        };
        let created = rd8(8);
        let accessed = rd8(16);
        let modified = rd8(24);
        let size = rd8(40);
        let attributes = rd4(56);
        let name_len = rd4(60) as usize;
        let name = buf
            .get(p + 64..p + 64 + name_len)
            .map(|b| {
                let units: Vec<u16> = b
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&units)
            })
            .unwrap_or_default();
        if name != "." && name != ".." {
            out.push(DirEntry {
                name,
                size,
                attributes,
                created,
                modified,
                accessed,
            });
        }
        if next == 0 {
            break;
        }
        p += next;
    }
    Ok(out)
}

/// `STATUS_END_OF_FILE` — a READ past the end of file.
pub const STATUS_END_OF_FILE: u32 = 0xC000_0011;

/// READ request (2.2.19).
pub struct ReadRequest {
    pub file_id: FileId,
    pub offset: u64,
    pub length: u32,
}

impl ReadRequest {
    pub fn encode(&self, w: &mut Writer) {
        w.u16(49); // StructureSize
        w.u8(0x50); // Padding: data offset in the response = header(64) + read-resp fixed(16)
        w.u8(0); // Flags
        w.u32(self.length);
        w.u64(self.offset);
        w.bytes(&self.file_id);
        w.u32(0); // MinimumCount
        w.u32(0); // Channel
        w.u32(0); // RemainingBytes
        w.u16(0); // ReadChannelInfoOffset
        w.u16(0); // ReadChannelInfoLength
        w.u8(0); // mandatory buffer byte
    }
}

/// Parse a READ response (2.2.20) → the data bytes.
pub fn parse_read_data(msg: &[u8]) -> Result<Vec<u8>> {
    let mut r = Reader::new(msg);
    let _hdr = Header::parse(&mut r)?;
    let ssize = r.u16()?;
    if ssize != 17 {
        return Err(WireError::BadStructureSize {
            got: ssize,
            expected: 17,
        });
    }
    let data_off = r.u8()? as usize;
    let _reserved = r.u8()?;
    let data_len = r.u32()? as usize;
    let full = r.full();
    let data = full
        .get(data_off..data_off + data_len)
        .ok_or(WireError::OutOfBounds("read data buffer"))?
        .to_vec();
    Ok(data)
}

/// CLOSE request (2.2.15).
pub struct CloseRequest {
    pub file_id: FileId,
}

impl CloseRequest {
    pub fn encode(&self, w: &mut Writer) {
        w.u16(24); // StructureSize
        w.u16(0); // Flags
        w.u32(0); // Reserved
        w.bytes(&self.file_id);
    }
}

// ---------------------------------------------------------------------------------------------
// QUERY_INFO (SECURITY)  (MS-SMB2 2.2.37 / 2.2.38) — per-object security descriptors
// ---------------------------------------------------------------------------------------------

/// `InfoType` values for QUERY_INFO (2.2.37). Only SECURITY is used here.
pub mod info_type {
    pub const FILE: u8 = 0x01;
    pub const FILESYSTEM: u8 = 0x02;
    pub const SECURITY: u8 = 0x03;
    pub const QUOTA: u8 = 0x04;
}

/// `AdditionalInformation` flags for a SECURITY query (MS-DTYP SECURITY_INFORMATION).
pub mod secinfo {
    pub const OWNER: u32 = 0x0000_0001;
    pub const GROUP: u32 = 0x0000_0002;
    pub const DACL: u32 = 0x0000_0004;
    pub const SACL: u32 = 0x0000_0008;
}

/// `STATUS_BUFFER_TOO_SMALL` — the requested OutputBufferLength was too small for the SD; retry
/// once with a larger buffer (MS-SMB2 3.3.5.20.3).
pub const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;

/// QUERY_INFO request for a security descriptor (2.2.37). Fixed part is 40 bytes; StructureSize is
/// announced as 41 (the SMB2 "+1 mandatory buffer byte" convention), matching CREATE/READ above.
pub struct QueryInfoSecurityRequest {
    pub file_id: FileId,
    pub additional_information: u32,
    pub output_buffer_length: u32,
}

impl QueryInfoSecurityRequest {
    pub fn encode(&self, w: &mut Writer) {
        w.u16(41); // StructureSize
        w.u8(info_type::SECURITY); // InfoType = 0x03
        w.u8(0); // FileInfoClass = 0 (unused for SECURITY)
        w.u32(self.output_buffer_length); // OutputBufferLength
        w.u16(0); // InputBufferOffset
        w.u16(0); // Reserved
        w.u32(0); // InputBufferLength
        w.u32(self.additional_information); // AdditionalInformation (OWNER|GROUP|DACL)
        w.u32(0); // Flags
        w.bytes(&self.file_id); // FileId
        w.u8(0); // mandatory 1-byte buffer (StructureSize 41 = 40 fixed + 1)
    }
}

/// Parse a QUERY_INFO response (2.2.38) → `(status, output_bytes)`. Both the success response and
/// the SMB2 ERROR response carry StructureSize 9, so — unlike IOCTL — the two are told apart by the
/// header status: a non-SUCCESS status is an ERROR response with no SD payload (e.g.
/// STATUS_BUFFER_TOO_SMALL / STATUS_ACCESS_DENIED), surfaced so the caller can branch.
pub fn parse_query_info_output(msg: &[u8]) -> Result<(u32, Vec<u8>)> {
    let mut r = Reader::new(msg);
    let hdr = Header::parse(&mut r)?;
    let ssize = r.u16()?;
    if ssize != 9 {
        return Err(WireError::BadStructureSize {
            got: ssize,
            expected: 9,
        });
    }
    if hdr.status != status::SUCCESS {
        // ERROR response (also StructureSize 9): no query output; reason is the header status.
        return Ok((hdr.status, Vec::new()));
    }
    let out_off = r.u16()? as usize;
    let out_len = r.u32()? as usize;
    let full = r.full();
    let output = if out_len == 0 {
        Vec::new()
    } else {
        full.get(out_off..out_off + out_len)
            .ok_or(WireError::OutOfBounds("query-info output buffer"))?
            .to_vec()
    };
    Ok((hdr.status, output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_setup_request_encode() {
        let token = b"NTLMSSP\0....token....";
        let req = SessionSetupRequest {
            security_mode: security_mode::SIGNING_ENABLED as u8,
            security_buffer: token,
        };
        let mut w = Writer::new();
        req.encode(&mut w);
        let b = w.into_vec();
        assert_eq!(u16::from_le_bytes([b[0], b[1]]), 25);
        // SecurityBufferOffset@12 is from the SMB2 header start = 64 + 24 = 88; Length@14.
        assert_eq!(u16::from_le_bytes([b[12], b[13]]), 88);
        assert_eq!(u16::from_le_bytes([b[14], b[15]]), token.len() as u16);
        // Buffer follows the 24-byte fixed part.
        assert_eq!(&b[24..], token);
    }

    #[test]
    fn header_round_trip() {
        let mut h = Header::request(Command::Negotiate, 7);
        h.tree_id = 0x1234;
        h.session_id = 0xDEAD_BEEF_0000_0001;
        let mut w = Writer::new();
        h.encode(&mut w);
        assert_eq!(w.len(), HEADER_LEN);
        let bytes = w.into_vec();
        assert_eq!(&bytes[0..4], &SMB2_MAGIC);

        let mut r = Reader::new(&bytes);
        let got = Header::parse(&mut r).unwrap();
        assert_eq!(got.command, Command::Negotiate as u16);
        assert_eq!(got.message_id, 7);
        assert_eq!(got.tree_id, 0x1234);
        assert_eq!(got.session_id, 0xDEAD_BEEF_0000_0001);
    }

    #[test]
    fn transport_frame_round_trip() {
        let payload = b"\xFESMB....some message....";
        let mut buf = Vec::new();
        write_frame(&mut buf, payload).unwrap();
        // 4-byte header, zero high byte, correct length.
        assert_eq!(buf[0], 0);
        let len = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | buf[3] as usize;
        assert_eq!(len, payload.len());
        let mut cur = std::io::Cursor::new(buf);
        let got = read_frame(&mut cur).unwrap();
        assert_eq!(got, payload);
    }

    #[test]
    fn negotiate_request_encode_311_context() {
        let req = NegotiateRequest::new([0xAB; 16]);
        assert!(req.offers_311());
        let mut w = Writer::new();
        req.encode(&mut w);
        let b = w.into_vec();
        // StructureSize 36, DialectCount 5 (2.0.2 .. 3.1.1).
        assert_eq!(u16::from_le_bytes([b[0], b[1]]), 36);
        assert_eq!(u16::from_le_bytes([b[2], b[3]]), 5);
        // First and last dialects in the array (array starts at offset 36).
        assert_eq!(u16::from_le_bytes([b[36], b[37]]), dialect::SMB_2_0_2);
        assert_eq!(u16::from_le_bytes([b[44], b[45]]), dialect::SMB_3_1_1);
        // NegotiateContextCount (offset 32) = 2 (preauth integrity + encryption).
        assert_eq!(u16::from_le_bytes([b[32], b[33]]), 2);
        // NegotiateContextOffset (offset 28) is absolute from the header start and 8-byte aligned.
        let ctx_off = u32::from_le_bytes([b[28], b[29], b[30], b[31]]) as usize;
        assert_eq!(ctx_off % 8, 0, "negotiate context must be 8-byte aligned");
        let ctx = ctx_off - HEADER_LEN; // offset into the body
                                        // Context 1: preauth integrity (0x0001), SHA-512, 32-byte salt.
        assert_eq!(u16::from_le_bytes([b[ctx], b[ctx + 1]]), 0x0001);
        let data_len = u16::from_le_bytes([b[ctx + 2], b[ctx + 3]]) as usize;
        assert_eq!(data_len, 2 + 2 + 2 + 32);
        assert_eq!(u16::from_le_bytes([b[ctx + 8], b[ctx + 9]]), 1); // HashAlgorithmCount
        assert_eq!(u16::from_le_bytes([b[ctx + 10], b[ctx + 11]]), 32); // SaltLength
        assert_eq!(u16::from_le_bytes([b[ctx + 12], b[ctx + 13]]), 0x0001); // SHA-512
                                                                            // Context 2 starts 8-byte aligned after context 1 (8-byte header + 38-byte data = 46 -> 48).
        let enc = ((ctx + 8 + data_len) + 7) & !7;
        assert_eq!(u16::from_le_bytes([b[enc], b[enc + 1]]), 0x0002); // SMB2_ENCRYPTION_CAPABILITIES
        assert_eq!(u16::from_le_bytes([b[enc + 2], b[enc + 3]]), 4); // DataLength = count + 1 cipher
        assert_eq!(u16::from_le_bytes([b[enc + 8], b[enc + 9]]), 1); // CipherCount
        assert_eq!(
            u16::from_le_bytes([b[enc + 10], b[enc + 11]]),
            crate::crypt::CIPHER_AES128_GCM
        );
        // Whole body = encryption context start + its 8-byte header + 4-byte data.
        assert_eq!(b.len(), enc + 8 + 4);
    }

    #[test]
    fn negotiate_response_parse_reads_selected_cipher() {
        // A 3.1.1 response carrying an SMB2_ENCRYPTION_CAPABILITIES context must surface the cipher.
        let mut w = Writer::new();
        let mut hdr = Header::request(Command::Negotiate, 1);
        hdr.flags = flags::SERVER_TO_REDIR;
        hdr.encode(&mut w);
        let body_start = w.len(); // 64
        w.u16(65); // StructureSize
        w.u16(security_mode::SIGNING_ENABLED);
        w.u16(dialect::SMB_3_1_1);
        w.u16(1); // NegotiateContextCount = 1
        w.bytes(&[0x11; 16]); // ServerGuid
        w.u32(0); // Capabilities
        w.u32(0x0010_0000); // MaxTransact
        w.u32(0x0010_0000); // MaxRead
        w.u32(0x0010_0000); // MaxWrite
        w.u64(0); // SystemTime
        w.u64(0); // ServerStartTime
        w.u16(0); // SecurityBufferOffset (none)
        w.u16(0); // SecurityBufferLength
                  // NegotiateContextOffset: 8-byte aligned, after the fixed 64-byte body.
        let ctx_abs = body_start + 64;
        w.u32(ctx_abs as u32);
        assert_eq!(w.len(), ctx_abs); // fixed body is exactly 64 bytes, already 8-aligned
                                      // One SMB2_ENCRYPTION_CAPABILITIES context selecting AES-128-GCM.
        w.u16(0x0002); // ContextType
        w.u16(4); // DataLength
        w.u32(0); // Reserved
        w.u16(1); // CipherCount
        w.u16(crate::crypt::CIPHER_AES128_GCM);

        let resp = NegotiateResponse::parse(&w.into_vec()).unwrap();
        assert_eq!(resp.dialect, dialect::SMB_3_1_1);
        assert_eq!(resp.cipher, crate::crypt::CIPHER_AES128_GCM);
    }

    #[test]
    fn negotiate_request_legacy_body_without_salt() {
        // With no salt the encoder must fall back to the pre-3.1.1 body (ClientStartTime = 0).
        let mut req = NegotiateRequest::new([0xAB; 16]);
        req.dialects.pop(); // drop 3.1.1
        req.preauth_salt.clear();
        assert!(!req.offers_311());
        let mut w = Writer::new();
        req.encode(&mut w);
        let b = w.into_vec();
        assert_eq!(u16::from_le_bytes([b[2], b[3]]), 4); // 4 dialects now
        assert_eq!(b.len(), 36 + 8); // fixed 36 + 4 dialects, no contexts
                                     // ClientStartTime slot (offset 28, 8 bytes) is zero.
        assert_eq!(&b[28..36], &[0u8; 8]);
    }

    #[test]
    fn query_info_security_request_encode() {
        let req = QueryInfoSecurityRequest {
            file_id: [0xAB; 16],
            additional_information: secinfo::OWNER | secinfo::GROUP | secinfo::DACL,
            output_buffer_length: 65536,
        };
        let mut w = Writer::new();
        req.encode(&mut w);
        let b = w.into_vec();
        assert_eq!(u16::from_le_bytes([b[0], b[1]]), 41); // StructureSize
        assert_eq!(b[2], info_type::SECURITY); // InfoType = 0x03
        assert_eq!(b[3], 0); // FileInfoClass
        assert_eq!(u32::from_le_bytes([b[4], b[5], b[6], b[7]]), 65536); // OutputBufferLength
        assert_eq!(u16::from_le_bytes([b[8], b[9]]), 0); // InputBufferOffset
        assert_eq!(u32::from_le_bytes([b[12], b[13], b[14], b[15]]), 0); // InputBufferLength
        assert_eq!(u32::from_le_bytes([b[16], b[17], b[18], b[19]]), 0x07); // AdditionalInformation
        assert_eq!(u32::from_le_bytes([b[20], b[21], b[22], b[23]]), 0); // Flags
        assert_eq!(&b[24..40], &[0xAB; 16]); // FileId
        assert_eq!(b.len(), 41); // 40 fixed + 1 mandatory buffer byte
    }

    #[test]
    fn query_info_output_parse_ok_and_error() {
        // OK response (StructureSize 9) carrying a 4-byte SD at an offset.
        let mut w = Writer::new();
        let mut hdr = Header::request(Command::QueryInfo, 3);
        hdr.flags = flags::SERVER_TO_REDIR;
        hdr.status = status::SUCCESS;
        hdr.encode(&mut w);
        let body_start = w.len(); // 64
        let sd = [0x01u8, 0x00, 0x04, 0x80];
        let out_off = body_start + 8; // after the 8-byte fixed response body
        w.u16(9); // StructureSize
        w.u16(out_off as u16); // OutputBufferOffset (from header start)
        w.u32(sd.len() as u32); // OutputBufferLength
        assert_eq!(w.len(), out_off);
        w.bytes(&sd);
        let (status, output) = parse_query_info_output(&w.into_vec()).unwrap();
        assert_eq!(status, status::SUCCESS);
        assert_eq!(output, sd);

        // ERROR response (also StructureSize 9): distinguished by a non-success header status.
        let mut e = Writer::new();
        let mut ehdr = Header::request(Command::QueryInfo, 4);
        ehdr.flags = flags::SERVER_TO_REDIR;
        ehdr.status = STATUS_BUFFER_TOO_SMALL;
        ehdr.encode(&mut e);
        e.u16(9); // StructureSize
        e.u16(0); // ErrorContextCount/Reserved
        e.u32(0); // ByteCount
        let (status, output) = parse_query_info_output(&e.into_vec()).unwrap();
        assert_eq!(status, STATUS_BUFFER_TOO_SMALL);
        assert!(output.is_empty());
    }

    #[test]
    fn negotiate_response_parse() {
        // Build a synthetic header + negotiate response body with a security buffer.
        let mut w = Writer::new();
        let mut hdr = Header::request(Command::Negotiate, 1);
        hdr.flags = flags::SERVER_TO_REDIR;
        hdr.encode(&mut w);
        let body_start = w.len(); // 64
        let sec_token = b"\x60\x76SPNEGO-TOKEN"; // pretend GSS blob
                                                 // Body fixed part is 64 bytes; security buffer follows at body_start + 64.
        let sec_off = body_start + 64;
        w.u16(65); // StructureSize
        w.u16(security_mode::SIGNING_ENABLED);
        w.u16(dialect::SMB_3_0_2);
        w.u16(0); // NegotiateContextCount
        w.bytes(&[0x11; 16]); // ServerGuid
        w.u32(0); // Capabilities
        w.u32(0x0010_0000); // MaxTransact
        w.u32(0x0010_0000); // MaxRead
        w.u32(0x0010_0000); // MaxWrite
        w.u64(0); // SystemTime
        w.u64(0); // ServerStartTime
        w.u16(sec_off as u16); // SecurityBufferOffset (from header start)
        w.u16(sec_token.len() as u16); // SecurityBufferLength
        w.u32(0); // NegotiateContextOffset
                  // StructureSize of 65 means fixed part is 64 bytes + 1 (the variable begins at 65-1).
                  // We've written exactly 64 bytes of fixed fields; pad none, append the token.
        assert_eq!(w.len(), sec_off);
        w.bytes(sec_token);

        let msg = w.into_vec();
        let resp = NegotiateResponse::parse(&msg).unwrap();
        assert_eq!(resp.dialect, dialect::SMB_3_0_2);
        assert_eq!(resp.max_read, 0x0010_0000);
        assert_eq!(resp.security_buffer, sec_token);
    }
}
