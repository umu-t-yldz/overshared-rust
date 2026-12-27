//! SMB2 protocol operations on an authenticated [`Connection`]: tree connect/disconnect, and
//! (incrementally) create / query-directory / read / ioctl for the crawl and DCERPC paths.

use crate::session::SessionError;
use crate::transport::Connection;
use crate::wire::{self, Command, TreeConnectRequest, TreeConnectResponse};

/// A connected tree (share). Carries the tree id used in subsequent requests.
#[derive(Debug, Clone)]
pub struct Tree {
    pub tree_id: u32,
    pub share_type: u8,
    pub maximal_access: u32,
}

/// TREE_CONNECT to a share. `unc` is the full `\\host\share` path.
pub async fn tree_connect(conn: &mut Connection, unc: &str) -> Result<Tree, SessionError> {
    let path = wire::utf16le(unc);
    let header = conn.request_header(Command::TreeConnect, 0);
    let mut body = wire::Writer::new();
    TreeConnectRequest { path_utf16: &path }.encode(&mut body);
    conn.send(&header, body.as_slice()).await?;

    let msg = conn.recv_final().await?;
    let h = wire::peek_header(&msg)?;
    if h.status != wire::status::SUCCESS {
        return Err(match h.status {
            wire::status::ACCESS_DENIED => SessionError::AccessDenied,
            other => SessionError::UnexpectedStatus(other),
        });
    }
    let resp: TreeConnectResponse = TreeConnectResponse::parse(&msg)?;
    // A share flagged SMB2_SHAREFLAG_ENCRYPT_DATA requires every subsequent message on this tree to
    // be encrypted (MS-SMB2 3.2.5.5). Turn on session encryption now so CREATE/READ/IOCTL succeed;
    // a no-op when encryption is already on or unavailable (not 3.1.1 / no AES-128-GCM agreed).
    if resp.share_flags & wire::SHAREFLAG_ENCRYPT_DATA != 0 && conn.cryptor.is_none() {
        let preauth = conn.preauth_hash;
        conn.enable_encryption(&preauth);
    }
    Ok(Tree {
        tree_id: h.tree_id,
        share_type: resp.share_type,
        maximal_access: resp.maximal_access,
    })
}

/// TREE_DISCONNECT (best-effort; errors are ignored by the caller during teardown).
pub async fn tree_disconnect(conn: &mut Connection, tree_id: u32) -> Result<(), SessionError> {
    let header = conn.request_header(Command::TreeDisconnect, tree_id);
    let mut body = wire::Writer::new();
    body.u16(4); // StructureSize
    body.u16(0); // Reserved
    conn.send(&header, body.as_slice()).await?;
    let _ = conn.recv_final().await?;
    Ok(())
}

/// CREATE (open) a named pipe on an IPC$ tree. Returns its FileId.
pub async fn create_pipe(
    conn: &mut Connection,
    tree_id: u32,
    name: &str,
) -> Result<wire::FileId, SessionError> {
    let name_u = wire::utf16le(name);
    let header = conn.request_header(Command::Create, tree_id);
    let mut body = wire::Writer::new();
    wire::CreatePipeRequest {
        name_utf16: &name_u,
    }
    .encode(&mut body);
    conn.send(&header, body.as_slice()).await?;

    let msg = conn.recv_final().await?;
    let h = wire::peek_header(&msg)?;
    if h.status != wire::status::SUCCESS {
        return Err(match h.status {
            wire::status::ACCESS_DENIED => SessionError::AccessDenied,
            other => SessionError::UnexpectedStatus(other),
        });
    }
    Ok(wire::parse_create_file_id(&msg)?)
}

/// IOCTL `FSCTL_PIPE_TRANSCEIVE`: send `input` to the pipe and return the response bytes.
pub async fn pipe_transceive(
    conn: &mut Connection,
    tree_id: u32,
    file_id: wire::FileId,
    input: &[u8],
) -> Result<Vec<u8>, SessionError> {
    let header = conn.request_header(Command::Ioctl, tree_id);
    let mut body = wire::Writer::new();
    wire::IoctlRequest {
        ctl_code: wire::FSCTL_PIPE_TRANSCEIVE,
        file_id,
        input,
        max_output: 65_535,
    }
    .encode(&mut body);
    conn.send(&header, body.as_slice()).await?;

    let msg = conn.recv_final().await?;
    let (status, mut output) = wire::parse_ioctl_output(&msg)?;
    if status != wire::status::SUCCESS && status != wire::STATUS_BUFFER_OVERFLOW {
        return Err(match status {
            wire::status::ACCESS_DENIED => SessionError::AccessDenied,
            other => SessionError::UnexpectedStatus(other),
        });
    }
    // A DCERPC response can span several PDUs, and on a *message-mode* named pipe each PDU arrives
    // as its own pipe message — the transceive IOCTL above returns only the FIRST one. A short
    // reply (BIND_ACK, or an enum that fits a single fragment carrying PFC_LAST) is already
    // complete, so the loop never runs and the live-verified single-shot path is preserved. When
    // the response is fragmented (e.g. a long NetrShareEnum share list on a host with hundreds of
    // shares), keep reading messages and appending until the PDU stream ends with a PFC_LAST
    // fragment. Each chunk may carry STATUS_SUCCESS (a whole message) or STATUS_BUFFER_OVERFLOW (a
    // message larger than our read buffer); both carry data, so completion is decided structurally
    // via `dcerpc::message_complete`, not by status — relying on SUCCESS alone truncated the list
    // to the first fragment and broke NDR decoding. (Pipes are not seekable; offset = 0.)
    const DRAIN_CAP: usize = 8 * 1024 * 1024; // safety ceiling
    while !crate::dcerpc::message_complete(&output) {
        if output.len() > DRAIN_CAP {
            break;
        }
        let header = conn.request_header(Command::Read, tree_id);
        let mut body = wire::Writer::new();
        wire::ReadRequest {
            file_id,
            offset: 0,
            length: 65536,
        }
        .encode(&mut body);
        conn.send(&header, body.as_slice()).await?;

        let msg = conn.recv_final().await?;
        let h = wire::peek_header(&msg)?;
        match classify_pipe_drain(h.status) {
            // Both a complete message (SUCCESS) and a partial one (BUFFER_OVERFLOW) carry data;
            // append and let `message_complete` decide when the whole PDU stream has arrived.
            PipeDrain::Append | PipeDrain::AppendAndStop => {
                let chunk = wire::parse_read_data(&msg)?;
                if chunk.is_empty() {
                    break;
                }
                output.extend(chunk);
            }
            PipeDrain::Stop => break,
            PipeDrain::Denied => return Err(SessionError::AccessDenied),
            PipeDrain::Unexpected(other) => return Err(SessionError::UnexpectedStatus(other)),
        }
    }
    Ok(output)
}

/// What a follow-up pipe READ status means while draining a `STATUS_BUFFER_OVERFLOW` response.
#[derive(Debug, PartialEq, Eq)]
enum PipeDrain {
    /// More of the message remains after this chunk — append and keep reading.
    Append,
    /// This is the final chunk of the message — append and stop.
    AppendAndStop,
    /// Nothing more to read — stop (no chunk to append).
    Stop,
    Denied,
    Unexpected(u32),
}

/// Map a pipe-READ NTSTATUS to the drain action (pure; unit-tested).
fn classify_pipe_drain(status: u32) -> PipeDrain {
    match status {
        wire::status::SUCCESS => PipeDrain::AppendAndStop,
        wire::STATUS_BUFFER_OVERFLOW => PipeDrain::Append,
        wire::STATUS_END_OF_FILE => PipeDrain::Stop,
        wire::status::ACCESS_DENIED => PipeDrain::Denied,
        other => PipeDrain::Unexpected(other),
    }
}

/// General CREATE/open relative to a tree. `name` is relative to the share root (empty = root).
pub async fn open(
    conn: &mut Connection,
    tree_id: u32,
    name: &str,
    desired_access: u32,
    create_options: u32,
) -> Result<wire::FileId, SessionError> {
    let name_u = wire::utf16le(name);
    let header = conn.request_header(Command::Create, tree_id);
    let mut body = wire::Writer::new();
    wire::CreateRequest {
        desired_access,
        file_attributes: 0,
        share_access: wire::create::SHARE_RWD,
        create_disposition: wire::create::DISPOSITION_OPEN,
        create_options,
        name_utf16: &name_u,
    }
    .encode(&mut body);
    conn.send(&header, body.as_slice()).await?;

    let msg = conn.recv_final().await?;
    let h = wire::peek_header(&msg)?;
    if h.status != wire::status::SUCCESS {
        return Err(match h.status {
            wire::status::ACCESS_DENIED => SessionError::AccessDenied,
            other => SessionError::UnexpectedStatus(other),
        });
    }
    wire::parse_create_file_id(&msg).map_err(Into::into)
}

/// List a directory handle fully (looping QUERY_DIRECTORY until STATUS_NO_MORE_FILES).
pub async fn list_directory(
    conn: &mut Connection,
    tree_id: u32,
    dir_fid: wire::FileId,
) -> Result<Vec<wire::DirEntry>, SessionError> {
    let pattern = wire::utf16le("*");
    let mut all = Vec::new();
    let mut first = true;
    loop {
        let header = conn.request_header(Command::QueryDirectory, tree_id);
        let mut body = wire::Writer::new();
        wire::QueryDirectoryRequest {
            info_class: wire::FILE_DIRECTORY_INFORMATION,
            flags: if first { wire::SMB2_RESTART_SCANS } else { 0 },
            file_id: dir_fid,
            pattern_utf16: &pattern,
            output_len: 65_535,
        }
        .encode(&mut body);
        conn.send(&header, body.as_slice()).await?;
        first = false;

        let msg = conn.recv_final().await?;
        let h = wire::peek_header(&msg)?;
        if h.status == wire::STATUS_NO_MORE_FILES {
            break;
        }
        if h.status != wire::status::SUCCESS {
            return Err(match h.status {
                wire::status::ACCESS_DENIED => SessionError::AccessDenied,
                other => SessionError::UnexpectedStatus(other),
            });
        }
        let batch = wire::parse_dir_entries(&msg)?;
        if batch.is_empty() {
            break;
        }
        all.extend(batch);
        if all.len() > 1_000_000 {
            break; // safety cap
        }
    }
    Ok(all)
}

/// Open and read a file (up to `cap` bytes) relative to a tree. Used for secret-file parsing.
pub async fn read_file(
    conn: &mut Connection,
    tree_id: u32,
    path: &str,
    cap: usize,
) -> Result<Vec<u8>, SessionError> {
    let fid = open(
        conn,
        tree_id,
        path,
        wire::create::FILE_READ_DATA | wire::create::FILE_READ_ATTRIBUTES,
        wire::create::FILE_NON_DIRECTORY_FILE,
    )
    .await?;
    let res = read_open_file(conn, tree_id, fid, cap).await;
    let _ = close(conn, tree_id, fid).await;
    res
}

/// Read up to `cap` bytes from an already-open file handle (the caller owns the open/close). Split
/// out of [`read_file`] so the per-object-ACL crawl can reuse a single handle for both the SECURITY
/// query and the content read instead of opening the file twice.
pub async fn read_open_file(
    conn: &mut Connection,
    tree_id: u32,
    fid: wire::FileId,
    cap: usize,
) -> Result<Vec<u8>, SessionError> {
    let mut data = Vec::new();
    let mut offset = 0u64;
    // Without SMB2_GLOBAL_CAP_LARGE_MTU negotiated, a single READ is capped at 64 KiB regardless
    // of the server's MaxReadSize. When large-MTU IS negotiated we may use the full max_read
    // (bounded to 1 MiB per request to keep buffers modest).
    let ceiling = if conn.large_mtu { 1 << 20 } else { 65536 };
    let chunk_max = (conn.max_read as usize).clamp(4096, ceiling);
    loop {
        let remaining = cap.saturating_sub(data.len());
        if remaining == 0 {
            break;
        }
        let want = remaining.min(chunk_max) as u32;
        let header = conn.request_header(Command::Read, tree_id);
        let mut body = wire::Writer::new();
        wire::ReadRequest {
            file_id: fid,
            offset,
            length: want,
        }
        .encode(&mut body);
        conn.send(&header, body.as_slice()).await?;

        let msg = conn.recv_final().await?;
        let h = wire::peek_header(&msg)?;
        if h.status == wire::STATUS_END_OF_FILE {
            break;
        }
        if h.status != wire::status::SUCCESS {
            return Err(match h.status {
                wire::status::ACCESS_DENIED => SessionError::AccessDenied,
                other => SessionError::UnexpectedStatus(other),
            });
        }
        let chunk = wire::parse_read_data(&msg)?;
        if chunk.is_empty() {
            break;
        }
        offset += chunk.len() as u64;
        data.extend(chunk);
    }
    Ok(data)
}

/// QUERY_INFO (SECURITY) against an already-open handle: returns the raw self-relative security
/// descriptor bytes. Best-effort, mirroring the crawl's never-fail-hard pattern — any denial or
/// unexpected status yields empty bytes rather than an error. On STATUS_BUFFER_TOO_SMALL /
/// STATUS_BUFFER_OVERFLOW the query is retried ONCE with a ~1 MiB buffer, then gives up (never
/// loops). The handle must have been opened with `READ_CONTROL` in its DesiredAccess.
pub async fn query_security(
    conn: &mut Connection,
    tree_id: u32,
    file_id: wire::FileId,
    additional_information: u32,
) -> Result<Vec<u8>, SessionError> {
    const FIRST: u32 = 65_536;
    const RETRY: u32 = 1 << 20;
    let mut output_buffer_length = FIRST;
    let mut retried = false;
    loop {
        let header = conn.request_header(Command::QueryInfo, tree_id);
        let mut body = wire::Writer::new();
        wire::QueryInfoSecurityRequest {
            file_id,
            additional_information,
            output_buffer_length,
        }
        .encode(&mut body);
        conn.send(&header, body.as_slice()).await?;

        let msg = conn.recv_final().await?;
        let (status, output) = wire::parse_query_info_output(&msg)?;
        match status {
            wire::status::SUCCESS => return Ok(output),
            wire::STATUS_BUFFER_TOO_SMALL | wire::STATUS_BUFFER_OVERFLOW if !retried => {
                retried = true;
                output_buffer_length = RETRY;
            }
            // Denied / unexpected / still-too-small after the one retry: no SD (never fail the crawl).
            _ => return Ok(Vec::new()),
        }
    }
}

/// CLOSE a file/pipe handle (best-effort).
pub async fn close(
    conn: &mut Connection,
    tree_id: u32,
    file_id: wire::FileId,
) -> Result<(), SessionError> {
    let header = conn.request_header(Command::Close, tree_id);
    let mut body = wire::Writer::new();
    wire::CloseRequest { file_id }.encode(&mut body);
    conn.send(&header, body.as_slice()).await?;
    let _ = conn.recv_final().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_drain_status_mapping() {
        assert_eq!(
            classify_pipe_drain(wire::status::SUCCESS),
            PipeDrain::AppendAndStop
        );
        assert_eq!(
            classify_pipe_drain(wire::STATUS_BUFFER_OVERFLOW),
            PipeDrain::Append
        );
        assert_eq!(
            classify_pipe_drain(wire::STATUS_END_OF_FILE),
            PipeDrain::Stop
        );
        assert_eq!(
            classify_pipe_drain(wire::status::ACCESS_DENIED),
            PipeDrain::Denied
        );
        assert_eq!(
            classify_pipe_drain(0xC000_0001),
            PipeDrain::Unexpected(0xC000_0001)
        );
    }
}
