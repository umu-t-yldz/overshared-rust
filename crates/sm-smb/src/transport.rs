//! Async SMB2 transport over Direct-TCP (port 445).
//!
//! A [`Connection`] owns a TCP stream, frames SMB2 messages on the way out, de-frames them on
//! the way in, tracks the message-id counter, and carries the negotiated dialect / session id
//! forward. It is the layer the authenticated session (SPNEGO/NTLM/Kerberos, next increment)
//! and the command helpers (tree-connect, create, query-directory, DCERPC) build on.

use sha2::{Digest, Sha512};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::wire::{self, Command, Header, NegotiateRequest, NegotiateResponse, Writer};

#[derive(Debug, thiserror::Error)]
pub enum SmbError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("wire: {0}")]
    Wire(#[from] wire::WireError),
    #[error("connect timed out")]
    ConnectTimeout,
    #[error("server returned error status 0x{0:08x}")]
    Status(u32),
    #[error("server message failed signature verification")]
    SignatureInvalid,
    #[error("decrypt: {0}")]
    Crypt(#[from] crate::crypt::CryptError),
    #[error("protocol: {0}")]
    Protocol(&'static str),
}

pub type Result<T> = std::result::Result<T, SmbError>;

/// Default per-operation timeout.
const OP_TIMEOUT: Duration = Duration::from_secs(15);

/// An async SMB2 connection to a single host.
pub struct Connection {
    stream: TcpStream,
    message_id: u64,
    client_guid: [u8; 16],
    /// Dialect agreed in NEGOTIATE (0 until negotiated).
    pub dialect: u16,
    /// Session id assigned during session-setup (0 until authenticated).
    pub session_id: u64,
    /// Server's max read size (from NEGOTIATE), used to bound READs.
    pub max_read: u32,
    /// True when large-MTU was negotiated (dialect 2.1.0+ and the server advertised the cap),
    /// so a single READ may exceed 64 KiB up to `max_read`.
    pub large_mtu: bool,
    /// Server's SecurityMode from NEGOTIATE (SIGNING_ENABLED / SIGNING_REQUIRED bits); 0 until
    /// negotiated. Drives whether the authenticated session signs its requests.
    pub server_security_mode: u16,
    /// NTLM-exported session key (for SMB2 signing); zero until authenticated.
    pub session_key: [u8; 16],
    /// When set, every outgoing message is signed (see [`Connection::enable_signing`]). `None`
    /// (the default) sends unsigned, preserving behaviour against servers that do not require it.
    pub signer: Option<crate::sign::Signer>,
    /// Running SMB 3.1.1 preauth-integrity hash (SHA-512 over NEGOTIATE + SESSION_SETUP messages,
    /// starting from 64 zero bytes). Only meaningful when 3.1.1 is negotiated; it feeds the
    /// signing-key derivation for the final, signed session-setup leg.
    pub preauth_hash: [u8; 64],
    /// Cipher the server selected in its NEGOTIATE encryption context (0 until negotiated;
    /// [`crate::crypt::CIPHER_AES128_GCM`] when GCM was offered and agreed). Gates encryption.
    pub negotiated_cipher: u16,
    /// When set, every outgoing message is encrypted (SMB3 TRANSFORM_HEADER) and every response
    /// decrypted, in place of signing (see [`Connection::enable_encryption`]). `None` (the default)
    /// leaves the connection unencrypted.
    pub cryptor: Option<crate::crypt::Cryptor>,
    /// Caller opt-in: request SMB3 encryption for the session. The authenticator turns it on after
    /// a successful 3.1.1 login when the server agreed AES-128-GCM, else falls back to signing.
    /// Set before calling [`crate::session::authenticate`]. Default `false`.
    pub want_encryption: bool,
}

impl Connection {
    /// Open a TCP connection to `host:445` with a connect timeout.
    pub async fn connect(host: &str, connect_timeout: Duration) -> Result<Connection> {
        let addr = format!("{host}:445");
        let stream = tokio::time::timeout(connect_timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| SmbError::ConnectTimeout)??;
        stream.set_nodelay(true).ok();
        Ok(Connection {
            stream,
            message_id: 0,
            client_guid: gen_client_guid(),
            dialect: 0,
            session_id: 0,
            max_read: 0,
            large_mtu: false,
            server_security_mode: 0,
            session_key: [0u8; 16],
            signer: None,
            preauth_hash: [0u8; 64],
            negotiated_cipher: 0,
            cryptor: None,
            want_encryption: false,
        })
    }

    /// Turn on SMB2/3 message signing for every subsequent send, deriving the signer from the
    /// negotiated dialect and the authenticated session key. `preauth_hash` is the running
    /// preauth-integrity hash (SMB 3.1.1 only); pass `&[]` for 3.0.x / 2.x. Call once the session
    /// key — and, for 3.1.1, the final preauth hash — is available. Idempotent.
    pub fn enable_signing(&mut self, preauth_hash: &[u8]) {
        self.signer = Some(crate::sign::Signer::new(
            &self.session_key,
            self.dialect,
            preauth_hash,
        ));
    }

    /// Turn on SMB3 encryption (AES-128-GCM) for every subsequent message, deriving the cipher keys
    /// from the authenticated session key and the final 3.1.1 preauth-integrity hash. Encryption
    /// replaces signing (the GCM tag authenticates each message), so a request is encrypted *or*
    /// signed, never both. Only valid once 3.1.1 is negotiated and the server selected AES-128-GCM;
    /// returns `false` (a no-op) otherwise, so a caller can fall back to signing. `preauth_hash` is
    /// the running preauth-integrity hash through the final session-setup request.
    pub fn enable_encryption(&mut self, preauth_hash: &[u8]) -> bool {
        if self.dialect != wire::dialect::SMB_3_1_1
            || self.negotiated_cipher != crate::crypt::CIPHER_AES128_GCM
        {
            return false;
        }
        self.cryptor = Some(crate::crypt::Cryptor::new_311(
            &self.session_key,
            preauth_hash,
            self.session_id,
        ));
        true
    }

    /// Fold one raw SMB2 message (header + body, no Direct-TCP frame) into the running SMB 3.1.1
    /// preauth-integrity hash: `hash = SHA-512(hash || msg)`. A signed message must be hashed with
    /// its 16-byte Signature field still zero (the peer zeroes it before hashing too), which is
    /// why the final session-setup leg is folded in *before* it is signed.
    pub fn update_preauth(&mut self, msg: &[u8]) {
        let mut h = Sha512::new();
        h.update(self.preauth_hash);
        h.update(msg);
        self.preauth_hash.copy_from_slice(&h.finalize());
    }

    /// Convenience wrapper over [`update_preauth`](Self::update_preauth) for a message given as a
    /// header plus an already-encoded body, matching exactly what [`send`](Self::send) puts on the
    /// wire (prior to signing).
    pub fn preauth_update_message(&mut self, header: &Header, body: &[u8]) {
        let mut w = Writer::new();
        header.encode(&mut w);
        w.bytes(body);
        self.update_preauth(w.as_slice());
    }

    fn next_message_id(&mut self) -> u64 {
        let id = self.message_id;
        self.message_id += 1;
        id
    }

    /// Build a request header for `command` carrying the current session/tree context.
    pub fn request_header(&mut self, command: Command, tree_id: u32) -> Header {
        let mut h = Header::request(command, self.next_message_id());
        h.session_id = self.session_id;
        h.tree_id = tree_id;
        h
    }

    /// Send a full SMB2 message (header already built, body encoded) as one Direct-TCP frame.
    pub async fn send(&mut self, header: &Header, body: &[u8]) -> Result<()> {
        let mut w = Writer::new();
        header.encode(&mut w);
        w.bytes(body);
        let mut msg = w.into_vec();
        // Encryption, when enabled, wraps the whole message in a TRANSFORM_HEADER and replaces
        // signing — the AES-GCM tag authenticates the message (MS-SMB2 3.1.4.3). Otherwise, sign in
        // place when signing is enabled (sets SMB2_FLAGS_SIGNED + the Signature field).
        let framed = if let Some(cryptor) = self.cryptor.as_mut() {
            cryptor.encrypt(&msg)
        } else {
            if let Some(signer) = &self.signer {
                signer.sign_in_place(&mut msg);
            }
            msg
        };

        let n = framed.len() as u32;
        let frame_hdr = [0x00u8, (n >> 16) as u8, (n >> 8) as u8, n as u8];
        tokio::time::timeout(OP_TIMEOUT, async {
            self.stream.write_all(&frame_hdr).await?;
            self.stream.write_all(&framed).await?;
            self.stream.flush().await
        })
        .await
        .map_err(|_| SmbError::Protocol("send timed out"))??;
        Ok(())
    }

    /// Receive the next *final* SMB2 message, transparently discarding any interim async responses.
    ///
    /// An async-capable server may answer a request with an interim response (`SMB2_FLAGS_ASYNC`
    /// set + `STATUS_PENDING`) that carries no payload, then send the real response once the work
    /// completes (MS-SMB2 3.3.4.1). Callers that expect a single reply must skip these, or they
    /// mis-parse the zero-length interim as the result. Bounded so a misbehaving peer cannot spin.
    pub async fn recv_final(&mut self) -> Result<Vec<u8>> {
        for _ in 0..16 {
            let msg = self.recv().await?;
            let h = wire::peek_header(&msg)?;
            if h.status == wire::status::PENDING && (h.flags & wire::flags::ASYNC_COMMAND) != 0 {
                continue; // interim async response; wait for the final one
            }
            return Ok(msg);
        }
        Err(SmbError::Protocol(
            "too many interim (STATUS_PENDING) responses",
        ))
    }

    /// Receive one framed SMB2 message (header + body).
    ///
    /// When signing is active, a response the server marked `SMB2_FLAGS_SIGNED` is verified against
    /// the session's signing key; a bad signature is rejected (`SignatureInvalid`). This both
    /// detects tampering / a MITM downgrade and independently confirms our key derivation on the
    /// receive side. Unsigned messages (NEGOTIATE, the session-setup legs before signing is on, and
    /// any response the server legitimately leaves unsigned) are passed through untouched.
    pub async fn recv(&mut self) -> Result<Vec<u8>> {
        let body = tokio::time::timeout(OP_TIMEOUT, async {
            let mut fh = [0u8; 4];
            self.stream.read_exact(&mut fh).await?;
            let len = ((fh[1] as usize) << 16) | ((fh[2] as usize) << 8) | fh[3] as usize;
            if len > wire::MAX_FRAME {
                return Err(SmbError::Wire(wire::WireError::FrameTooLarge(len)));
            }
            let mut body = vec![0u8; len];
            self.stream.read_exact(&mut body).await?;
            Ok::<Vec<u8>, SmbError>(body)
        })
        .await
        .map_err(|_| SmbError::Protocol("recv timed out"))??;

        // An encrypted session wraps each response in a TRANSFORM_HEADER; decrypt it to the
        // plaintext SMB2 message. Decryption authenticates via the GCM tag, so no separate signature
        // check applies to a decrypted message.
        if crate::crypt::is_transform(&body) {
            return match &self.cryptor {
                Some(cryptor) => Ok(cryptor.decrypt(&body)?),
                None => Err(SmbError::Protocol(
                    "received an encrypted frame but encryption is not enabled",
                )),
            };
        }

        if let Some(signer) = &self.signer {
            if body.len() >= wire::HEADER_LEN {
                let flags = u32::from_le_bytes([body[16], body[17], body[18], body[19]]);
                if flags & wire::flags::SIGNED != 0 && !signer.verify(&body) {
                    return Err(SmbError::SignatureInvalid);
                }
            }
        }
        Ok(body)
    }

    /// Perform the SMB2 NEGOTIATE exchange and record the agreed dialect / limits.
    pub async fn negotiate(&mut self) -> Result<NegotiateResponse> {
        let header = self.request_header(Command::Negotiate, 0);
        let mut body = Writer::new();
        NegotiateRequest::new(self.client_guid).encode(&mut body);
        // Fold the NEGOTIATE request into the preauth-integrity hash. This is used only if the
        // server then selects 3.1.1; it is cheap and harmless for the lower dialects.
        self.preauth_update_message(&header, body.as_slice());
        self.send(&header, body.as_slice()).await?;

        let msg = self.recv().await?;
        // Fold the NEGOTIATE response in (the raw received bytes are what both peers hash).
        self.update_preauth(&msg);
        let resp = NegotiateResponse::parse(&msg)?;
        self.dialect = resp.dialect;
        self.max_read = resp.max_read;
        self.server_security_mode = resp.security_mode;
        self.negotiated_cipher = resp.cipher;
        self.large_mtu = resp.dialect >= wire::dialect::SMB_2_1_0
            && (resp.capabilities & wire::cap::LARGE_MTU) != 0;
        Ok(resp)
    }
}

/// Generate a client GUID. A weak, non-cryptographic source is fine here: the GUID only needs
/// to be unique-ish per connection, not secret.
fn gen_client_guid() -> [u8; 16] {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut g = [0u8; 16];
    g.copy_from_slice(&nanos.to_le_bytes()); // u128 -> exactly 16 bytes
                                             // Mix in the thread id for extra variance across concurrent connections.
    let tid = format!("{:?}", std::thread::current().id());
    for (i, b) in tid.bytes().enumerate().take(8) {
        g[i] ^= b;
    }
    g
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::dialect;

    /// Live check against this host's own SMB server (127.0.0.1:445). If nothing is listening,
    /// the test skips rather than fails, so it's harmless off a Windows/SMB box.
    #[tokio::test]
    async fn live_negotiate_localhost() {
        let conn = Connection::connect("127.0.0.1", Duration::from_millis(1500)).await;
        let mut conn = match conn {
            Ok(c) => c,
            Err(_) => {
                eprintln!("no SMB on 127.0.0.1:445 — skipping live negotiate test");
                return;
            }
        };
        let resp = conn.negotiate().await.expect("negotiate failed");
        eprintln!(
            "negotiated dialect 0x{:04x}, max_read {}",
            resp.dialect, resp.max_read
        );
        // A real Windows/Samba server must pick one of the dialects we offered. Modern Windows
        // (Server 2025 / Win11) selects 3.1.1 now that we advertise the preauth-integrity context.
        assert!(
            [
                dialect::SMB_2_0_2,
                dialect::SMB_2_1_0,
                dialect::SMB_3_0_0,
                dialect::SMB_3_0_2,
                dialect::SMB_3_1_1,
            ]
            .contains(&resp.dialect),
            "unexpected dialect 0x{:04x}",
            resp.dialect
        );
        assert!(resp.max_read > 0, "server reported zero max_read");
        // Any modern Windows/Samba negotiates 2.1.0+ and grants large-MTU, so reads may exceed
        // 64 KiB. (2.0.2-only servers legitimately leave this false.)
        if resp.dialect >= dialect::SMB_2_1_0 {
            assert!(
                conn.large_mtu,
                "expected large-MTU on dialect 0x{:04x}",
                resp.dialect
            );
            assert!(
                resp.max_read >= 65536,
                "large-MTU server should allow >= 64 KiB reads"
            );
        }
    }
}
