//! DCERPC packet privacy (sign + seal, `RPC_C_AUTHN_LEVEL_PKT_PRIVACY`) over an SMB named pipe,
//! authenticated with a pure-Rust Kerberos SPNEGO AP-REQ.
//!
//! The RPC authentication context is independent of the SMB session's: the BIND carries its own
//! SPNEGO `NegTokenInit` (built from a service ticket via [`sm_krb::spnego::build_spnego_ap_req`]),
//! and every REQUEST stub is GSS-sealed in place with the ticket session key (the one-shot,
//! non-mutual `SMB_DEFAULT` flag set means Windows returns no acceptor subkey, so the per-message
//! key is the ticket session key — the same property the sealed-LDAP path relies on). Mint a
//! *fresh* service ticket for the RPC bind, distinct from the one used for SMB SESSION_SETUP, so
//! the two AP-REQ authenticators never collide in the KDC replay cache.
//!
//! This is the transport beneath MS-BKRP / remote LSA secret retrieval, both of which the DC
//! refuses without packet privacy.

use crate::dcerpc::{self, DceError};
use crate::ops;
use crate::session::SessionError;
use crate::transport::Connection;
use crate::wire::FileId;
use sm_krb::crypto::Key;
use sm_krb::spnego::{self, gss_flag};
use sm_krb::{ServiceTicket, Tgt};

/// A fixed RPC auth context id; one sealed association per pipe, so any constant works.
const AUTH_CTX_ID: u32 = 0;

#[derive(Debug, thiserror::Error)]
pub enum RpcAuthError {
    #[error(transparent)]
    Session(#[from] SessionError),
    #[error("dcerpc: {0}")]
    Dce(#[from] DceError),
}

/// A DCERPC association over `\<pipe>` bound with Kerberos sign+seal. Reuses one pipe handle and one
/// GSS context for many sealed calls, incrementing the per-message sequence number each time.
pub struct SealedRpc {
    tree_id: u32,
    fid: FileId,
    key: Key,
    seq: u64,
    call_id: u32,
}

impl SealedRpc {
    /// Open `\<pipe>` on the IPC$ tree and complete a sealed BIND to `(iface_uuid, iface_ver)` using
    /// the SPNEGO AP-REQ from `service_ticket`. The exchange is one-shot (non-mutual); a BIND_ACK
    /// (not BIND_NAK) means the context is established and the ticket session key is the
    /// per-message seal key.
    pub async fn open(
        conn: &mut Connection,
        ipc_tree_id: u32,
        pipe: &str,
        iface_uuid: &[u8; 16],
        iface_ver: u32,
        tgt: &Tgt,
        service_ticket: &ServiceTicket,
    ) -> Result<SealedRpc, RpcAuthError> {
        let fid = ops::create_pipe(conn, ipc_tree_id, pipe).await?;
        let token = spnego::build_spnego_ap_req(tgt, service_ticket, gss_flag::SMB_DEFAULT);
        let bind = dcerpc::build_bind_auth(
            iface_uuid,
            iface_ver,
            dcerpc::RPC_C_AUTHN_GSS_NEGOTIATE,
            dcerpc::RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            AUTH_CTX_ID,
            &token,
        );
        let ack = ops::pipe_transceive(conn, ipc_tree_id, fid, &bind).await?;
        dcerpc::check_bind_ack(&ack)?;
        Ok(SealedRpc {
            tree_id: ipc_tree_id,
            fid,
            key: service_ticket.session_key.clone(),
            seq: 0,
            call_id: 1,
        })
    }

    /// Make one sealed call: seal `stub` for `opnum`, send it, and return the decrypted response
    /// stub. Advances the sequence number and call id.
    pub async fn call(
        &mut self,
        conn: &mut Connection,
        opnum: u16,
        stub: &[u8],
    ) -> Result<Vec<u8>, RpcAuthError> {
        // Consume this call's sequence/call id BEFORE the fallible send+parse: a GSS sequence
        // number is burned the moment the sealed request is built for the wire, so on any error the
        // association must not re-seal at the same seq (that would desync from the server).
        let seq = self.seq;
        let call_id = self.call_id;
        self.seq += 1;
        self.call_id += 1;
        let req = dcerpc::build_request_sealed(opnum, stub, &self.key, seq, call_id, AUTH_CTX_ID);
        let resp = ops::pipe_transceive(conn, self.tree_id, self.fid, &req).await?;
        let plain = dcerpc::parse_response_sealed(&resp, &self.key)?;
        Ok(plain)
    }

    /// Close the pipe handle (best-effort).
    pub async fn close(self, conn: &mut Connection) {
        let _ = ops::close(conn, self.tree_id, self.fid).await;
    }
}
