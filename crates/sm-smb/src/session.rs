//! SMB2 authenticated session setup.
//!
//! Drives the two-leg SESSION_SETUP exchange, carrying NTLM tokens produced by [`crate::ntlm`]
//! and driven by an [`sm_auth::Credential`]. On success the connection carries the session id
//! and the exported session key (for later signing).
//!
//! Credential mapping handled here: `Password` (NT hash derived from the plaintext) and
//! `NtlmHash` (pass-the-hash — the hash is used directly). `CurrentContext`/`Anonymous`/
//! `Kerberos` are not handled by the NTLM [`authenticate`] path; Kerberos goes through
//! [`authenticate_kerberos`], which takes a pure-Rust `sm-krb` SPNEGO token + session key.

use sm_auth::Credential;

use crate::ntlm::{self, Challenge};
use crate::transport::{Connection, SmbError};
use crate::wire::{self, Command, SessionSetupRequest, SessionSetupResponse};

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error(transparent)]
    Smb(#[from] SmbError),
    #[error("wire: {0}")]
    Wire(#[from] wire::WireError),
    #[error("ntlm: {0}")]
    Ntlm(#[from] ntlm::NtlmError),
    #[error("authentication failed (logon failure)")]
    LogonFailure,
    #[error("access denied")]
    AccessDenied,
    #[error("unexpected status 0x{0:08x} during session setup")]
    UnexpectedStatus(u32),
    #[error("credential type {0} not supported by the NTLM path")]
    Unsupported(&'static str),
    #[error("server did not issue a challenge")]
    NoChallenge,
}

type Result<T> = std::result::Result<T, SessionError>;

const WORKSTATION: &str = "SHAREMAPPER";

/// Extract the NT hash + principal from a credential for the NTLM path.
fn ntlm_material(cred: &Credential) -> Result<([u8; 16], String, String)> {
    match cred {
        Credential::Password {
            principal,
            password,
        } => {
            let nt = ntlm::nt_hash(password.expose());
            Ok((nt, principal.user.clone(), principal.domain.clone()))
        }
        Credential::NtlmHash { principal, nt } => Ok((
            *nt.as_bytes(),
            principal.user.clone(),
            principal.domain.clone(),
        )),
        Credential::CurrentContext => Err(SessionError::Unsupported("current-context")),
        Credential::Anonymous => Err(SessionError::Unsupported("anonymous")),
        Credential::Kerberos { .. } => Err(SessionError::Unsupported("kerberos")),
    }
}

/// Authenticate `conn` (already NEGOTIATEd) with `cred` via NTLMv2. On success `conn.session_id`
/// and `conn.session_key` are populated.
pub async fn authenticate(conn: &mut Connection, cred: &Credential) -> Result<()> {
    let (nt, user, domain) = ntlm_material(cred)?;
    let is_311 = conn.dialect == wire::dialect::SMB_3_1_1;
    let server_signs = conn.server_security_mode
        & (wire::security_mode::SIGNING_ENABLED | wire::security_mode::SIGNING_REQUIRED)
        != 0;

    // Leg 1: send the NTLM NEGOTIATE (type-1) as the security buffer.
    let negotiate = ntlm::build_negotiate();
    let req = SessionSetupRequest {
        security_mode: wire::security_mode::SIGNING_ENABLED as u8,
        security_buffer: &negotiate,
    };
    let header = conn.request_header(Command::SessionSetup, 0);
    let mut body = wire::Writer::new();
    req.encode(&mut body);
    // On 3.1.1 every NEGOTIATE/SESSION_SETUP message feeds the preauth-integrity hash; this leg
    // is unsigned (no session key yet), so the hashed bytes equal the wire bytes.
    if is_311 {
        conn.preauth_update_message(&header, body.as_slice());
    }
    conn.send(&header, body.as_slice()).await?;

    let msg = conn.recv().await?;
    let (status, session_id) = wire::peek_status_session(&msg)?;
    if status != wire::status::MORE_PROCESSING_REQUIRED {
        return Err(classify(status));
    }
    // The server assigns the session id here; echo it on the next leg.
    conn.session_id = session_id;
    if is_311 {
        conn.update_preauth(&msg); // interim (type-2) response is unsigned
    }

    let resp = SessionSetupResponse::parse(&msg)?;
    if resp.security_buffer.is_empty() {
        return Err(SessionError::NoChallenge);
    }
    let challenge = Challenge::parse(&resp.security_buffer)?;

    // Leg 2: send the NTLM AUTHENTICATE (type-3).
    let auth = ntlm::build_authenticate(&nt, &user, &domain, WORKSTATION, &challenge, &negotiate);

    conn.session_key = auth.exported_session_key;

    let req2 = SessionSetupRequest {
        security_mode: wire::security_mode::SIGNING_ENABLED as u8,
        security_buffer: &auth.message,
    };
    let header2 = conn.request_header(Command::SessionSetup, 0); // carries session_id now
    let mut body2 = wire::Writer::new();
    req2.encode(&mut body2);

    // Send the final (type-3) leg UNSIGNED. Modern Windows — even a signing-*required* server
    // (SecurityMode has SIGNING_REQUIRED) — accepts an unsigned session-setup leg and enforces
    // signing only on subsequent requests; a *signed* 3.0.2/3.1.1 session-setup leg is instead
    // rejected with STATUS_INVALID_PARAMETER. On 3.1.1 we still fold this request into the preauth
    // hash (unsigned bytes, exactly what the server hashes) so the signing key we derive next
    // matches the server's.
    if is_311 {
        conn.preauth_update_message(&header2, body2.as_slice());
    }
    conn.send(&header2, body2.as_slice()).await?;

    let msg2 = conn.recv().await?;
    let (status2, _) = wire::peek_status_session(&msg2)?;
    if status2 != wire::status::SUCCESS {
        return Err(classify(status2));
    }

    // Protect every subsequent request (TREE_CONNECT onward). Encryption, when the caller asked for
    // it and a 3.1.1 session agreed AES-128-GCM, supersedes signing: the per-message AES-GCM tag
    // provides integrity, so an encrypted request is not also signed (MS-SMB2 3.1.4.3). Otherwise
    // sign: modern Windows (Server 2025 / Win11 24H2) enforces signing on an authenticated,
    // non-guest session even when RequireSecuritySignature is OFF — an unsigned post-auth request is
    // rejected with STATUS_ACCESS_DENIED. For 3.1.1 the key(s) derive from the final
    // preauth-integrity hash (which now includes the final, unsigned session-setup request); for
    // 3.0.x / 2.x the signing key comes straight from the session key (empty preauth hash).
    let preauth = conn.preauth_hash;
    let ctx: &[u8] = if is_311 { &preauth } else { &[] };
    let encrypted = conn.want_encryption && conn.enable_encryption(ctx);
    if !encrypted && server_signs {
        conn.enable_signing(ctx);
    }

    Ok(())
}

/// Authenticate `conn` (already NEGOTIATEd) as the holder of a Kerberos service ticket: builds the
/// SPNEGO AP-REQ blob and derives the SMB session key via `sm-krb`, then runs the single-leg
/// SESSION_SETUP. The high-level entry point for Kerberos SMB auth (no password on the wire).
pub async fn kerberos_login(
    conn: &mut Connection,
    tgt: &sm_krb::Tgt,
    ticket: &sm_krb::ServiceTicket,
) -> Result<()> {
    let blob =
        sm_krb::spnego::build_spnego_ap_req(tgt, ticket, sm_krb::spnego::gss_flag::SMB_DEFAULT);
    let key = sm_krb::spnego::smb_session_key(&ticket.session_key);
    authenticate_kerberos(conn, &blob, key).await
}

/// Authenticate `conn` (already NEGOTIATEd) with a Kerberos SPNEGO `NegTokenInit` token (built by
/// [`sm_krb::spnego::build_spnego_ap_req`]) and the matching 16-byte SMB session key (from
/// [`sm_krb::spnego::smb_session_key`]). Unlike NTLM this is a single round-trip: the server
/// returns STATUS_SUCCESS directly (the AP-REP in its response security buffer is not needed since
/// we send no subkey). On success `conn.session_id`/`conn.session_key` are populated and signing
/// (or encryption) is enabled, exactly as for the NTLM path.
pub async fn authenticate_kerberos(
    conn: &mut Connection,
    spnego_token: &[u8],
    smb_session_key: [u8; 16],
) -> Result<()> {
    let is_311 = conn.dialect == wire::dialect::SMB_3_1_1;
    let server_signs = conn.server_security_mode
        & (wire::security_mode::SIGNING_ENABLED | wire::security_mode::SIGNING_REQUIRED)
        != 0;

    let req = SessionSetupRequest {
        security_mode: wire::security_mode::SIGNING_ENABLED as u8,
        security_buffer: spnego_token,
    };
    let header = conn.request_header(Command::SessionSetup, 0); // new session: session_id is 0
    let mut body = wire::Writer::new();
    req.encode(&mut body);
    // Fold the (unsigned) SESSION_SETUP request into the 3.1.1 preauth hash, like the NTLM final leg.
    if is_311 {
        conn.preauth_update_message(&header, body.as_slice());
    }
    conn.send(&header, body.as_slice()).await?;

    let msg = conn.recv().await?;
    let (status, session_id) = wire::peek_status_session(&msg)?;
    conn.session_id = session_id;
    if status != wire::status::SUCCESS {
        return Err(classify(status));
    }
    conn.session_key = smb_session_key;

    // Derive signing/encryption keys from the final preauth hash (NEGOTIATE + this SESSION_SETUP
    // request); the SUCCESS response, as for NTLM, is not folded.
    let preauth = conn.preauth_hash;
    let ctx: &[u8] = if is_311 { &preauth } else { &[] };
    let encrypted = conn.want_encryption && conn.enable_encryption(ctx);
    if !encrypted && server_signs {
        conn.enable_signing(ctx);
    }
    Ok(())
}

fn classify(status: u32) -> SessionError {
    match status {
        wire::status::LOGON_FAILURE => SessionError::LogonFailure,
        wire::status::ACCESS_DENIED => SessionError::AccessDenied,
        other => SessionError::UnexpectedStatus(other),
    }
}
