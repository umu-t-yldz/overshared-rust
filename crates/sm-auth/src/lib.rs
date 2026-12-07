//! Credential model and authentication material for ShareMapper.
//!
//! This crate is the single source of truth for *how* ShareMapper authenticates, shared by
//! the SMB session-setup layer (`sm-smb`) and the LDAP binder (`sm-ldap`). It is deliberately
//! dependency-free (only `zeroize`/`thiserror`) so the whole workspace can build and test the
//! credential logic without pulling in a crypto/protocol stack. The actual NTLM / pass-the-hash
//! / Kerberos exchange (via `sspi`) is layered on top in `sm-smb` behind the `sspi-auth` feature.
//!
//! What lives here:
//! - [`Credential`] — the full auth matrix (current context, anonymous, password, NTLM hash
//!   for pass-the-hash, Kerberos ticket/keytab).
//! - [`Secret`] — a zeroized, non-logging wrapper for passwords and key material.
//! - [`NtHash`] — parsing/validation of NTLM hashes (`LM:NT` or bare NT).
//! - [`Principal`] — `DOMAIN\user`, `.\user`, `HOST\user`, `user@realm` parsing.
//! - [`LockoutGuard`] — opsec guard that halts authentication before an account is locked out.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use zeroize::Zeroize;

/// Errors from parsing or resolving credential material.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("invalid NTLM hash: {0}")]
    BadHash(String),
    #[error("empty principal")]
    EmptyPrincipal,
}

/// A secret value (password or key) that is zeroized on drop and never prints its contents.
///
/// `Debug`/`Display` render a fixed redaction so a secret can never leak into logs or error
/// messages by accident.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Secret(s.into())
    }
    /// Borrow the raw secret. Keep the borrow as short-lived as possible.
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(***)")
    }
}

impl std::fmt::Display for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("***")
    }
}

impl From<&str> for Secret {
    fn from(s: &str) -> Self {
        Secret(s.to_string())
    }
}

/// An NTLM hash used for pass-the-hash. Holds the 16-byte NT hash (the LM half is ignored).
#[derive(Clone, PartialEq, Eq)]
pub struct NtHash([u8; 16]);

impl NtHash {
    /// Parse an NTLM hash from either `LM:NT` (32:32 hex) or a bare NT hash (32 hex).
    ///
    /// Case-insensitive, locale-independent (hex only). The empty-LM sentinel is accepted.
    pub fn parse(s: &str) -> Result<Self, AuthError> {
        let s = s.trim();
        let nt_hex = match s.split_once(':') {
            Some((lm, nt)) => {
                if !(lm.len() == 32 && is_hex(lm)) {
                    return Err(AuthError::BadHash(
                        "LM half must be 32 hex chars".to_string(),
                    ));
                }
                nt
            }
            None => s,
        };
        if nt_hex.len() != 32 || !is_hex(nt_hex) {
            return Err(AuthError::BadHash(
                "NT half must be exactly 32 hex characters".to_string(),
            ));
        }
        let mut out = [0u8; 16];
        for (i, b) in out.iter_mut().enumerate() {
            let hi = hex_val(nt_hex.as_bytes()[i * 2]);
            let lo = hex_val(nt_hex.as_bytes()[i * 2 + 1]);
            *b = (hi << 4) | lo;
        }
        Ok(NtHash(out))
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Lowercase hex form of the NT hash.
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl std::fmt::Debug for NtHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Hashes are credential material — redact in debug output.
        f.write_str("NtHash(***)")
    }
}

impl Drop for NtHash {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

fn is_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

/// A parsed account principal: a domain/workstation scope plus a user name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// Domain or realm; empty means "derive from target". `"."` normalizes to local (empty
    /// domain, `local = true`).
    pub domain: String,
    pub user: String,
    /// True when the account is explicitly local to the target (`.\user`).
    pub local: bool,
}

impl Principal {
    /// Parse `DOMAIN\user`, `.\user`, `HOST\user`, `user@realm`, or a bare `user`.
    pub fn parse(s: &str) -> Result<Self, AuthError> {
        let s = s.trim();
        if s.is_empty() {
            return Err(AuthError::EmptyPrincipal);
        }
        // Accept both backslash forms (`\` and an escaped `\\` from shells).
        let s = s.replace("\\\\", "\\");
        if let Some((dom, user)) = s.split_once('\\') {
            if user.is_empty() {
                return Err(AuthError::EmptyPrincipal);
            }
            let local = dom == ".";
            return Ok(Principal {
                domain: if local {
                    String::new()
                } else {
                    dom.to_string()
                },
                user: user.to_string(),
                local,
            });
        }
        if let Some((user, realm)) = s.split_once('@') {
            if user.is_empty() || realm.is_empty() {
                return Err(AuthError::EmptyPrincipal);
            }
            // Kerberos realms are conventionally upper-case.
            return Ok(Principal {
                domain: realm.to_uppercase(),
                user: user.to_string(),
                local: false,
            });
        }
        Ok(Principal {
            domain: String::new(),
            user: s.to_string(),
            local: false,
        })
    }
}

/// Where to read a Kerberos credential cache / keytab from.
#[derive(Debug, Clone, Default)]
pub struct KerberosMaterial {
    pub ccache: Option<std::path::PathBuf>,
    pub keytab: Option<std::path::PathBuf>,
    pub realm: Option<String>,
    pub kdc: Option<String>,
}

/// The full authentication matrix. One value drives both SMB session-setup and LDAP binds.
#[derive(Debug, Clone)]
pub enum Credential {
    /// Use the caller's existing context (Windows token / default Kerberos ccache).
    CurrentContext,
    /// Null/anonymous session (legacy enumeration on misconfigured hosts).
    Anonymous,
    /// Username + plaintext password (SMB NTLMSSP/SPNEGO, LDAP simple bind over TLS).
    Password {
        principal: Principal,
        password: Secret,
    },
    /// Pass-the-hash: authenticate with the NT hash, no plaintext.
    NtlmHash { principal: Principal, nt: NtHash },
    /// Kerberos: pass-the-ticket (ccache) or keytab.
    Kerberos {
        principal: Principal,
        material: KerberosMaterial,
    },
}

impl Credential {
    /// Short label for logs (never includes secret material).
    pub fn label(&self) -> &'static str {
        match self {
            Credential::CurrentContext => "current-context",
            Credential::Anonymous => "anonymous",
            Credential::Password { .. } => "password",
            Credential::NtlmHash { .. } => "pass-the-hash",
            Credential::Kerberos { .. } => "kerberos",
        }
    }

    pub fn principal(&self) -> Option<&Principal> {
        match self {
            Credential::Password { principal, .. }
            | Credential::NtlmHash { principal, .. }
            | Credential::Kerberos { principal, .. } => Some(principal),
            _ => None,
        }
    }

    /// True if this credential requires the pure-Rust SMB backend (Win32 can't pass a hash or
    /// inject a ticket).
    pub fn requires_pure_rust(&self) -> bool {
        matches!(
            self,
            Credential::NtlmHash { .. } | Credential::Kerberos { .. }
        )
    }
}

/// Opsec guard against account lockout.
///
/// When one credential is used across many hosts, a wrong password can rack up failed logons
/// and lock the account out domain-wide. This guard counts failures against *distinct* hosts
/// and trips once the threshold is reached, so the scan stops authenticating before damage is
/// done. Checked by the SMB/LDAP layers before each auth attempt.
pub struct LockoutGuard {
    threshold: usize,
    failed_hosts: Mutex<HashSet<String>>,
    halted: AtomicBool,
}

impl LockoutGuard {
    /// `threshold` = number of distinct hosts that may fail auth before halting. A threshold of
    /// 0 disables the guard.
    pub fn new(threshold: usize) -> Self {
        LockoutGuard {
            threshold,
            failed_hosts: Mutex::new(HashSet::new()),
            halted: AtomicBool::new(false),
        }
    }

    /// Record an auth failure against `host`. Returns true if the guard has now tripped (callers
    /// should stop authenticating).
    pub fn record_failure(&self, host: &str) -> bool {
        if self.threshold == 0 {
            return false;
        }
        let n = {
            let mut set = self.failed_hosts.lock().unwrap();
            set.insert(host.to_string());
            set.len()
        };
        if n >= self.threshold {
            self.halted.store(true, Ordering::SeqCst);
        }
        self.is_halted()
    }

    pub fn is_halted(&self) -> bool {
        self.halted.load(Ordering::SeqCst)
    }

    pub fn failed_host_count(&self) -> usize {
        self.failed_hosts.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bare_nt_hash() {
        let h = NtHash::parse("31d6cfe0d16ae931b73c59d7e0c089c0").unwrap();
        assert_eq!(h.to_hex(), "31d6cfe0d16ae931b73c59d7e0c089c0");
    }

    #[test]
    fn parse_lm_colon_nt() {
        let h = NtHash::parse("aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0")
            .unwrap();
        assert_eq!(h.to_hex(), "31d6cfe0d16ae931b73c59d7e0c089c0");
    }

    #[test]
    fn reject_bad_hash() {
        assert!(NtHash::parse("deadbeef").is_err());
        assert!(NtHash::parse("zz..not..hex..zz..not..hex..zz..n").is_err());
    }

    #[test]
    fn principal_forms() {
        assert_eq!(
            Principal::parse("CORP\\alice").unwrap(),
            Principal {
                domain: "CORP".into(),
                user: "alice".into(),
                local: false
            }
        );
        let local = Principal::parse(".\\admin").unwrap();
        assert!(local.local && local.domain.is_empty() && local.user == "admin");
        let upn = Principal::parse("bob@corp.local").unwrap();
        assert_eq!(upn.domain, "CORP.LOCAL");
        assert_eq!(upn.user, "bob");
        let bare = Principal::parse("svc").unwrap();
        assert!(bare.domain.is_empty() && bare.user == "svc");
        assert!(Principal::parse("   ").is_err());
    }

    #[test]
    fn credential_routing() {
        let pth = Credential::NtlmHash {
            principal: Principal::parse("CORP\\a").unwrap(),
            nt: NtHash::parse("31d6cfe0d16ae931b73c59d7e0c089c0").unwrap(),
        };
        assert!(pth.requires_pure_rust());
        assert!(!Credential::CurrentContext.requires_pure_rust());
    }

    #[test]
    fn secret_redacts() {
        let s = Secret::new("hunter2");
        assert_eq!(format!("{s:?}"), "Secret(***)");
        assert_eq!(format!("{s}"), "***");
        assert_eq!(s.expose(), "hunter2");
    }

    #[test]
    fn lockout_guard_trips_on_distinct_hosts() {
        let g = LockoutGuard::new(3);
        assert!(!g.record_failure("h1"));
        assert!(!g.record_failure("h1")); // same host, still 1 distinct
        assert!(!g.record_failure("h2"));
        assert!(g.record_failure("h3")); // 3 distinct -> trip
        assert!(g.is_halted());
    }

    #[test]
    fn lockout_guard_disabled_with_zero() {
        let g = LockoutGuard::new(0);
        for i in 0..100 {
            assert!(!g.record_failure(&format!("h{i}")));
        }
        assert!(!g.is_halted());
    }
}
