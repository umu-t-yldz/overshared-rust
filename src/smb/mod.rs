//! SMB share + ACL enumeration.
//!
//! The enumeration backend is abstracted behind [`ShareEnumerator`] so different
//! implementations can be swapped in:
//! * `libsmb` (feature `smb`): backed by libsmbclient via the `pavao` crate (Linux).
//! * [`UnavailableEnumerator`]: compiled in when no backend feature is enabled, so the
//!   rest of the pipeline (discovery, port filtering, reporting) still builds and runs.

use crate::model::Share;
use sm_auth::{Credential, NtHash, Principal, Secret};

#[cfg(feature = "smb")]
pub mod libsmb;

pub mod pure;

#[cfg(all(windows, not(feature = "smb")))]
pub mod windows_native;

/// Credentials used when connecting to a host for share enumeration.
#[derive(Debug, Clone, Default)]
pub struct SmbCredentials {
    pub domain: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    /// NT hash (or `LM:NT`) for pass-the-hash — routes to the pure-Rust backend.
    pub nt_hash: Option<String>,
    /// Force the pure-Rust backend even when the platform fast-path is available.
    pub force_pure: bool,
}

impl SmbCredentials {
    fn principal(&self) -> anyhow::Result<Principal> {
        let user = self
            .username
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("a username is required for these credentials"))?;
        let p = if user.contains('\\') || user.contains('@') {
            Principal::parse(user)?
        } else if let Some(dom) = self.domain.as_deref().filter(|d| !d.is_empty()) {
            Principal::parse(&format!("{dom}\\{user}"))?
        } else {
            Principal::parse(user)?
        };
        Ok(p)
    }

    /// Build an explicit [`Credential`] from the supplied inputs, or `None` when none were given
    /// (meaning: use the caller's context / platform fast-path).
    pub fn explicit_credential(&self) -> anyhow::Result<Option<Credential>> {
        if let Some(hash) = self.nt_hash.as_deref().filter(|h| !h.is_empty()) {
            let principal = self.principal()?;
            let nt = NtHash::parse(hash)?;
            return Ok(Some(Credential::NtlmHash { principal, nt }));
        }
        if let Some(pw) = self.password.as_deref() {
            if self.username.is_some() {
                let principal = self.principal()?;
                return Ok(Some(Credential::Password {
                    principal,
                    password: Secret::new(pw.to_string()),
                }));
            }
        }
        Ok(None)
    }
}

/// The credential to use for a pure-Rust **session crawl** (walk + read files over the SMB
/// session), or `None` when the caller-context platform fast-path backend is in effect — in which
/// case crawling falls back to the OS UNC layer as the caller's identity.
///
/// Mirrors the backend routing in [`make_enumerator`]: the pure-Rust path is taken when explicit
/// credentials were supplied (password / pass-the-hash) or `--pure` was forced.
pub fn pure_crawl_credential(creds: &SmbCredentials) -> anyhow::Result<Option<Credential>> {
    let explicit = creds.explicit_credential()?;
    if explicit.is_some() || creds.force_pure {
        Ok(Some(explicit.unwrap_or(Credential::Anonymous)))
    } else {
        Ok(None)
    }
}

/// Something that can list shares (and ideally their ACLs) on a host.
pub trait ShareEnumerator: Send + Sync {
    /// Enumerate shares on `host`. Returns an error if the host could not be queried.
    fn enumerate(&self, host: &str) -> anyhow::Result<Vec<Share>>;

    /// Short name of the backend, for logging/reporting.
    fn backend_name(&self) -> &'static str;
}

/// Placeholder backend used when no SMB feature is compiled in.
pub struct UnavailableEnumerator;

impl ShareEnumerator for UnavailableEnumerator {
    fn enumerate(&self, _host: &str) -> anyhow::Result<Vec<Share>> {
        anyhow::bail!(
            "no SMB backend compiled in — rebuild with `--features smb` (requires libsmbclient)"
        )
    }

    fn backend_name(&self) -> &'static str {
        "unavailable"
    }
}

/// Construct the active enumerator for the supplied credentials and build.
///
/// Routing:
/// * **Explicit credentials** (password / pass-the-hash) or `--pure` → the **pure-Rust** backend
///   (the only one that performs remote auth and pass-the-hash, and it is cross-platform).
/// * **No explicit credentials** → the platform fast-path using the caller's own context:
///   libsmbclient when the `smb` feature is built, else Windows-native on Windows, else an
///   anonymous pure-Rust session on other platforms.
pub fn make_enumerator(creds: SmbCredentials) -> anyhow::Result<Box<dyn ShareEnumerator>> {
    let explicit = creds.explicit_credential()?;
    if explicit.is_some() || creds.force_pure {
        let cred = explicit.unwrap_or(Credential::Anonymous);
        return Ok(Box::new(pure::PureRustEnumerator::new(cred)));
    }

    #[cfg(feature = "smb")]
    {
        return Ok(Box::new(libsmb::LibSmbEnumerator::new(creds)));
    }
    #[cfg(all(windows, not(feature = "smb")))]
    {
        Ok(Box::new(windows_native::WinShareEnumerator::new(creds)))
    }
    #[cfg(all(not(windows), not(feature = "smb")))]
    {
        let _ = creds;
        // No caller-context SMB on non-Windows without libsmbclient: fall back to an anonymous
        // pure-Rust session (works against hosts that allow null sessions).
        Ok(Box::new(pure::PureRustEnumerator::new(
            Credential::Anonymous,
        )))
    }
}
