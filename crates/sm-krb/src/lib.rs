//! Pure-Rust Kerberos v5 (RFC 4120) building blocks for Active Directory authentication.
//!
//! Built in layers: [`crypto`] is the RFC 3961/3962 encryption/checksum core (AES-CTS-HMAC-SHA1,
//! the etypes a modern AD KDC uses). Later layers (ASN.1 DER, AS-REQ/TGS-REQ, AP-REQ + SPNEGO,
//! and SMB/LDAP wire-up) build on it. No C/crypto build dependencies.

pub mod asn1;
pub mod ccache;
pub mod client;
pub mod crypto;
pub mod gss;
pub mod kirbi;
pub mod messages;
pub mod roast;
pub mod spnego;
pub mod tgs;
pub mod time;

pub use ccache::{parse as parse_ccache, Ccache, CcacheError};
pub use client::{
    as_rep_roast, derive_user_key, get_service_ticket, get_tgt, get_tgt_with_key, KrbError, Tgt,
};
pub use crypto::{Etype, Key, KrbCryptoError};
pub use kirbi::{build_kirbi, parse_kirbi, KirbiError};
pub use roast::{krb5asrep_hash, krb5tgs_hash, RoastError};
pub use tgs::ServiceTicket;
