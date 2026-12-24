//! Pure-Rust SMB2/3 client and (on Windows) the Win32 fast-path backend for ShareMapper.
//!
//! Build order (see `../../DESIGN.md` §5): this increment lands the runtime-free wire layer
//! ([`wire`]) — transport framing, the SMB2 header, and NEGOTIATE. On top of it will come the
//! async transport, SPNEGO/NTLM/Kerberos session-setup (via `sm-auth` + `sspi`), tree-connect,
//! file operations, and DCERPC/`srvsvc` for share enumeration.

#![forbid(unsafe_code)]

pub mod bkrp;
pub mod client;
pub mod crypt;
pub mod dcerpc;
pub mod lsarpc;
pub mod ntlm;
pub mod ops;
pub mod rpcauth;
pub mod sd;
pub mod session;
pub mod sign;
pub mod srvsvc;
pub mod transport;
pub mod wire;
