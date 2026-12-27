//! overShared — cross-platform SMB share discovery and risk analysis.
//!
//! This is a Rust rewrite of the original PowerShell overShared. The scan pipeline is:
//!
//! 1. **Discover** target computers (Active Directory via LDAP, or a supplied host list).
//! 2. **Filter** for hosts reachable on TCP/445.
//! 3. **Enumerate** SMB shares and their ACLs.
//! 4. **Analyze** ACLs for excessive privileges and high-risk shares.
//! 5. **Report** results as CSV files and an HTML summary.

pub mod analysis;
pub mod cli;
pub mod config;
pub mod content_rules;
pub mod crawl;
pub mod diff;
pub mod discovery;
pub mod dpapi_online;
pub mod dpapi_resolve;
pub mod enrich_llm;
pub mod fingerprint;
pub mod insights;
pub mod model;
pub mod pipeline;
pub mod posture;
pub mod ratelimit;
pub mod report;
pub mod resume;
pub mod secrets;
pub mod share_profile;
pub mod smb;
pub mod util;
