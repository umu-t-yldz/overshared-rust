//! Core data model shared across the scan pipeline.

use serde::{Deserialize, Serialize};

/// A target computer, from AD discovery or a supplied host list.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Computer {
    /// Best name to connect with (dNSHostName if known, else cn/host string).
    pub name: String,
    pub dns_hostname: Option<String>,
    pub operating_system: Option<String>,
    /// Whether TCP/445 was found reachable during the port-filter stage.
    pub reachable_445: bool,
    /// AD domain this computer was discovered from, on a multi-domain (`--domains-file`) run. `None`
    /// for single-domain and host-list scans. Optional + omitted-when-absent so older `results.json`
    /// baselines still deserialize and single-domain output stays byte-for-byte unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

impl Computer {
    pub fn new<S: Into<String>>(name: S) -> Self {
        Computer {
            name: name.into(),
            dns_hostname: None,
            operating_system: None,
            reachable_445: false,
            domain: None,
        }
    }
}

/// Allow or Deny ACE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessType {
    Allow,
    Deny,
}

impl std::fmt::Display for AccessType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AccessType::Allow => write!(f, "Allow"),
            AccessType::Deny => write!(f, "Deny"),
        }
    }
}

/// A single access-control entry on a share.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareAcl {
    pub computer: String,
    pub share_name: String,
    pub share_path: Option<String>,
    pub share_remark: Option<String>,
    /// Trustee / principal, e.g. `Everyone`, `DEMO\\Domain Users`.
    pub identity: String,
    /// Human-readable permission string, e.g. `Read`, `Change`, `Full`.
    pub permissions: String,
    pub access_type: AccessType,
    /// Raw trustee SID (`S-1-5-...`) when the backend resolved one (pure-Rust path). Lets the
    /// BloodHound export key a trustee by SID so the edge merges with an existing AD principal
    /// node. `None` on backends that surface only a display name. Optional + omitted-when-absent
    /// so older `results.json` baselines still deserialize.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// Raw access mask of the ACE, when the backend exposes it. `permissions` is a lossy
    /// human-readable bucket of this (e.g. `Custom` / `Read/Write`); the mask lets consumers such as
    /// the BloodHound export classify read vs. write capability precisely. Optional +
    /// omitted-when-absent so older `results.json` baselines still deserialize.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_mask: Option<u32>,
}

/// An SMB share together with the ACLs collected for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Share {
    pub computer: String,
    pub name: String,
    pub path: Option<String>,
    pub remark: Option<String>,
    pub acls: Vec<ShareAcl>,
}

/// Why a finding was flagged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskLevel {
    /// Excessive read access granted to a broad group.
    ExcessiveRead,
    /// Excessive write access granted to a broad group.
    ExcessiveWrite,
    /// Share name is inherently high risk (e.g. `c$`, `wwwroot`).
    HighRisk,
}

impl std::fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RiskLevel::ExcessiveRead => write!(f, "Excessive Read"),
            RiskLevel::ExcessiveWrite => write!(f, "Excessive Write"),
            RiskLevel::HighRisk => write!(f, "High Risk"),
        }
    }
}

/// A flagged ACL / share.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub computer: String,
    pub share_name: String,
    pub share_path: Option<String>,
    pub identity: String,
    pub permissions: String,
    pub risk: RiskLevel,
    pub reason: String,
}

/// A single per-object NTFS access-control entry (file/directory DACL), from a `--file-acls` crawl.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NtfsAce {
    /// Trustee / principal, e.g. `Everyone`, `DEMO\\Domain Users`, or a raw SID when unresolved.
    pub identity: String,
    /// Human-readable NTFS right, e.g. `FullControl`, `Modify`, `ReadAndExecute`, `Write`.
    pub permissions: String,
    pub access_type: AccessType,
    /// Raw trustee SID (`S-1-5-...`) when the backend resolved one. Optional + omitted-when-absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// Raw access mask of the ACE, a precise superset of the `permissions` bucket. Optional +
    /// omitted-when-absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_mask: Option<u32>,
}

/// A file or folder found while crawling a readable share.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub computer: String,
    pub share_name: String,
    pub unc_path: String,
    pub relative_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    pub interesting: bool,
    pub interest_reason: Option<String>,
    /// NTFS owner principal (resolved name / well-known / raw SID). Populated only by a `--file-acls`
    /// crawl; serde-default + omitted-when-absent so existing `results.json` stays byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// NTFS group principal (see `owner`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Per-object NTFS DACL. Empty unless a `--file-acls` crawl collected it; serde-default +
    /// omitted-when-empty so existing `results.json` stays byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ntfs_acls: Vec<NtfsAce>,
    /// File bytes read over the SMB session during a pure-Rust crawl, so secret parsing works for
    /// a remote / pass-the-hash identity that has no OS UNC session to this host. `None` for
    /// OS-UNC and local crawls (those read from `unc_path` on demand). Never serialized into
    /// reports — this holds raw file contents.
    #[serde(skip)]
    pub content: Option<Vec<u8>>,
}

/// A credential/secret recovered from a crawled file by the `sm-secrets` engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretFinding {
    pub computer: String,
    pub share_name: String,
    pub relative_path: String,
    pub unc_path: String,
    /// Parser/source kind, e.g. `gpp-cpassword`, `connection-string`, `aws-credentials`.
    pub kind: String,
    pub username: Option<String>,
    pub secret: Option<String>,
    pub note: Option<String>,
    /// True if `secret` is plaintext; false if still encoded/encrypted (DPAPI, base64, …).
    pub decrypted: bool,
}

/// A content-rule hit (roadmap M-v2.2): a user-tunable hunting rule that fired on a crawled file,
/// running beside the typed secret parsers. Carries where it fired and why, not the file content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentMatch {
    pub computer: String,
    pub share_name: String,
    pub relative_path: String,
    pub unc_path: String,
    pub rule_id: String,
    /// Rule severity: `high` / `medium` / `low` / `info`.
    pub severity: String,
    pub reason: String,
}

/// A deterministic, offline per-share "purpose + sensitivity" profile (layer A of the share
/// profiler). Produced by [`crate::share_profile::compute`] as a strictly-additive post-processing
/// pass over a [`ScanResults`]; the report layer reads these and never recomputes them. Fields are
/// plain serde data (strings, not enums) so old and new `results.json` always deserialize —
/// [`ContentMatch::severity`] sets the precedent. Carries NO secret values, usernames, or file
/// content: `rationale` holds only pre-redacted signal text (counts, kinds, trustee names).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ShareProfile {
    pub computer: String,
    pub share_name: String,
    /// Stable kebab-case purpose id (`Purpose::token()`), e.g. `finance`, `vm-images`.
    pub purpose: String,
    /// Human-readable purpose label (`Purpose::label()`).
    pub purpose_label: String,
    /// Classifier confidence, 0-100.
    pub confidence: u8,
    /// Runner-up purpose token when the evidence was close (the 80% rule); omitted otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_purpose: Option<String>,
    /// Legacy [`crate::fingerprint::classify_share`] label when it was not `UNKNOWN`. The legacy
    /// `role` vocabulary and the new `purpose` deliberately differ for some shares (e.g. `Finance`
    /// is legacy "Office documents" but new `finance`); this carries both so neither is lost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_role: Option<String>,
    /// Sensitivity score, 0-100, higher = more sensitive / exposed.
    pub sensitivity: u8,
    /// Band label for `sensitivity`: `minimal|low|medium|high|critical`.
    pub band: String,
    /// Content (data-at-rest) sub-score, 0-70.
    pub content_score: u8,
    /// Exposure (who-can-reach-it) sub-score, 0-30.
    pub exposure_score: u8,
    /// Top (<=4) scoring signals as human-readable text, e.g. `"1 plaintext secret (+25)"`.
    pub rationale: Vec<String>,
    /// Optional enrichment from an opt-in [`crate::share_profile::ShareEnricher`] backend (a future
    /// LLM milestone). `None` for the always-on deterministic base.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrichment: Option<Enrichment>,
}

/// Optional extra labels/notes a [`crate::share_profile::ShareEnricher`] backend attaches to a
/// [`ShareProfile`]. It can never alter the deterministic purpose or score.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Enrichment {
    /// Backend name (e.g. `none`, or a future LLM backend id).
    pub source: String,
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Aggregate results of a full scan.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanResults {
    pub domain: Option<String>,
    pub computers: Vec<Computer>,
    pub shares: Vec<Share>,
    pub files: Vec<FileEntry>,
    pub findings: Vec<Finding>,
    pub secrets: Vec<SecretFinding>,
    /// Content-rule hits (M-v2.2). Serde-default so older `results.json` baselines still load.
    #[serde(default)]
    pub content_matches: Vec<ContentMatch>,
    /// Per-share purpose + sensitivity profiles (share profiler, layer A). Serde-default +
    /// omitted-when-empty so a scan that produces no profiles yields byte-identical `results.json`
    /// and older baselines still deserialize.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub share_profiles: Vec<ShareProfile>,
    pub started: String,
    pub finished: String,
}
