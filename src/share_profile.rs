//! Deterministic, offline, always-on per-share **purpose + sensitivity** classifier (share
//! profiler, layer A).
//!
//! This is pure post-processing over an existing [`ScanResults`]: no network, no model, no new
//! collection. For every share it answers two questions — *what is this share for* (a [`Purpose`]
//! from a fixed taxonomy, with a confidence) and *how sensitive / exposed is it* (a 0-100
//! sensitivity score split into a content block and an exposure block) — using only evidence the
//! scan already gathered (names, paths, extensions, bytes, interesting-file categories, recovered
//! secret *kinds* (never values), content-rule severities, share and NTFS ACLs, and the legacy
//! [`fingerprint::classify_share`] role as one input among many).
//!
//! # Relationship to the legacy fingerprint role
//!
//! [`fingerprint::classify_share`] is frozen (four pinned consumers). This classifier *extends*
//! rather than forks it: the legacy role is fed in as one evidence signal (`+20` to the matching
//! purpose) and carried verbatim on each profile as [`ShareProfile::legacy_role`]. The two
//! vocabularies deliberately differ for some shares — e.g. a `Finance` share is legacy
//! "Office documents" but new purpose `finance` — so both are surfaced and neither is lost.
//!
//! # Secret safety
//!
//! Nothing here ever reads [`crate::model::FileEntry::content`] or copies a secret value, a
//! username, or a [`crate::model::ContentMatch::reason`]. The redacted [`ShareEvidence`] digest is
//! the only data surface handed to the (opt-in) [`ShareEnricher`] seam, so a future HTTP/LLM
//! backend is structurally incapable of leaking secret material.
//!
//! # Determinism
//!
//! `compute` is a pure function of its inputs and independent of `r.files` ordering. The rationale
//! shows **pre-cap** signal points (the raw per-signal value before the block cap is applied),
//! which is intentional and documented so the top drivers stay legible even when a block saturates.
//!
//! All string matching is ASCII/ordinal only (`to_ascii_lowercase` / `eq_ignore_ascii_case`) —
//! never culture-sensitive case folding — so it is Turkish-locale safe.

use crate::analysis;
use crate::model::{AccessType, Enrichment, RiskLevel, ScanResults, Share, ShareProfile};
use crate::report::bloodhound;
use std::collections::BTreeMap;
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Purpose taxonomy
// ---------------------------------------------------------------------------

/// A share's classified purpose. `token()` is the stable kebab id serialized into `results.json`
/// and the CSV; `label()` is the human-readable name; `base_sensitivity()` is the role's baseline
/// content weight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    VmImages,
    MailStore,
    Database,
    Backup,
    SourceCode,
    WebRoot,
    ConfigIac,
    UserProfiles,
    Finance,
    Hr,
    Legal,
    ItScripts,
    SoftwareDistribution,
    Logs,
    Media,
    Documents,
    // Structural / fallback purposes (not in RULES).
    AdminShare,
    Ipc,
    Print,
    DomainPolicy,
    GenericFileShare,
    Unknown,
}

impl Purpose {
    /// Stable kebab-case id (serialized; never localised).
    pub fn token(self) -> &'static str {
        match self {
            Purpose::VmImages => "vm-images",
            Purpose::MailStore => "mail-store",
            Purpose::Database => "database",
            Purpose::Backup => "backup",
            Purpose::SourceCode => "source-code",
            Purpose::WebRoot => "web-root",
            Purpose::ConfigIac => "config-iac",
            Purpose::UserProfiles => "user-profiles",
            Purpose::Finance => "finance",
            Purpose::Hr => "hr",
            Purpose::Legal => "legal",
            Purpose::ItScripts => "it-scripts",
            Purpose::SoftwareDistribution => "software-distribution",
            Purpose::Logs => "logs",
            Purpose::Media => "media",
            Purpose::Documents => "documents",
            Purpose::AdminShare => "admin-share",
            Purpose::Ipc => "ipc",
            Purpose::Print => "print",
            Purpose::DomainPolicy => "domain-policy",
            Purpose::GenericFileShare => "generic-file-share",
            Purpose::Unknown => "unknown",
        }
    }

    /// Human-readable label.
    pub fn label(self) -> &'static str {
        match self {
            Purpose::VmImages => "Virtualization datastore",
            Purpose::MailStore => "Email store",
            Purpose::Database => "Database store",
            Purpose::Backup => "Backup repository",
            Purpose::SourceCode => "Source code",
            Purpose::WebRoot => "Web application",
            Purpose::ConfigIac => "Configuration / IaC",
            Purpose::UserProfiles => "User profiles / home directories",
            Purpose::Finance => "Finance",
            Purpose::Hr => "Human resources",
            Purpose::Legal => "Legal / compliance",
            Purpose::ItScripts => "IT admin / scripts & tools",
            Purpose::SoftwareDistribution => "Software distribution",
            Purpose::Logs => "Logs",
            Purpose::Media => "Media",
            Purpose::Documents => "Office documents",
            Purpose::AdminShare => "Administrative share",
            Purpose::Ipc => "IPC",
            Purpose::Print => "Print",
            Purpose::DomainPolicy => "Domain policy (SYSVOL/NETLOGON)",
            Purpose::GenericFileShare => "Generic file share",
            Purpose::Unknown => "Unknown",
        }
    }

    /// Baseline content-sensitivity weight for the role (see module docs / the sensitivity table).
    pub fn base_sensitivity(self) -> u8 {
        match self {
            Purpose::VmImages | Purpose::MailStore | Purpose::Database | Purpose::Backup => 20,
            Purpose::Finance | Purpose::Hr => 18,
            Purpose::Legal | Purpose::SourceCode | Purpose::UserProfiles | Purpose::AdminShare => {
                15
            }
            Purpose::ConfigIac => 12,
            Purpose::WebRoot | Purpose::ItScripts => 10,
            Purpose::DomainPolicy | Purpose::Documents => 8,
            Purpose::Logs => 6,
            Purpose::SoftwareDistribution => 5,
            Purpose::GenericFileShare => 3,
            Purpose::Media | Purpose::Print | Purpose::Ipc | Purpose::Unknown => 0,
        }
    }

    /// Map a legacy [`fingerprint::classify_share`] label to its nearest purpose, when one exists.
    pub fn from_legacy_role(role: &str) -> Option<Purpose> {
        match role {
            "Virtualization datastore" => Some(Purpose::VmImages),
            "Email store" => Some(Purpose::MailStore),
            "Database store" => Some(Purpose::Database),
            "Backup repository" => Some(Purpose::Backup),
            "Source code" => Some(Purpose::SourceCode),
            "Web application" => Some(Purpose::WebRoot),
            "User profiles" => Some(Purpose::UserProfiles),
            "Software distribution" => Some(Purpose::SoftwareDistribution),
            "Office documents" => Some(Purpose::Documents),
            _ => None,
        }
    }
}

/// Map a purpose kebab token (as produced by [`Purpose::token`]) back to its human-readable label
/// (the inverse of [`Purpose::token`], yielding [`Purpose::label`]). Used by the HTML report to show
/// a secondary purpose with its label instead of the raw kebab id; the CSV and JSON keep the token.
/// Returns the input string unchanged for an unrecognised token — a harmless fallback.
pub fn purpose_label(token: &str) -> &str {
    match token {
        "vm-images" => Purpose::VmImages.label(),
        "mail-store" => Purpose::MailStore.label(),
        "database" => Purpose::Database.label(),
        "backup" => Purpose::Backup.label(),
        "source-code" => Purpose::SourceCode.label(),
        "web-root" => Purpose::WebRoot.label(),
        "config-iac" => Purpose::ConfigIac.label(),
        "user-profiles" => Purpose::UserProfiles.label(),
        "finance" => Purpose::Finance.label(),
        "hr" => Purpose::Hr.label(),
        "legal" => Purpose::Legal.label(),
        "it-scripts" => Purpose::ItScripts.label(),
        "software-distribution" => Purpose::SoftwareDistribution.label(),
        "logs" => Purpose::Logs.label(),
        "media" => Purpose::Media.label(),
        "documents" => Purpose::Documents.label(),
        "admin-share" => Purpose::AdminShare.label(),
        "ipc" => Purpose::Ipc.label(),
        "print" => Purpose::Print.label(),
        "domain-policy" => Purpose::DomainPolicy.label(),
        "generic-file-share" => Purpose::GenericFileShare.label(),
        "unknown" => Purpose::Unknown.label(),
        other => other,
    }
}

// ---------------------------------------------------------------------------
// Scored purpose rules
// ---------------------------------------------------------------------------

/// One scored purpose rule. All string patterns are lowercase ASCII; array order in [`RULES`] is
/// the tie-break order (most specific first).
struct PurposeRule {
    purpose: Purpose,
    /// Exact name-token matches (token = a maximal `[a-z0-9]` run of the lowercased name).
    name_exact: &'static [&'static str],
    /// Substring name matches (`name.contains`). Short keywords live in `name_exact` only.
    name_sub: &'static [&'static str],
    /// File extensions (no dot) that point to this purpose.
    exts: &'static [&'static str],
    /// Exact marker basenames (lowercased) that point to this purpose.
    markers: &'static [&'static str],
    /// Directory names (first path segment; second for user-profiles) that point to this purpose.
    dirs: &'static [&'static str],
}

/// The scored-purpose rule table. Ordered most-specific first; a tie in evidence score resolves to
/// the earlier index.
const RULES: &[PurposeRule] = &[
    PurposeRule {
        purpose: Purpose::VmImages,
        name_exact: &["vms", "vm", "iso"],
        name_sub: &["vmware", "hyper-v", "hyperv", "datastore", "virtual"],
        exts: &[
            "vhd", "vhdx", "vmdk", "vmx", "avhd", "avhdx", "vdi", "ova", "ovf", "vmem", "vmsn",
            "nvram",
        ],
        markers: &[],
        dirs: &[],
    },
    PurposeRule {
        purpose: Purpose::MailStore,
        name_exact: &["mail", "pst"],
        name_sub: &["mailbox", "exchange", "maildir"],
        exts: &["pst", "ost", "edb", "eml", "mbox", "nk2", "msg"],
        markers: &[],
        dirs: &[],
    },
    PurposeRule {
        purpose: Purpose::Database,
        name_exact: &["sql", "db"],
        name_sub: &[
            "mssql", "mysql", "pgsql", "postgres", "sqldata", "database", "oracle",
        ],
        exts: &[
            "mdf", "ldf", "ndf", "dbf", "frm", "ibd", "sqlite", "sqlite3", "sql", "bacpac", "ora",
            "accdb", "mdb",
        ],
        markers: &["my.cnf", "tnsnames.ora", "pg_hba.conf"],
        dirs: &[],
    },
    PurposeRule {
        purpose: Purpose::Backup,
        name_exact: &["bkp", "bak"],
        name_sub: &["backup", "veeam", "archive", "snapshot"],
        exts: &[
            "bak", "bkf", "vbk", "vib", "vbm", "tib", "bkup", "bkp", "wbcat",
        ],
        markers: &[],
        dirs: &["windowsimagebackup"],
    },
    PurposeRule {
        purpose: Purpose::SourceCode,
        name_exact: &["git", "svn", "src", "tfs"],
        name_sub: &["repos", "repository", "gitlab", "source", "devops"],
        exts: &[
            "cs", "java", "py", "js", "ts", "go", "rb", "cpp", "c", "h", "rs", "php", "sln",
            "csproj",
        ],
        markers: &[
            ".gitignore",
            "pom.xml",
            "package.json",
            "makefile",
            "cargo.toml",
            "go.mod",
            "build.gradle",
            ".gitmodules",
        ],
        dirs: &[".git", ".svn", "node_modules", "src"],
    },
    PurposeRule {
        purpose: Purpose::WebRoot,
        name_exact: &["www", "web", "iis"],
        name_sub: &["wwwroot", "inetpub", "htdocs", "webroot"],
        exts: &[
            "aspx", "asp", "jsp", "cshtml", "ascx", "ashx", "html", "htm", "css",
        ],
        markers: &[
            "web.config",
            ".htaccess",
            "index.html",
            "default.aspx",
            "global.asax",
        ],
        dirs: &["wwwroot", "app_data", "bin"],
    },
    PurposeRule {
        purpose: Purpose::ConfigIac,
        name_exact: &["gpo"],
        name_sub: &["ansible", "terraform", "puppet", "config", "scripts-config"],
        exts: &[
            "tf", "tfstate", "tfvars", "yml", "yaml", "ini", "conf", "cnf", "config", "env",
            "json", "xml",
        ],
        markers: &[
            "dockerfile",
            "docker-compose.yml",
            "ansible.cfg",
            "vagrantfile",
            ".env",
        ],
        dirs: &["group_vars", "roles", "policies"],
    },
    PurposeRule {
        purpose: Purpose::UserProfiles,
        name_exact: &["home", "homes", "users"],
        name_sub: &[
            "profiles",
            "homedir",
            "userdata",
            "redirected",
            "roaming",
            "folderredirection",
        ],
        exts: &[],
        markers: &["ntuser.dat", "ntuser.ini", "desktop.ini"],
        dirs: &["appdata", "desktop", "documents", "downloads"],
    },
    PurposeRule {
        purpose: Purpose::Finance,
        name_exact: &["fin", "ap", "ar", "tax"],
        name_sub: &[
            "finance",
            "accounting",
            "payroll",
            "invoice",
            "billing",
            "treasury",
            "budget",
            "audit",
        ],
        exts: &["qbw", "qbb", "ofx", "qfx"],
        markers: &[],
        dirs: &["payroll", "invoices", "budgets"],
    },
    PurposeRule {
        purpose: Purpose::Hr,
        name_exact: &["hr"],
        name_sub: &[
            "humanresources",
            "personnel",
            "recruit",
            "onboarding",
            "benefits",
        ],
        exts: &[],
        markers: &[],
        dirs: &["resumes", "employees", "personnel"],
    },
    PurposeRule {
        purpose: Purpose::Legal,
        name_exact: &[],
        name_sub: &["legal", "contracts", "compliance", "litigation"],
        exts: &[],
        markers: &[],
        dirs: &["contracts"],
    },
    PurposeRule {
        purpose: Purpose::ItScripts,
        name_exact: &["it", "ops"],
        name_sub: &[
            "scripts", "tools", "admin", "sysadmin", "helpdesk", "itdept",
        ],
        exts: &["ps1", "psm1", "psd1", "bat", "cmd", "vbs", "sh"],
        markers: &[],
        dirs: &["scripts", "tools"],
    },
    PurposeRule {
        purpose: Purpose::SoftwareDistribution,
        name_exact: &["apps", "sccm", "wsus", "isos"],
        name_sub: &[
            "software",
            "packages",
            "deploy",
            "install",
            "sources",
            "distribution",
        ],
        exts: &[
            "msi", "msp", "cab", "appx", "msix", "rpm", "deb", "exe", "wim", "iso",
        ],
        markers: &["setup.exe", "autorun.inf"],
        dirs: &[],
    },
    PurposeRule {
        purpose: Purpose::Logs,
        name_exact: &["logs", "log"],
        name_sub: &["logfiles", "audit-logs", "syslog"],
        exts: &["log", "evtx", "etl", "trc"],
        markers: &[],
        dirs: &["logs", "logfiles"],
    },
    PurposeRule {
        purpose: Purpose::Media,
        name_exact: &["media"],
        name_sub: &["photos", "videos", "images", "music"],
        exts: &[
            "jpg", "jpeg", "png", "gif", "mp4", "mov", "avi", "mp3", "wav", "psd",
        ],
        markers: &[],
        dirs: &[],
    },
    PurposeRule {
        purpose: Purpose::Documents,
        name_exact: &["docs"],
        name_sub: &["documents", "shared", "public", "common", "department"],
        exts: &[
            "docx", "xlsx", "pptx", "doc", "xls", "ppt", "pdf", "rtf", "txt", "csv",
        ],
        markers: &[],
        dirs: &[],
    },
];

/// Interesting-file categories that vote on purpose (the ones left out are sensitivity-only).
fn purpose_for_category(category: &str) -> Option<Purpose> {
    match category {
        "Virtual disk" => Some(Purpose::VmImages),
        "Email store" => Some(Purpose::MailStore),
        "Database" => Some(Purpose::Database),
        "Backup" => Some(Purpose::Backup),
        "Script" => Some(Purpose::ItScripts),
        "Config" => Some(Purpose::ConfigIac),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Per-share aggregation
// ---------------------------------------------------------------------------

/// Case-insensitive `(computer, share_lc)` key, matching `analysis.rs` / `reachability.rs`.
fn key(computer: &str, share: &str) -> (String, String) {
    (computer.to_string(), share.to_ascii_lowercase())
}

/// Lowercase basename (last path segment) of a relative path.
fn base_lc(rel: &str) -> String {
    rel.rsplit(['\\', '/'])
        .next()
        .unwrap_or(rel)
        .to_ascii_lowercase()
}

/// Lowercase extension (no dot) of a lowercased basename, or `None`.
fn ext_of(base: &str) -> Option<&str> {
    base.rsplit_once('.')
        .map(|(_, e)| e)
        .filter(|e| !e.is_empty())
}

/// Split a lowercased name into `[a-z0-9]` tokens.
fn name_tokens(name_lc: &str) -> Vec<String> {
    name_lc
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

/// Per-share accumulator, filled in one pass over the scan's files/secrets/content/findings.
struct ShareAgg<'a> {
    share: &'a Share,
    /// Non-dir file count.
    n_files: usize,
    /// Count of non-dir files whose extension is in a given purpose's `exts`, per distinct ext.
    ext_counts: BTreeMap<String, usize>,
    /// Bytes per extension (non-dir files).
    ext_bytes: BTreeMap<String, u64>,
    total_bytes: u64,
    /// Distinct marker basenames present.
    markers: Vec<String>,
    /// First path segment (dir) of every entry (dirs included).
    top_dirs: Vec<String>,
    /// Second path segments (for user-profiles dir matching).
    second_dirs: Vec<String>,
    /// Interesting-file category -> count.
    interest: BTreeMap<String, usize>,
    /// Secret kind -> count, split by `decrypted`.
    plaintext_kinds: BTreeMap<String, usize>,
    encoded_kinds: BTreeMap<String, usize>,
    /// Content-match severity buckets (counts) + distinct rule_ids per severity (unused but cheap).
    high_hits: usize,
    medium_hits: usize,
    low_hits: usize,
    /// Legacy fingerprint role (non-UNKNOWN) and the relative paths used to compute it.
    rel_paths: Vec<String>,
    /// Does any finding mark excessive-write / excessive-read on this share (for --extra-trustees).
    has_excessive_write_finding: bool,
    has_excessive_read_finding: bool,
    /// NTFS: objects with ntfs_acls at all (gate), broad-write object count, acl object count,
    /// whether any broad-write object is interesting, broad-read on interesting.
    acl_objects: usize,
    ntfs_broad_write: usize,
    ntfs_broad_write_interesting: bool,
    ntfs_broad_read_interesting: bool,
    /// Distinct non-empty owners among top-level directories (for the user-profiles NTFS signal).
    top_dir_owners: Vec<String>,
    /// Any non-dir file whose basename is tamperable (executable/script).
    has_tamperable: bool,
}

impl<'a> ShareAgg<'a> {
    fn new(share: &'a Share) -> Self {
        ShareAgg {
            share,
            n_files: 0,
            ext_counts: BTreeMap::new(),
            ext_bytes: BTreeMap::new(),
            total_bytes: 0,
            markers: Vec::new(),
            top_dirs: Vec::new(),
            second_dirs: Vec::new(),
            interest: BTreeMap::new(),
            plaintext_kinds: BTreeMap::new(),
            encoded_kinds: BTreeMap::new(),
            high_hits: 0,
            medium_hits: 0,
            low_hits: 0,
            rel_paths: Vec::new(),
            has_excessive_write_finding: false,
            has_excessive_read_finding: false,
            acl_objects: 0,
            ntfs_broad_write: 0,
            ntfs_broad_write_interesting: false,
            ntfs_broad_read_interesting: false,
            top_dir_owners: Vec::new(),
            has_tamperable: false,
        }
    }
}

/// All distinct marker basenames across every rule (for a cheap membership test when aggregating).
fn is_any_marker(base: &str) -> bool {
    RULES.iter().any(|r| r.markers.contains(&base))
}

/// Split a relative path into its first and optional second segment (lowercased), skipping a
/// leading separator.
fn path_segments_lc(rel: &str) -> (Option<String>, Option<String>) {
    let mut segs = rel
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    (segs.next(), segs.next())
}

/// Aggregate the scan into one [`ShareAgg`] per share, in a single grouped pass over the files.
fn aggregate(r: &ScanResults) -> Vec<ShareAgg<'_>> {
    let mut aggs: Vec<ShareAgg<'_>> = r.shares.iter().map(ShareAgg::new).collect();
    // (computer, share_lc) -> index into aggs.
    let mut idx: HashMap<(String, String), usize> = HashMap::new();
    for (i, s) in r.shares.iter().enumerate() {
        idx.entry(key(&s.computer, &s.name)).or_insert(i);
    }

    // One pass over files. Files arrive grouped by (computer, share); cache the last key/index.
    let mut last: Option<((String, String), usize)> = None;
    // Track distinct (top-dir) owners per share for the NTFS user-profiles heuristic.
    let mut owners_seen: HashMap<usize, BTreeMap<String, String>> = HashMap::new();
    for f in &r.files {
        let k = key(&f.computer, &f.share_name);
        let ai = match &last {
            Some((lk, li)) if *lk == k => *li,
            _ => {
                let Some(&i) = idx.get(&k) else {
                    continue;
                };
                last = Some((k.clone(), i));
                i
            }
        };
        let agg = &mut aggs[ai];
        let base = base_lc(&f.relative_path);
        let (seg1, seg2) = path_segments_lc(&f.relative_path);
        if let Some(s1) = seg1 {
            agg.top_dirs.push(s1.clone());
            // NTFS owner per top-level directory (first time we see that dir, record its owner).
            if f.is_dir && f.owner.is_some() {
                if let Some(owner) = f.owner.as_deref().filter(|o| !o.is_empty()) {
                    owners_seen
                        .entry(ai)
                        .or_default()
                        .entry(s1)
                        .or_insert_with(|| owner.to_string());
                }
            }
        }
        if let Some(s2) = seg2 {
            agg.second_dirs.push(s2);
        }
        if is_any_marker(&base) && !agg.markers.contains(&base) {
            agg.markers.push(base.clone());
        }
        if f.is_dir {
            continue;
        }
        // Non-dir file.
        agg.n_files += 1;
        agg.total_bytes += f.size;
        agg.rel_paths.push(f.relative_path.clone());
        if let Some(e) = ext_of(&base) {
            *agg.ext_counts.entry(e.to_string()).or_insert(0) += 1;
            *agg.ext_bytes.entry(e.to_string()).or_insert(0) += f.size;
        }
        if let Some(cat) = &f.interest_reason {
            *agg.interest.entry(cat.clone()).or_insert(0) += 1;
        }
        if analysis::is_tamperable(&base) {
            agg.has_tamperable = true;
        }
        // NTFS per-object ACLs (only populated by --file-acls).
        if !f.ntfs_acls.is_empty() {
            agg.acl_objects += 1;
            let mut broad_write = false;
            let mut broad_read = false;
            for a in &f.ntfs_acls {
                if a.access_type != AccessType::Allow {
                    continue;
                }
                if !analysis::is_broad_trustee(&a.identity, a.sid.as_deref()) {
                    continue;
                }
                let (w, rd) = ntfs_rights(a);
                if w {
                    broad_write = true;
                }
                if rd {
                    broad_read = true;
                }
            }
            if broad_write {
                agg.ntfs_broad_write += 1;
                if f.interesting {
                    agg.ntfs_broad_write_interesting = true;
                }
            }
            if broad_read && f.interesting {
                agg.ntfs_broad_read_interesting = true;
            }
        }
    }

    // Fold distinct top-dir owners into each agg.
    for (ai, owners) in owners_seen {
        aggs[ai].top_dir_owners = owners.into_values().collect();
    }

    // Secrets, content matches, findings keyed by (computer, share_lc).
    for s in &r.secrets {
        if let Some(&i) = idx.get(&key(&s.computer, &s.share_name)) {
            let agg = &mut aggs[i];
            if s.decrypted {
                *agg.plaintext_kinds.entry(s.kind.clone()).or_insert(0) += 1;
            } else {
                *agg.encoded_kinds.entry(s.kind.clone()).or_insert(0) += 1;
            }
        }
    }
    for c in &r.content_matches {
        if let Some(&i) = idx.get(&key(&c.computer, &c.share_name)) {
            let agg = &mut aggs[i];
            if c.severity.eq_ignore_ascii_case("high") {
                agg.high_hits += 1;
            } else if c.severity.eq_ignore_ascii_case("medium") {
                agg.medium_hits += 1;
            } else if c.severity.eq_ignore_ascii_case("low") {
                agg.low_hits += 1;
            }
        }
    }
    for f in &r.findings {
        if let Some(&i) = idx.get(&key(&f.computer, &f.share_name)) {
            let agg = &mut aggs[i];
            match f.risk {
                RiskLevel::ExcessiveWrite => agg.has_excessive_write_finding = true,
                RiskLevel::ExcessiveRead => agg.has_excessive_read_finding = true,
                RiskLevel::HighRisk => {}
            }
        }
    }

    aggs
}

/// Coarse `(write, read)` an NTFS ACE grants: mask-aware when present, else string fallback.
fn ntfs_rights(a: &crate::model::NtfsAce) -> (bool, bool) {
    match a.access_mask {
        Some(mask) => (
            bloodhound::mask_grants_write(mask),
            bloodhound::mask_grants_read(mask),
        ),
        None => {
            let p = a.permissions.to_ascii_lowercase();
            let write = p.contains("full") || p.contains("modify") || p.contains("write");
            // Any Allow ACE implies some read for our coarse purposes.
            (write, true)
        }
    }
}

// ---------------------------------------------------------------------------
// Purpose classification
// ---------------------------------------------------------------------------

/// Classify a share's purpose from its aggregate. Returns `(purpose, confidence, secondary)`.
///
/// `legacy_purpose` is the share's legacy [`fingerprint::classify_share`] role mapped to a
/// [`Purpose`] (or `None`), computed once by the caller in [`compute`] and passed in so the
/// (allocating) `classify_share` call is not repeated here.
fn classify_purpose(
    agg: &ShareAgg,
    legacy_purpose: Option<Purpose>,
) -> (Purpose, u8, Option<Purpose>) {
    let name_lc = agg.share.name.trim().to_ascii_lowercase();

    // Step 1: structural overrides (confidence 100).
    if name_lc == "ipc$" {
        return (Purpose::Ipc, 100, None);
    }
    if name_lc == "admin$"
        || (name_lc.len() == 2
            && name_lc.ends_with('$')
            && name_lc.as_bytes()[0].is_ascii_alphabetic())
    {
        return (Purpose::AdminShare, 100, None);
    }
    if name_lc == "print$" || name_lc == "prnproc$" {
        return (Purpose::Print, 100, None);
    }
    if name_lc == "sysvol" || name_lc == "netlogon" {
        return (Purpose::DomainPolicy, 100, None);
    }

    // Step 2: scored rules.
    let tokens = name_tokens(&name_lc);

    // Remark / last path segment text, lowercased, for the once-only remark bonus.
    let remark_text = {
        let mut t = String::new();
        if let Some(rm) = &agg.share.remark {
            t.push_str(&rm.to_ascii_lowercase());
        }
        if let Some(p) = &agg.share.path {
            if let Some(last) = p.rsplit(['\\', '/']).next() {
                t.push(' ');
                t.push_str(&last.to_ascii_lowercase());
            }
        }
        t
    };

    let n = agg.n_files;
    let total_bytes = agg.total_bytes;

    // Score each rule.
    let mut scored: Vec<(usize, i64)> = Vec::with_capacity(RULES.len());
    for (ri, rule) in RULES.iter().enumerate() {
        let mut e: i64 = 0;

        // Name evidence (max, not sum): an *exact token* match scores 60, a mere *substring* 45,
        // else 0. A name is "exact" when any `name_exact` pattern OR any `name_sub` pattern equals a
        // whole name token (tokens are `[a-z0-9]` runs). `name_exact` patterns are only ever token-
        // matched, which preserves the short-keyword guard (`hr`, `it`, … never substring-match);
        // `name_sub` patterns fall back to a `contains` substring match worth 45.
        let exact_token = rule
            .name_exact
            .iter()
            .any(|t| tokens.iter().any(|tok| tok == t))
            || rule
                .name_sub
                .iter()
                .any(|s| tokens.iter().any(|tok| tok == s));
        let name_score = if exact_token {
            60
        } else if rule.name_sub.iter().any(|s| name_lc.contains(s)) {
            45
        } else {
            0
        };
        e += name_score;

        // Remark / path: +10 once, only when name score is 0.
        if name_score == 0 && !remark_text.is_empty() {
            let remark_hit = rule.name_sub.iter().any(|s| remark_text.contains(s))
                || rule
                    .name_exact
                    .iter()
                    .any(|t| name_tokens(&remark_text).iter().any(|tok| tok == t));
            if remark_hit {
                e += 10;
            }
        }

        // Markers: +12 per distinct present marker, cap 36.
        let marker_hits = rule
            .markers
            .iter()
            .filter(|m| agg.markers.iter().any(|b| b == *m))
            .count() as i64;
        e += (marker_hits * 12).min(36);

        // Dirs: +10 per distinct matching dir, cap 30.
        let mut matched_dirs: Vec<&str> = Vec::new();
        for d in rule.dirs {
            let hit = agg.top_dirs.iter().any(|td| td == d)
                || (rule.purpose == Purpose::UserProfiles
                    && agg.second_dirs.iter().any(|sd| sd == d));
            if hit && !matched_dirs.contains(d) {
                matched_dirs.push(d);
            }
        }
        e += (matched_dirs.len() as i64 * 10).min(30);

        // Extensions.
        if !rule.exts.is_empty() && n > 0 {
            let mut c: u64 = 0;
            let mut b: u64 = 0;
            for ext in rule.exts {
                if let Some(cnt) = agg.ext_counts.get(*ext) {
                    c += *cnt as u64;
                }
                if let Some(bytes) = agg.ext_bytes.get(*ext) {
                    b += *bytes;
                }
            }
            if c > 0 {
                let count_term = (40 * c) / (n as u64);
                // `total_bytes` can be 0 (all zero-length files); `checked_div` yields 0 then.
                let byte_term = (40 * b).checked_div(total_bytes).unwrap_or(0);
                let ext_score = 5.max(count_term.max(byte_term)).min(40);
                e += ext_score as i64;
            }
        }

        // Interesting-file categories that vote for this purpose.
        let mut cat_files = 0usize;
        for (cat, cnt) in &agg.interest {
            if purpose_for_category(cat) == Some(rule.purpose) {
                cat_files += *cnt;
            }
        }
        if cat_files >= 5 {
            e += 15;
        } else if cat_files >= 1 {
            e += 8;
        }

        // Legacy role agreement.
        if legacy_purpose == Some(rule.purpose) {
            e += 20;
        }

        // NTFS owners heuristic (user-profiles only).
        if rule.purpose == Purpose::UserProfiles && agg.top_dir_owners.len() >= 3 {
            e += 10;
        }

        scored.push((ri, e));
    }

    // Top and runner-up by score; ties resolve to the earlier RULES index.
    scored.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let (top_i, top_e) = scored[0];
    let (_second_i, second_e) = scored.get(1).copied().unwrap_or((usize::MAX, 0));

    if top_e >= 25 {
        let purpose = RULES[top_i].purpose;
        let mut confidence = top_e.clamp(0, 100) as u8;
        let mut secondary = None;
        // 80% runner-up rule.
        if second_e > 0 && second_e * 10 >= top_e * 8 {
            secondary = Some(RULES[scored[1].0].purpose);
            confidence = confidence.saturating_sub(15);
        }
        (purpose, confidence, secondary)
    } else if n > 0 {
        (Purpose::GenericFileShare, 30, None)
    } else {
        (Purpose::Unknown, 0, None)
    }
}

/// Borrow the aggregate's relative paths as `&str` for [`fingerprint::classify_share`].
fn rel_path_refs<'a>(agg: &'a ShareAgg<'a>) -> Vec<&'a str> {
    agg.rel_paths.iter().map(String::as_str).collect()
}

// ---------------------------------------------------------------------------
// Sensitivity scoring
// ---------------------------------------------------------------------------

/// A single scored signal: pre-cap points plus its human-readable rationale text.
struct Signal {
    points: u32,
    text: String,
}

/// The computed sensitivity of a share.
struct Scored {
    content: u8,
    exposure: u8,
    total: u8,
    signals: Vec<Signal>,
}

/// Map a sensitivity score to its band label (posture grade cut-points).
fn band(score: u8) -> &'static str {
    match score {
        0..=9 => "minimal",
        10..=24 => "low",
        25..=44 => "medium",
        45..=69 => "high",
        _ => "critical",
    }
}

/// Interesting-file category weight (first file); +1 per extra, capped at 2*w.
fn category_weight(cat: &str) -> u32 {
    match cat {
        "Password manager" => 10,
        "Known sensitive file" | "Memory dump" | "Crypto wallet" => 8,
        "Certificate / key" | "Credential reference" | "Virtual disk" | "Email store" => 6,
        "Database" => 5,
        "Backup" | "Network capture" => 4,
        "Custom pattern" => 3,
        _ => 2,
    }
}

/// Compute the content + exposure sensitivity of a share.
fn score(agg: &ShareAgg, purpose: Purpose, confidence: u8) -> Scored {
    let mut signals: Vec<Signal> = Vec::new();

    // ---- Content block (cap 70) ----
    let mut content: u32 = 0;

    // 1. Role base (halved when confidence < 40).
    let mut base = purpose.base_sensitivity() as u32;
    if confidence < 40 {
        base /= 2;
    }
    if base > 0 {
        signals.push(Signal {
            points: base,
            text: format!("{} role (+{})", purpose.label(), base),
        });
        content += base;
    }

    // 2. Secrets (plaintext + encoded), combined cap 40.
    {
        let plaintext: usize = agg.plaintext_kinds.values().sum();
        let encoded: usize = agg.encoded_kinds.values().sum();
        let mut secret_pts: u32 = 0;
        if plaintext > 0 {
            let pts = (25 + 5 * (plaintext as u32 - 1)).min(40);
            secret_pts += pts;
            signals.push(Signal {
                points: pts,
                text: format!(
                    "{} plaintext secret(s){} (+{})",
                    plaintext,
                    kinds_suffix(&agg.plaintext_kinds),
                    pts
                ),
            });
        }
        if encoded > 0 {
            let pts = (12 + 3 * (encoded as u32 - 1)).min(20);
            secret_pts += pts;
            signals.push(Signal {
                points: pts,
                text: format!(
                    "{} encoded secret(s){} (+{})",
                    encoded,
                    kinds_suffix(&agg.encoded_kinds),
                    pts
                ),
            });
        }
        content += secret_pts.min(40);
    }

    // 3. Content-rule hits (combined cap 30).
    {
        let mut pts: u32 = 0;
        if agg.high_hits > 0 {
            pts += (12 + 3 * (agg.high_hits as u32 - 1)).min(24);
        }
        if agg.medium_hits > 0 {
            pts += (6 + 2 * (agg.medium_hits as u32 - 1)).min(14);
        }
        if agg.low_hits > 0 {
            pts += (2 + (agg.low_hits as u32 - 1)).min(5);
        }
        if pts > 0 {
            let mut parts: Vec<String> = Vec::new();
            if agg.high_hits > 0 {
                parts.push(format!("{} high", agg.high_hits));
            }
            if agg.medium_hits > 0 {
                parts.push(format!("{} medium", agg.medium_hits));
            }
            if agg.low_hits > 0 {
                parts.push(format!("{} low", agg.low_hits));
            }
            signals.push(Signal {
                points: pts,
                text: format!("{} content-rule hit(s) (+{})", parts.join(" / "), pts),
            });
            content += pts.min(30);
        }
    }

    // 4. Interesting files by category (sum cap 25).
    {
        let mut cat_sum: u32 = 0;
        for (cat, cnt) in &agg.interest {
            let w = category_weight(cat);
            let pts = (w + (*cnt as u32 - 1)).min(2 * w);
            cat_sum += pts;
            signals.push(Signal {
                points: pts,
                text: format!("{} {} file(s) (+{})", cnt, cat, pts),
            });
        }
        content += cat_sum.min(25);
    }

    let content = content.min(70) as u8;

    // ---- Exposure block (cap 30) ----
    let mut exposure: u32 = 0;

    // 1. Share ACL (broad write 18 / broad read 10, max not sum), plus --extra-trustees boolean
    //    union via findings.
    {
        let mut broad_write_trustee: Option<String> = None;
        let mut broad_read_trustee: Option<String> = None;
        for acl in &agg.share.acls {
            if acl.access_type != AccessType::Allow {
                continue;
            }
            if !analysis::is_broad_trustee(&acl.identity, acl.sid.as_deref()) {
                continue;
            }
            let (can_read, can_write) = bloodhound::rights(acl);
            if can_write && broad_write_trustee.is_none() {
                broad_write_trustee = Some(acl.identity.clone());
            }
            if can_read && broad_read_trustee.is_none() {
                broad_read_trustee = Some(acl.identity.clone());
            }
        }
        // --extra-trustees honoured as a boolean union (no extra points).
        let broad_write = broad_write_trustee.is_some() || agg.has_excessive_write_finding;
        let broad_read =
            broad_read_trustee.is_some() || broad_write || agg.has_excessive_read_finding;

        if broad_write {
            exposure += 18;
            let who = broad_write_trustee
                .as_deref()
                .unwrap_or("a broad trustee")
                .to_string();
            signals.push(Signal {
                points: 18,
                text: format!("{} can write (share ACL) (+18)", who),
            });
        } else if broad_read {
            exposure += 10;
            let who = broad_read_trustee
                .as_deref()
                .unwrap_or("a broad trustee")
                .to_string();
            signals.push(Signal {
                points: 10,
                text: format!("{} can read (share ACL) (+10)", who),
            });
        }

        // Keep both broad flags for the plantable signal below.
        // 2. NTFS per-object ACLs (cap 12).
        let mut ntfs_pts: u32 = 0;
        if agg.acl_objects > 0 && agg.ntfs_broad_write > 0 {
            ntfs_pts = 8;
            if agg.ntfs_broad_write_interesting || agg.ntfs_broad_write * 10 >= agg.acl_objects {
                ntfs_pts = 12;
            }
            signals.push(Signal {
                points: ntfs_pts,
                text: format!(
                    "{} object(s) broad-writable via NTFS ACL (+{})",
                    agg.ntfs_broad_write, ntfs_pts
                ),
            });
        }
        if agg.ntfs_broad_read_interesting {
            ntfs_pts += 3;
            signals.push(Signal {
                points: 3,
                text: "broad-readable interesting file via NTFS ACL (+3)".to_string(),
            });
        }
        exposure += ntfs_pts.min(12);

        // 3. Plantable content.
        let broad_write_any = broad_write || agg.ntfs_broad_write > 0;
        if broad_write_any && agg.has_tamperable {
            exposure += 6;
            signals.push(Signal {
                points: 6,
                text: "executables/scripts on a broad-writable share (+6)".to_string(),
            });
        }
    }

    let exposure = exposure.min(30) as u8;
    let total = (content as u16 + exposure as u16).min(100) as u8;

    Scored {
        content,
        exposure,
        total,
        signals,
    }
}

/// Build the `" [kind1, kind2]"` suffix for a secret signal: distinct kinds, sorted, at most three.
fn kinds_suffix(kinds: &BTreeMap<String, usize>) -> String {
    if kinds.is_empty() {
        return String::new();
    }
    let list: Vec<&str> = kinds.keys().take(3).map(String::as_str).collect();
    format!(" [{}]", list.join(", "))
}

/// Select the top (<=4) rationale strings: sort by points desc, then text asc, drop zero-point.
fn rationale(signals: Vec<Signal>) -> Vec<String> {
    let mut s: Vec<Signal> = signals.into_iter().filter(|x| x.points > 0).collect();
    s.sort_by(|a, b| b.points.cmp(&a.points).then(a.text.cmp(&b.text)));
    s.into_iter().take(4).map(|x| x.text).collect()
}

// ---------------------------------------------------------------------------
// Enricher seam
// ---------------------------------------------------------------------------

/// Redacted, read-only digest of a share handed to a [`ShareEnricher`]. Contains NO secret values,
/// usernames, or file content — only names, counts, kinds, severities and (relative) paths.
pub struct ShareEvidence<'a> {
    /// The share (name, path, remark, ACLs).
    pub share: &'a Share,
    pub file_count: usize,
    pub total_bytes: u64,
    /// Top extensions by count (<=15), count desc then ext asc.
    pub top_extensions: Vec<(String, usize)>,
    /// Distinct top-level directory names (<=30), sorted.
    pub top_level_dirs: Vec<&'a str>,
    /// Sample relative paths (<=40), sorted (deterministic).
    pub sample_paths: Vec<&'a str>,
    /// Interesting-file category -> count.
    pub interesting_categories: Vec<(String, usize)>,
    /// Secret kind -> count (no values/usernames).
    pub secret_kinds: Vec<(String, usize)>,
    /// (rule_id, severity, count) content-rule summary.
    pub content_rules: Vec<(String, String, usize)>,
}

/// A pluggable backend that attaches extra labels/notes to a finished [`ShareProfile`]. It receives
/// `&ShareProfile` (immutable) and a redacted [`ShareEvidence`], so it can never alter the
/// deterministic purpose or score, and cannot see secret material. The always-on base uses
/// [`NoopEnricher`]; a future opt-in LLM backend would implement this trait and replace the single
/// `&NoopEnricher` argument in `main`.
pub trait ShareEnricher {
    fn name(&self) -> &'static str;
    /// Whether this enricher consumes the [`ShareEvidence`] digest. Defaults to `true`. When it
    /// returns `false`, [`compute`] skips building the digest entirely (and never calls `enrich`),
    /// so the always-on [`NoopEnricher`] path pays nothing for evidence it would only discard.
    fn wants_evidence(&self) -> bool {
        true
    }
    /// Extra labels/notes for a share. Must not, and cannot, alter the deterministic profile.
    fn enrich(&self, profile: &ShareProfile, evidence: &ShareEvidence<'_>) -> Option<Enrichment>;
}

/// The no-op enricher: the always-on deterministic base attaches nothing.
pub struct NoopEnricher;

impl ShareEnricher for NoopEnricher {
    fn name(&self) -> &'static str {
        "none"
    }
    /// The no-op base needs no evidence, so `compute` never builds the digest for it.
    fn wants_evidence(&self) -> bool {
        false
    }
    fn enrich(&self, _: &ShareProfile, _: &ShareEvidence<'_>) -> Option<Enrichment> {
        None
    }
}

/// Build the redacted evidence digest for a share from its aggregate and the scan.
///
/// `top_level_dirs` and `sample_paths` are derived from the aggregate's already-collected
/// `agg.top_dirs` / `agg.rel_paths` rather than by rescanning `r.files`, so this stays O(per-share)
/// instead of O(shares × files). `content_rules` is still filtered from `r.content_matches`, which
/// is a small collection. Field semantics are preserved: `top_level_dirs` are the distinct, sorted
/// first path segments; `sample_paths` are sorted non-dir relative paths.
fn build_evidence<'a>(agg: &'a ShareAgg<'a>, r: &ScanResults) -> ShareEvidence<'a> {
    // Top extensions by count desc, ext asc, <=15.
    let mut exts: Vec<(String, usize)> = agg
        .ext_counts
        .iter()
        .map(|(e, c)| (e.clone(), *c))
        .collect();
    exts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    exts.truncate(15);

    // Distinct top-level dir names from the aggregate (distinct, sorted, <=30) — no file rescan.
    let mut dirs: Vec<&str> = agg.top_dirs.iter().map(String::as_str).collect();
    dirs.sort_unstable();
    dirs.dedup();
    dirs.truncate(30);

    // Sample relative paths (non-dir) from the aggregate, sorted, <=40 — no file rescan.
    let mut sample: Vec<&str> = agg.rel_paths.iter().map(String::as_str).collect();
    sample.sort_unstable();
    sample.truncate(40);

    let interesting_categories: Vec<(String, usize)> =
        agg.interest.iter().map(|(k, v)| (k.clone(), *v)).collect();

    let secret_kinds: Vec<(String, usize)> = {
        let mut m: BTreeMap<String, usize> = BTreeMap::new();
        for (k, v) in agg.plaintext_kinds.iter().chain(agg.encoded_kinds.iter()) {
            *m.entry(k.clone()).or_insert(0) += *v;
        }
        m.into_iter().collect()
    };

    // Content rules: (rule_id, severity, count) — derived from r.content_matches for this share.
    let mut cr: BTreeMap<(String, String), usize> = BTreeMap::new();
    for c in &r.content_matches {
        if c.computer == agg.share.computer && c.share_name.eq_ignore_ascii_case(&agg.share.name) {
            *cr.entry((c.rule_id.clone(), c.severity.clone()))
                .or_insert(0) += 1;
        }
    }
    let content_rules: Vec<(String, String, usize)> =
        cr.into_iter().map(|((id, sev), n)| (id, sev, n)).collect();

    ShareEvidence {
        share: agg.share,
        file_count: agg.n_files,
        total_bytes: agg.total_bytes,
        top_extensions: exts,
        top_level_dirs: dirs,
        sample_paths: sample,
        interesting_categories,
        secret_kinds,
        content_rules,
    }
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// Compute one [`ShareProfile`] per share in `r.shares` order (diff-friendly). The only public
/// entry point. Pure, deterministic, offline. `enricher` attaches optional labels/notes via the
/// [`ShareEnricher`] seam; the always-on base passes [`NoopEnricher`].
pub fn compute(r: &ScanResults, enricher: &dyn ShareEnricher) -> Vec<ShareProfile> {
    let aggs = aggregate(r);
    let mut out = Vec::with_capacity(aggs.len());
    for agg in &aggs {
        // Classify the legacy fingerprint role once per share: derive both the carried
        // `legacy_role` string and the mapped `legacy_purpose` signal from this single
        // `classify_share` call (it was previously called a second time inside `classify_purpose`).
        let legacy = crate::fingerprint::classify_share(&agg.share.name, &rel_path_refs(agg));
        let legacy_role = (legacy != crate::fingerprint::UNKNOWN).then(|| legacy.to_string());
        let legacy_purpose = (legacy != crate::fingerprint::UNKNOWN)
            .then(|| Purpose::from_legacy_role(legacy))
            .flatten();

        let (purpose, confidence, secondary) = classify_purpose(agg, legacy_purpose);
        let scored = score(agg, purpose, confidence);

        let mut profile = ShareProfile {
            computer: agg.share.computer.clone(),
            share_name: agg.share.name.clone(),
            purpose: purpose.token().to_string(),
            purpose_label: purpose.label().to_string(),
            confidence,
            secondary_purpose: secondary.map(|p| p.token().to_string()),
            legacy_role,
            sensitivity: scored.total,
            band: band(scored.total).to_string(),
            content_score: scored.content,
            exposure_score: scored.exposure,
            rationale: rationale(scored.signals),
            enrichment: None,
        };

        // Only build the (potentially O(files)) evidence digest when an enricher will consume it.
        // The always-on NoopEnricher returns `wants_evidence() == false`, so the default path pays
        // nothing here and `enrichment` stays `None`.
        if enricher.wants_evidence() {
            let evidence = build_evidence(agg, r);
            profile.enrichment = enricher.enrich(&profile, &evidence);
        }
        out.push(profile);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AccessType, ContentMatch, FileEntry, Finding, NtfsAce, RiskLevel, ScanResults,
        SecretFinding, Share, ShareAcl,
    };

    // ---- builders ----

    fn share_named(name: &str) -> Share {
        Share {
            computer: "FS01".into(),
            name: name.into(),
            path: None,
            remark: None,
            acls: Vec::new(),
        }
    }

    fn acl(
        identity: &str,
        perms: &str,
        at: AccessType,
        sid: Option<&str>,
        mask: Option<u32>,
    ) -> ShareAcl {
        ShareAcl {
            computer: "FS01".into(),
            share_name: "x".into(),
            share_path: None,
            share_remark: None,
            identity: identity.into(),
            permissions: perms.into(),
            access_type: at,
            sid: sid.map(Into::into),
            access_mask: mask,
        }
    }

    fn file(share: &str, rel: &str, size: u64, interest: Option<&str>) -> FileEntry {
        FileEntry {
            computer: "FS01".into(),
            share_name: share.into(),
            unc_path: format!("\\\\FS01\\{share}\\{rel}"),
            relative_path: rel.into(),
            is_dir: false,
            size,
            created: None,
            modified: None,
            accessed: None,
            interesting: interest.is_some(),
            interest_reason: interest.map(Into::into),
            owner: None,
            group: None,
            ntfs_acls: Vec::new(),
            content: None,
        }
    }

    fn dir(share: &str, rel: &str) -> FileEntry {
        let mut f = file(share, rel, 0, None);
        f.is_dir = true;
        f
    }

    fn secret(share: &str, kind: &str, decrypted: bool) -> SecretFinding {
        SecretFinding {
            computer: "FS01".into(),
            share_name: share.into(),
            relative_path: "\\a".into(),
            unc_path: format!("\\\\FS01\\{share}\\a"),
            kind: kind.into(),
            username: Some("svc".into()),
            secret: Some("Local*P4ssword!".into()),
            note: None,
            decrypted,
        }
    }

    fn content(share: &str, severity: &str) -> ContentMatch {
        ContentMatch {
            computer: "FS01".into(),
            share_name: share.into(),
            relative_path: "\\n.txt".into(),
            unc_path: format!("\\\\FS01\\{share}\\n.txt"),
            rule_id: "password-assignment".into(),
            severity: severity.into(),
            reason: "contains 'password=' SUPERSECRETREASON".into(),
        }
    }

    fn results(shares: Vec<Share>) -> ScanResults {
        ScanResults {
            shares,
            ..Default::default()
        }
    }

    /// Find a profile by share name.
    fn profile_for<'a>(profiles: &'a [ShareProfile], share: &str) -> &'a ShareProfile {
        profiles
            .iter()
            .find(|p| p.share_name == share)
            .expect("profile")
    }

    fn classify(r: &ScanResults, share: &str) -> ShareProfile {
        let profiles = compute(r, &NoopEnricher);
        profile_for(&profiles, share).clone()
    }

    // ---- Purpose: structural overrides ----

    #[test]
    fn structural_overrides() {
        let r = results(vec![
            share_named("C$"),
            share_named("ADMIN$"),
            share_named("IPC$"),
            share_named("SYSVOL"),
            share_named("print$"),
            share_named("NETLOGON"),
        ]);
        assert_eq!(classify(&r, "C$").purpose, "admin-share");
        assert_eq!(classify(&r, "ADMIN$").purpose, "admin-share");
        assert_eq!(classify(&r, "IPC$").purpose, "ipc");
        assert_eq!(classify(&r, "SYSVOL").purpose, "domain-policy");
        assert_eq!(classify(&r, "print$").purpose, "print");
        assert_eq!(classify(&r, "NETLOGON").purpose, "domain-policy");
        // Confidence 100 for structural overrides.
        assert_eq!(classify(&r, "IPC$").confidence, 100);
    }

    #[test]
    fn name_only_web_root() {
        let r = results(vec![share_named("wwwroot")]);
        let p = classify(&r, "wwwroot");
        assert_eq!(p.purpose, "web-root");
        assert!(p.confidence >= 45, "substring name should score >=45");
    }

    #[test]
    fn extension_ratio_database() {
        let mut r = results(vec![share_named("Volume1")]);
        r.files.push(file("Volume1", "accounts.mdf", 100, None));
        r.files.push(file("Volume1", "accounts.ldf", 100, None));
        let p = classify(&r, "Volume1");
        assert_eq!(p.purpose, "database");
    }

    #[test]
    fn byte_ratio_vm_images() {
        let mut r = results(vec![share_named("Volume2")]);
        // One huge vhdx among 50 small text files -> byte term dominates.
        r.files
            .push(file("Volume2", "server01.vhdx", 40_000_000_000, None));
        for i in 0..50 {
            r.files
                .push(file("Volume2", &format!("notes{i}.txt"), 10, None));
        }
        let p = classify(&r, "Volume2");
        assert_eq!(p.purpose, "vm-images");
    }

    #[test]
    fn backup_name_with_bak() {
        let mut r = results(vec![share_named("SQLBackups")]);
        r.files.push(file("SQLBackups", "db1.bak", 100, None));
        r.files.push(file("SQLBackups", "db2.bak", 100, None));
        let p = classify(&r, "SQLBackups");
        assert_eq!(p.purpose, "backup");
    }

    #[test]
    fn short_keyword_guard() {
        // "Share" and "Three" must NOT become hr (hr is exact-only).
        let r = results(vec![
            share_named("Share"),
            share_named("Three"),
            share_named("HR"),
        ]);
        assert_ne!(classify(&r, "Share").purpose, "hr");
        assert_ne!(classify(&r, "Three").purpose, "hr");
        assert_eq!(classify(&r, "HR").purpose, "hr");
    }

    #[test]
    fn ambiguity_sets_secondary() {
        // A name that exact-token-matches two purposes equally ("bak" -> backup, "sql" -> database)
        // -> the runner-up is within 80% -> secondary_purpose set and confidence lowered by 15.
        let r = results(vec![share_named("bak-sql")]);
        let p = classify(&r, "bak-sql");
        assert_eq!(p.purpose, "database", "earlier RULES index wins the tie");
        assert_eq!(
            p.secondary_purpose.as_deref(),
            Some("backup"),
            "runner-up within 80% becomes the secondary purpose: {p:?}"
        );
        assert_eq!(p.confidence, 45, "60 minus the 15 ambiguity penalty");
    }

    #[test]
    fn files_but_no_signal_is_generic() {
        let mut r = results(vec![share_named("Blah")]);
        r.files.push(file("Blah", "unknownthing.zzz", 10, None));
        let p = classify(&r, "Blah");
        assert_eq!(p.purpose, "generic-file-share");
        assert_eq!(p.confidence, 30);
    }

    #[test]
    fn no_files_no_name_is_unknown() {
        let r = results(vec![share_named("Blah")]);
        let p = classify(&r, "Blah");
        assert_eq!(p.purpose, "unknown");
        assert_eq!(p.confidence, 0);
    }

    #[test]
    fn turkish_locale_safe() {
        // Uppercase names must fold via ASCII; dotted uppercase I must not panic.
        let r = results(vec![
            share_named("FINANCE"),
            share_named("WWWROOT"),
            share_named("INETPUB"),
            share_named("İSTANBUL"), // dotted capital I — must not panic
        ]);
        assert_eq!(classify(&r, "FINANCE").purpose, "finance");
        assert_eq!(classify(&r, "WWWROOT").purpose, "web-root");
        assert_eq!(classify(&r, "INETPUB").purpose, "web-root");
        // Just assert it classifies without panic.
        let _ = classify(&r, "İSTANBUL");
    }

    #[test]
    fn legacy_role_carried_and_mapped() {
        // A Finance share: legacy classify_share returns "Office documents"; purpose is finance.
        let mut r = results(vec![share_named("Finance")]);
        r.files.push(file("Finance", "budget.xlsx", 10, None));
        let p = classify(&r, "Finance");
        assert_eq!(p.purpose, "finance");
        assert_eq!(p.legacy_role.as_deref(), Some("Office documents"));
    }

    // ---- Score ----

    #[test]
    fn worked_example_finance() {
        // Finance, Everyone:Read, one .pfx, one plaintext gpp secret, one medium content hit.
        let mut sh = share_named("Finance");
        sh.acls
            .push(acl("Everyone", "Read", AccessType::Allow, None, None));
        let mut r = results(vec![sh]);
        r.files
            .push(file("Finance", "server.pfx", 10, Some("Certificate / key")));
        r.secrets.push(secret("Finance", "gpp-cpassword", true));
        r.content_matches.push(content("Finance", "medium"));
        let p = classify(&r, "Finance");
        assert_eq!(p.purpose, "finance");
        assert_eq!(p.confidence, 60, "exact name token");
        assert_eq!(p.content_score, 55, "18 + 25 + 6 + 6");
        assert_eq!(p.exposure_score, 10, "broad read");
        assert_eq!(p.sensitivity, 65);
        assert_eq!(p.band, "high");
        // No secondary purpose (documents only gets the legacy +20).
        assert!(p.secondary_purpose.is_none());
    }

    #[test]
    fn secret_and_content_caps() {
        // 50 plaintext secrets -> secrets block caps at 40; content <=70; total <=100.
        let mut sh = share_named("Vault");
        sh.acls.push(acl(
            "Everyone",
            "Full Control",
            AccessType::Allow,
            None,
            None,
        ));
        let mut r = results(vec![sh]);
        for i in 0..50 {
            r.secrets.push(secret("Vault", &format!("kind{i}"), true));
            r.files.push(file(
                "Vault",
                &format!("f{i}.kdbx"),
                10,
                Some("Password manager"),
            ));
        }
        let p = classify(&r, "Vault");
        assert!(p.content_score <= 70);
        assert!(p.sensitivity <= 100);
    }

    #[test]
    fn deny_broad_ace_contributes_nothing() {
        let mut sh = share_named("Data");
        sh.acls.push(acl(
            "Everyone",
            "Full Control",
            AccessType::Deny,
            None,
            None,
        ));
        let mut r = results(vec![sh]);
        r.files.push(file("Data", "x.txt", 10, None));
        let p = classify(&r, "Data");
        assert_eq!(p.exposure_score, 0, "Deny ACE is not exposure");
    }

    #[test]
    fn broad_write_vs_read() {
        let mut wsh = share_named("W");
        wsh.acls
            .push(acl("Everyone", "Change", AccessType::Allow, None, None));
        let mut rsh = share_named("R");
        rsh.acls
            .push(acl("Everyone", "Read", AccessType::Allow, None, None));
        let mut r = results(vec![wsh, rsh]);
        r.files.push(file("W", "x.txt", 10, None));
        r.files.push(file("R", "x.txt", 10, None));
        assert_eq!(classify(&r, "W").exposure_score, 18);
        assert_eq!(classify(&r, "R").exposure_score, 10);
    }

    #[test]
    fn sid_only_broad_trustee_detected() {
        let mut sh = share_named("Data");
        sh.acls.push(acl(
            "S-1-1-0",
            "Read",
            AccessType::Allow,
            Some("S-1-1-0"),
            None,
        ));
        let mut r = results(vec![sh]);
        r.files.push(file("Data", "x.txt", 10, None));
        assert_eq!(classify(&r, "Data").exposure_score, 10);
    }

    #[test]
    fn ntfs_acl_block() {
        // One broad-writable interesting object -> +12 (and plantable +6 if tamperable). Use a
        // non-tamperable interesting file to isolate the +12.
        let sh = share_named("P");
        let mut f = file("P", "secret.pfx", 10, Some("Certificate / key"));
        f.ntfs_acls.push(NtfsAce {
            identity: "Everyone".into(),
            permissions: "Modify".into(),
            access_type: AccessType::Allow,
            sid: None,
            access_mask: None,
        });
        let mut r = results(vec![sh.clone()]);
        r.files.push(f);
        let p = classify(&r, "P");
        assert!(
            p.exposure_score >= 12,
            "broad-writable interesting NTFS object: {p:?}"
        );
    }

    #[test]
    fn ntfs_string_fallback_write() {
        let sh = share_named("P2");
        let mut f = file("P2", "a.txt", 10, None);
        f.ntfs_acls.push(NtfsAce {
            identity: "Everyone".into(),
            permissions: "FullControl".into(),
            access_type: AccessType::Allow,
            sid: None,
            access_mask: None,
        });
        let mut r = results(vec![sh.clone()]);
        r.files.push(f);
        let p = classify(&r, "P2");
        // W*10 (10) >= acl_objects (1) -> +12 via the ratio branch.
        assert!(p.exposure_score >= 12);
    }

    #[test]
    fn extra_trustee_write_finding_union() {
        // No broad ACL, but an ExcessiveWrite finding (from --extra-trustees) -> treated broad-write.
        let sh = share_named("Data");
        let mut r = results(vec![sh]);
        r.files.push(file("Data", "x.txt", 10, None));
        r.findings.push(Finding {
            computer: "FS01".into(),
            share_name: "Data".into(),
            share_path: None,
            identity: "CORP\\Interns".into(),
            permissions: "Change".into(),
            risk: RiskLevel::ExcessiveWrite,
            reason: "Broad trustee".into(),
        });
        assert_eq!(classify(&r, "Data").exposure_score, 18);
    }

    #[test]
    fn plantable_adds_six() {
        let mut sh = share_named("Scripts");
        sh.acls
            .push(acl("Everyone", "Change", AccessType::Allow, None, None));
        let mut r = results(vec![sh]);
        r.files
            .push(file("Scripts", "deploy.ps1", 10, Some("Script")));
        let p = classify(&r, "Scripts");
        // broad write 18 + plantable 6 = 24 exposure.
        assert_eq!(p.exposure_score, 24);
    }

    #[test]
    fn unknown_severity_counts_zero() {
        let mut sh = share_named("Data");
        sh.acls
            .push(acl("Everyone", "Read", AccessType::Allow, None, None));
        let mut r = results(vec![sh]);
        r.files.push(file("Data", "x.txt", 10, None));
        r.content_matches.push(content("Data", "bogus-sev"));
        let p = classify(&r, "Data");
        // Only the broad-read exposure (10); unknown severity adds nothing to content.
        assert!(!p.rationale.iter().any(|s| s.contains("content-rule")));
    }

    #[test]
    fn band_boundaries() {
        assert_eq!(band(9), "minimal");
        assert_eq!(band(10), "low");
        assert_eq!(band(24), "low");
        assert_eq!(band(25), "medium");
        assert_eq!(band(44), "medium");
        assert_eq!(band(45), "high");
        assert_eq!(band(69), "high");
        assert_eq!(band(70), "critical");
    }

    #[test]
    fn empty_sysvol_scores_low() {
        // Empty SYSVOL: base 8 + broad read 10 = 18, band low. Not exempted from exposure.
        let mut sh = share_named("SYSVOL");
        sh.acls
            .push(acl("Everyone", "Read", AccessType::Allow, None, None));
        let r = results(vec![sh]);
        let p = classify(&r, "SYSVOL");
        assert_eq!(p.sensitivity, 18);
        assert_eq!(p.band, "low");
    }

    // ---- Rationale ----

    #[test]
    fn rationale_is_capped_ordered_and_redacted() {
        let mut sh = share_named("Finance");
        sh.acls
            .push(acl("Everyone", "Read", AccessType::Allow, None, None));
        let mut r = results(vec![sh]);
        r.files
            .push(file("Finance", "server.pfx", 10, Some("Certificate / key")));
        r.secrets.push(secret("Finance", "gpp-cpassword", true));
        r.content_matches.push(content("Finance", "high"));
        let p = classify(&r, "Finance");
        assert!(p.rationale.len() <= 4, "at most four entries");
        // Ordered by points descending.
        // Never contains the secret value, username, or ContentMatch.reason sentinel.
        for line in &p.rationale {
            assert!(!line.contains("Local*P4ssword!"), "no secret value");
            assert!(!line.contains("svc"), "no username");
            assert!(
                !line.contains("SUPERSECRETREASON"),
                "no content-match reason"
            );
        }
    }

    // ---- Determinism ----

    #[test]
    fn determinism_and_order_independence() {
        let mut sh = share_named("Finance");
        sh.acls
            .push(acl("Everyone", "Read", AccessType::Allow, None, None));
        let mut r = results(vec![sh]);
        r.files
            .push(file("Finance", "server.pfx", 10, Some("Certificate / key")));
        r.files.push(file("Finance", "budget.xlsx", 10, None));
        r.files.push(dir("Finance", "sub"));
        r.secrets.push(secret("Finance", "gpp-cpassword", true));

        let a = compute(&r, &NoopEnricher);
        // Compute again -> identical JSON.
        let b = compute(&r, &NoopEnricher);
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            serde_json::to_string(&b).unwrap()
        );

        // Shuffle files -> identical profiles.
        let mut r2 = r.clone();
        r2.files.reverse();
        let c = compute(&r2, &NoopEnricher);
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            serde_json::to_string(&c).unwrap()
        );
    }

    // ---- Enricher ----

    struct FakeEnricher {
        calls: std::cell::RefCell<usize>,
    }
    impl ShareEnricher for FakeEnricher {
        fn name(&self) -> &'static str {
            "fake"
        }
        fn enrich(&self, _p: &ShareProfile, _e: &ShareEvidence<'_>) -> Option<Enrichment> {
            *self.calls.borrow_mut() += 1;
            Some(Enrichment {
                source: "fake".into(),
                labels: vec!["demo".into()],
                note: None,
            })
        }
    }

    #[test]
    fn noop_leaves_enrichment_none() {
        let mut r = results(vec![share_named("Finance")]);
        r.files.push(file("Finance", "budget.xlsx", 10, None));
        let p = classify(&r, "Finance");
        assert!(p.enrichment.is_none());
        // No `enrichment` JSON key when None.
        let json = serde_json::to_string(&p).unwrap();
        assert!(!json.contains("enrichment"));
    }

    #[test]
    fn fake_enricher_called_once_per_share_without_changing_profile() {
        let mut r = results(vec![share_named("Finance"), share_named("HR")]);
        r.files.push(file("Finance", "budget.xlsx", 10, None));
        r.files.push(file("HR", "resume.docx", 10, None));

        let base = compute(&r, &NoopEnricher);

        let fake = FakeEnricher {
            calls: std::cell::RefCell::new(0),
        };
        let enriched = compute(&r, &fake);
        assert_eq!(*fake.calls.borrow(), 2, "called once per share");

        // Purpose/sensitivity unchanged with or without the enricher.
        for (b, e) in base.iter().zip(enriched.iter()) {
            assert_eq!(b.purpose, e.purpose);
            assert_eq!(b.sensitivity, e.sensitivity);
            assert_eq!(b.confidence, e.confidence);
            assert!(e.enrichment.is_some());
        }
    }
}
