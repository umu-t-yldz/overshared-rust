//! Directory crawling of readable shares and interesting-file identification.
//!
//! Walks `\\host\share` with `std::fs` (works for Windows UNC paths and local paths),
//! bounded by depth and a per-share file cap, skipping symlinks/reparse points to avoid
//! loops. Each file is checked against an interesting-file matcher (ported from the
//! original tool's sensitive-name/extension list).

use crate::model::{FileEntry, Share};
use std::fs;
use std::path::Path;
use std::time::SystemTime;

/// Crawl configuration.
#[derive(Debug, Clone)]
pub struct CrawlConfig {
    pub max_depth: usize,
    pub max_files_per_share: usize,
    /// Share names never crawled (case-insensitive).
    pub skip_shares: Vec<String>,
    /// Collect per-object NTFS ACLs (owner/group/DACL) during the pure-Rust crawl (`--file-acls`).
    /// Off by default: it adds one QUERY_INFO round-trip per object and only applies to the
    /// pure-Rust SMB path (the OS-UNC / local crawl ignores it).
    pub want_acls: bool,
}

impl Default for CrawlConfig {
    fn default() -> Self {
        CrawlConfig {
            max_depth: 3,
            max_files_per_share: 10_000,
            // Admin/default shares are flagged as high risk but not crawled by default
            // (crawling C$/ADMIN$ walks the whole OS drive). Override via config later.
            skip_shares: vec!["ipc$".to_string(), "c$".to_string(), "admin$".to_string()],
            want_acls: false,
        }
    }
}

impl CrawlConfig {
    pub fn is_skipped(&self, share: &str) -> bool {
        let s = share.to_lowercase();
        self.skip_shares.contains(&s)
    }

    /// Allow crawling the admin/default shares (C$, ADMIN$), keeping only IPC$ skipped. Use with
    /// admin credentials when walking the OS drive is intended.
    pub fn with_admin_shares(mut self) -> Self {
        self.skip_shares = vec!["ipc$".to_string()];
        self
    }
}

/// Matches file names against interesting/sensitive patterns, classifying each hit into a
/// human-readable **category** (used verbatim as the finding reason and as the dashboard's
/// "interesting file categories" rollup key).
///
/// `Clone` so one matcher can be cloned into each async per-host/per-share crawl task (the task
/// futures are `'static` and cannot borrow it). All fields are owned or `&'static str`, so the
/// clone is cheap and self-contained.
#[derive(Clone)]
pub struct InterestingMatcher {
    /// (extension, category) — matched on a case-folded `ends_with`.
    extensions: Vec<(&'static str, &'static str)>,
    /// (substring, category) — matched on `contains`.
    substrings: Vec<(&'static str, &'static str)>,
    /// (exact name, category) — matched on full-name equality.
    exact: Vec<(&'static str, &'static str)>,
    /// Operator-supplied extensions (lowercased, leading dot) — reported as "Custom pattern".
    extra_ext: Vec<String>,
    /// Operator-supplied name substrings (lowercased) — reported as "Custom pattern".
    extra_name: Vec<String>,
}

impl Default for InterestingMatcher {
    fn default() -> Self {
        InterestingMatcher {
            extensions: vec![
                // Password managers / wallets
                (".kdbx", "Password manager"),
                (".kdb", "Password manager"),
                (".psafe3", "Password manager"),
                (".1pif", "Password manager"),
                (".agilekeychain", "Password manager"),
                (".kwallet", "Password manager"),
                // Certificates & private keys
                (".key", "Certificate / key"),
                (".pem", "Certificate / key"),
                (".ppk", "Certificate / key"),
                (".pfx", "Certificate / key"),
                (".p12", "Certificate / key"),
                (".jks", "Certificate / key"),
                (".keystore", "Certificate / key"),
                (".jceks", "Certificate / key"),
                (".cer", "Certificate / key"),
                (".crt", "Certificate / key"),
                (".p7b", "Certificate / key"),
                (".pvk", "Certificate / key"),
                (".p8", "Certificate / key"),
                (".keytab", "Certificate / key"),
                (".gpg", "Certificate / key"),
                (".kirbi", "Certificate / key"),
                // Backups
                (".bak", "Backup"),
                (".old", "Backup"),
                (".bkp", "Backup"),
                (".bkf", "Backup"),
                // Virtual disks / images
                (".vmdk", "Virtual disk"),
                (".vhd", "Virtual disk"),
                (".vhdx", "Virtual disk"),
                (".ova", "Virtual disk"),
                (".ovf", "Virtual disk"),
                // Memory / crash dumps (LSASS etc.)
                (".dmp", "Memory dump"),
                // Databases
                (".sql", "Database"),
                (".bacpac", "Database"),
                (".mdf", "Database"),
                (".ldf", "Database"),
                (".sqlite", "Database"),
                (".db", "Database"),
                (".ora", "Database"),
                (".dbf", "Database"),
                // Scripts
                (".ps1", "Script"),
                (".bat", "Script"),
                (".cmd", "Script"),
                (".vbs", "Script"),
                (".psd1", "Script"),
                (".psm1", "Script"),
                // Config
                (".config", "Config"),
                (".conf", "Config"),
                (".cnf", "Config"),
                (".ini", "Config"),
                (".yml", "Config"),
                (".yaml", "Config"),
                (".env", "Config"),
                (".rdp", "Config"),
                (".rdg", "Config"),
                (".ovpn", "Config"),
                (".tfstate", "Config"),
                // Network captures
                (".pcap", "Network capture"),
                (".pcapng", "Network capture"),
                // Email stores
                (".pst", "Email store"),
                (".ost", "Email store"),
                (".nk2", "Email store"),
            ],
            substrings: vec![
                ("password", "Credential reference"),
                ("passwd", "Credential reference"),
                ("secret", "Credential reference"),
                ("cred", "Credential reference"),
                ("connectionstring", "Credential reference"),
                ("apikey", "Credential reference"),
                ("api_key", "Credential reference"),
                ("token", "Credential reference"),
                ("vault", "Credential reference"),
                ("shadow", "Credential reference"),
                ("backup", "Backup"),
                ("unattend", "Known sensitive file"),
                ("sysprep", "Known sensitive file"),
                ("wp-config", "Known sensitive file"),
                ("tnsnames", "Known sensitive file"),
                ("web.config", "Known sensitive file"),
                ("machine.config", "Known sensitive file"),
                ("id_rsa", "Certificate / key"),
                ("id_dsa", "Certificate / key"),
                ("id_ed25519", "Certificate / key"),
                ("id_ecdsa", "Certificate / key"),
            ],
            exact: vec![
                (".netrc", "Known sensitive file"),
                (".pgpass", "Known sensitive file"),
                (".htpasswd", "Known sensitive file"),
                (".git-credentials", "Known sensitive file"),
                (".npmrc", "Known sensitive file"),
                (".dockercfg", "Known sensitive file"),
                (".s3cfg", "Known sensitive file"),
                (".boto", "Known sensitive file"),
                ("sam", "Known sensitive file"),
                ("ntds.dit", "Known sensitive file"),
                ("config.php", "Known sensitive file"),
                ("settings.py", "Known sensitive file"),
                ("credentials", "Known sensitive file"),
                ("groups.xml", "Known sensitive file"),
                ("services.xml", "Known sensitive file"),
                ("scheduledtasks.xml", "Known sensitive file"),
                ("datasources.xml", "Known sensitive file"),
                ("authorized_keys", "Certificate / key"),
                ("wallet.dat", "Crypto wallet"),
            ],
            extra_ext: Vec::new(),
            extra_name: Vec::new(),
        }
    }
}

impl InterestingMatcher {
    /// Build the default matcher plus operator-supplied extra extensions and name substrings.
    /// Each extension is normalised to a lowercase, leading-dot form; blanks are dropped.
    pub fn with_custom(extra_ext: &[String], extra_name: &[String]) -> Self {
        let norm_ext = |e: &String| {
            let e = e.trim().to_lowercase();
            if e.is_empty() {
                None
            } else if e.starts_with('.') {
                Some(e)
            } else {
                Some(format!(".{e}"))
            }
        };
        InterestingMatcher {
            extra_ext: extra_ext.iter().filter_map(norm_ext).collect(),
            extra_name: extra_name
                .iter()
                .map(|n| n.trim().to_lowercase())
                .filter(|n| !n.is_empty())
                .collect(),
            ..Self::default()
        }
    }
}

impl InterestingMatcher {
    /// Returns the category if the file name is interesting. Precedence: exact name, then
    /// extension, then substring.
    pub fn check(&self, file_name: &str) -> Option<String> {
        let name = file_name.to_lowercase(); // Rust lowercasing is locale-independent (safe)
        if let Some((_, cat)) = self.exact.iter().find(|(e, _)| name == *e) {
            return Some((*cat).to_string());
        }
        if let Some((_, cat)) = self.extensions.iter().find(|(e, _)| name.ends_with(*e)) {
            return Some((*cat).to_string());
        }
        if let Some((_, cat)) = self.substrings.iter().find(|(s, _)| name.contains(*s)) {
            return Some((*cat).to_string());
        }
        if self.extra_ext.iter().any(|e| name.ends_with(e.as_str()))
            || self.extra_name.iter().any(|n| name.contains(n.as_str()))
        {
            return Some("Custom pattern".to_string());
        }
        None
    }
}

/// Crawl a single share, returning the files/folders found.
pub fn crawl_share(
    host: &str,
    share: &str,
    cfg: &CrawlConfig,
    matcher: &InterestingMatcher,
) -> Vec<FileEntry> {
    let mut out = Vec::new();
    if cfg.is_skipped(share) {
        return out;
    }
    let root = format!("\\\\{host}\\{share}");
    let mut count = 0usize;
    walk(
        Path::new(&root),
        &root,
        host,
        share,
        0,
        cfg,
        matcher,
        &mut out,
        &mut count,
    );
    out
}

/// Crawl a local filesystem directory as if it were a share (offline triage mode). `host`/`share`
/// are the labels stamped on each resulting [`FileEntry`]; `unc_path` holds the real local path.
pub fn crawl_local(
    root_path: &Path,
    host: &str,
    share: &str,
    cfg: &CrawlConfig,
    matcher: &InterestingMatcher,
) -> Vec<FileEntry> {
    let root = root_path.to_string_lossy().to_string();
    let mut out = Vec::new();
    let mut count = 0usize;
    walk(
        root_path, &root, host, share, 0, cfg, matcher, &mut out, &mut count,
    );
    out
}

/// Convenience: crawl every (non-skipped) share from an enumeration.
pub fn crawl_shares(
    shares: &[Share],
    cfg: &CrawlConfig,
    matcher: &InterestingMatcher,
) -> Vec<FileEntry> {
    let mut files = Vec::new();
    for share in shares {
        files.extend(crawl_share(&share.computer, &share.name, cfg, matcher));
    }
    files
}

#[allow(clippy::too_many_arguments)]
fn walk(
    dir: &Path,
    root: &str,
    host: &str,
    share: &str,
    depth: usize,
    cfg: &CrawlConfig,
    matcher: &InterestingMatcher,
    out: &mut Vec<FileEntry>,
    count: &mut usize,
) {
    if depth > cfg.max_depth || *count >= cfg.max_files_per_share {
        return;
    }
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return, // access denied / unreachable — skip silently
    };

    for entry in rd.flatten() {
        if *count >= cfg.max_files_per_share {
            break;
        }
        let path = entry.path();
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        let ftype = meta.file_type();
        if ftype.is_symlink() {
            continue; // avoid reparse-point loops
        }
        let is_dir = ftype.is_dir();
        let name = entry.file_name().to_string_lossy().to_string();
        let unc_path = path.to_string_lossy().to_string();
        let relative_path = unc_path.strip_prefix(root).unwrap_or(&unc_path).to_string();

        let interest = if is_dir { None } else { matcher.check(&name) };
        out.push(FileEntry {
            computer: host.to_string(),
            share_name: share.to_string(),
            unc_path: unc_path.clone(),
            relative_path,
            is_dir,
            size: if is_dir { 0 } else { meta.len() },
            created: fmt_time(meta.created().ok()),
            modified: fmt_time(meta.modified().ok()),
            accessed: fmt_time(meta.accessed().ok()),
            interesting: interest.is_some(),
            interest_reason: interest,
            owner: None,
            group: None,
            ntfs_acls: Vec::new(),
            content: None, // OS-UNC/local crawl: files are read from unc_path on demand
        });
        *count += 1;

        if is_dir {
            walk(
                &path,
                root,
                host,
                share,
                depth + 1,
                cfg,
                matcher,
                out,
                count,
            );
        }
    }
}

fn fmt_time(t: Option<SystemTime>) -> Option<String> {
    t.map(|st| {
        let dt: chrono::DateTime<chrono::Local> = st.into();
        dt.format("%Y-%m-%d %H:%M:%S").to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matcher_hits() {
        let m = InterestingMatcher::default();
        assert!(m.check("web.config").is_some());
        assert!(m.check("Backup2024.bak").is_some());
        assert!(m.check(".netrc").is_some());
        assert!(m.check("id_rsa").is_some());
        assert!(m.check("readme.txt").is_none());
    }

    #[test]
    fn admin_shares_skipped_by_default_but_crawlable_on_request() {
        let def = CrawlConfig::default();
        assert!(def.is_skipped("C$") && def.is_skipped("admin$") && def.is_skipped("IPC$"));
        let adm = CrawlConfig::default().with_admin_shares();
        assert!(!adm.is_skipped("C$") && !adm.is_skipped("admin$"));
        assert!(adm.is_skipped("IPC$")); // IPC$ is never crawled
    }

    #[test]
    fn custom_patterns_are_matched() {
        let m = InterestingMatcher::with_custom(
            &["dwg".to_string(), ".xyz".to_string()],
            &["projectzeus".to_string()],
        );
        assert_eq!(m.check("blueprint.DWG").as_deref(), Some("Custom pattern")); // dot added + case
        assert_eq!(m.check("data.xyz").as_deref(), Some("Custom pattern"));
        assert_eq!(
            m.check("ProjectZeus-plan.docx").as_deref(),
            Some("Custom pattern")
        );
        assert!(m.check("ordinary.txt").is_none());
        // built-ins still work
        assert_eq!(m.check("server.pfx").as_deref(), Some("Certificate / key"));
    }

    #[test]
    fn matcher_classifies_into_categories() {
        let m = InterestingMatcher::default();
        assert_eq!(m.check("Secrets.kdbx").as_deref(), Some("Password manager"));
        assert_eq!(m.check("server.pfx").as_deref(), Some("Certificate / key"));
        assert_eq!(m.check("lsass.DMP").as_deref(), Some("Memory dump"));
        assert_eq!(m.check("disk.vhdx").as_deref(), Some("Virtual disk"));
        assert_eq!(m.check("prod.bacpac").as_deref(), Some("Database"));
        assert_eq!(m.check("wallet.dat").as_deref(), Some("Crypto wallet"));
        assert_eq!(m.check("archive.pst").as_deref(), Some("Email store"));
        assert_eq!(
            m.check("ApiKeys.txt").as_deref(),
            Some("Credential reference")
        );
        // exact beats the generic .xml-less match; authorized_keys is a key file
        assert_eq!(
            m.check("authorized_keys").as_deref(),
            Some("Certificate / key")
        );
    }
}
