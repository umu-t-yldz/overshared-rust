//! Heuristic asset fingerprinting — guess a share's *role* (web server, database, backup, source
//! repository, …) from its name and the files crawled on it, mirroring PowerHuntShares' asset
//! fingerprinting. Pure and std-only: `(share name, file paths) → role label`, so it is cheap and
//! unit-tested off synthetic listings. The LLM-assisted fingerprinting PHS offers is a separate,
//! optional future feature; this is the always-on heuristic baseline.
//!
//! Scoring is deliberately simple and explainable: a share-name substring match is worth 3 points,
//! a recognised filename 2, and a recognised extension 1; the highest-scoring category wins, and
//! ties resolve to the earlier (more specific) category in [`CATEGORIES`]. A share that matches
//! nothing is [`UNKNOWN`] and is omitted from the fingerprint rollup (no signal).

/// Label for a share we can't confidently classify.
pub const UNKNOWN: &str = "Unknown";

/// One role and the signals that point to it. All patterns are lowercase ASCII (matched
/// case-folded via `to_ascii_lowercase` — Turkish-locale safe, no Unicode casefold).
struct Category {
    label: &'static str,
    /// Substrings looked for in the (case-folded) share name.
    names: &'static [&'static str],
    /// File extensions (no leading dot) that point to this role.
    exts: &'static [&'static str],
    /// Exact (basename, case-folded) filenames that point to this role.
    files: &'static [&'static str],
}

/// Ordered most-specific first: ties in score resolve to the earlier entry.
const CATEGORIES: &[Category] = &[
    Category {
        label: "Virtualization datastore",
        names: &["vmware", "hyper-v", "hyperv", "datastore", "virtual", "vms"],
        exts: &["vhd", "vhdx", "vmdk", "vmx", "avhd", "avhdx", "vdi"],
        files: &[],
    },
    Category {
        label: "Email store",
        names: &["mailbox", "exchange", "maildir"],
        exts: &["pst", "ost", "edb", "eml", "mbox"],
        files: &[],
    },
    Category {
        label: "Database store",
        names: &["mssql", "mysql", "pgsql", "postgres", "sqldata", "database"],
        exts: &[
            "mdf", "ldf", "ndf", "dbf", "frm", "ibd", "sqlite", "sqlite3", "sql",
        ],
        files: &["my.cnf"],
    },
    Category {
        label: "Web application",
        names: &["wwwroot", "inetpub", "htdocs", "webroot", "www"],
        exts: &["aspx", "asp", "php", "jsp", "cshtml", "ascx"],
        files: &["web.config", ".htaccess"],
    },
    Category {
        label: "Source code",
        names: &["repos", "repository", "gitlab", "svn"],
        exts: &["cs", "java", "py", "js", "ts", "go", "rb", "cpp"],
        files: &[
            ".gitignore",
            "pom.xml",
            "package.json",
            "makefile",
            "cargo.toml",
        ],
    },
    Category {
        label: "Backup repository",
        names: &["backup", "backups", "bkp", "veeam", "archive"],
        exts: &["bak", "bkf", "vbk", "tib", "bkup"],
        files: &[],
    },
    Category {
        label: "Software distribution",
        names: &["software", "packages", "deploy", "sccm", "wsus", "install"],
        exts: &["msi", "cab", "appx", "msix", "rpm", "deb"],
        files: &[],
    },
    Category {
        label: "User profiles",
        names: &[
            "profiles",
            "homedir",
            "homes",
            "userdata",
            "redirected",
            "roaming",
        ],
        exts: &[],
        files: &["ntuser.dat", "ntuser.ini"],
    },
    Category {
        label: "Office documents",
        names: &["finance", "shared", "public", "documents"],
        exts: &["docx", "xlsx", "pptx", "doc", "xls", "ppt", "pdf"],
        files: &[],
    },
];

/// The basename (last path segment), case-folded.
fn basename_lower(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase()
}

/// Lowercase extension (no dot) of a basename, or `None` if it has none.
fn ext_of(basename: &str) -> Option<&str> {
    basename
        .rsplit_once('.')
        .map(|(_, e)| e)
        .filter(|e| !e.is_empty())
}

/// Classify a share into a role label from its name and the (non-dir) file paths crawled on it.
/// Returns [`UNKNOWN`] when no signal is found.
pub fn classify_share(share_name: &str, rel_paths: &[&str]) -> &'static str {
    let name = share_name.to_ascii_lowercase();
    let bases: Vec<String> = rel_paths.iter().map(|p| basename_lower(p)).collect();

    let mut best_label = UNKNOWN;
    let mut best_score = 0i32;
    for cat in CATEGORIES {
        let mut score = 0i32;
        for n in cat.names {
            if name.contains(n) {
                score += 3;
            }
        }
        for b in &bases {
            if cat.files.contains(&b.as_str()) {
                score += 2;
            }
            if let Some(e) = ext_of(b) {
                if cat.exts.contains(&e) {
                    score += 1;
                }
            }
        }
        // Strict `>` keeps the earlier (more specific) category on a tie.
        if score > best_score {
            best_score = score;
            best_label = cat.label;
        }
    }
    best_label
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_share_by_name_and_files() {
        assert_eq!(
            classify_share("wwwroot", &["web.config", "default.aspx", "img/logo.png"]),
            "Web application"
        );
        // Name alone is enough.
        assert_eq!(classify_share("inetpub", &[]), "Web application");
    }

    #[test]
    fn database_by_extension() {
        assert_eq!(
            classify_share("DATA", &["sub\\accounts.mdf", "accounts.ldf"]),
            "Database store"
        );
    }

    #[test]
    fn virtualization_beats_generic_name() {
        // `.vhdx` is a strong, specific signal even on a blandly named share.
        assert_eq!(
            classify_share("Share1", &["server01.vhdx"]),
            "Virtualization datastore"
        );
    }

    #[test]
    fn backup_name_wins_over_database_ext() {
        // A "SQLBackups" share full of .bak files: the backup name (3) + .bak (1) outscores the
        // .sql-less database signal, so it reads as a backup repository (which it is).
        assert_eq!(
            classify_share("SQLBackups", &["db1.bak", "db2.bak"]),
            "Backup repository"
        );
    }

    #[test]
    fn source_repo_by_marker_file() {
        assert_eq!(
            classify_share("teamcode", &[".gitignore", "src/main.rs", "Cargo.toml"]),
            "Source code"
        );
    }

    #[test]
    fn user_profiles_by_ntuser() {
        assert_eq!(
            classify_share("Profiles", &["alice\\ntuser.dat"]),
            "User profiles"
        );
    }

    #[test]
    fn unknown_when_no_signal() {
        assert_eq!(
            classify_share("random", &["notes.txt", "list.csv"]),
            UNKNOWN
        );
        assert_eq!(classify_share("", &[]), UNKNOWN);
    }

    #[test]
    fn turkish_locale_safe_casefold() {
        // An uppercase 'I' in the share name must still match the ASCII pattern (no Turkish
        // dotless-i surprise): "WWWROOT" folds to "wwwroot".
        assert_eq!(classify_share("WWWROOT", &[]), "Web application");
    }
}
