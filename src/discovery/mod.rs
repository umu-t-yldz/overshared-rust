//! Target discovery: Active Directory (LDAP) and host-list sources, plus TCP/445 filtering.

pub mod ldap;
pub mod ldaptcp;
pub mod ldapwire;
pub mod ports;

use crate::model::Computer;
use anyhow::Context;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// One AD domain to scan in a multi-domain (`--domains-file`) run: the domain name, the DC to query
/// for it, an optional explicit LDAP base DN, and optional per-domain credentials. Parsed from a
/// `domain[,dc[,base_dn[,username[,password_file]]]]` line (the credential fields exist only when
/// the base DN is written QUOTED; see [`domains_from_file`]).
///
/// Only the per-domain username and the PATH to its password file are stored here — never a
/// resolved password. The struct derives `Debug`, so keeping the secret out of it means a domain
/// spec can never leak a password through a log/`{:?}` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainSpec {
    /// The AD domain (e.g. `corp.example.com`). Required.
    pub domain: String,
    /// Domain controller host/IP to query; defaults to the domain string when the field is omitted.
    pub dc: String,
    /// Explicit LDAP base DN; `None` falls back to the usual derivation from `domain`.
    pub base_dn: Option<String>,
    /// Per-domain SMB/LDAP username; `None` falls back to the global `--username`.
    pub username: Option<String>,
    /// Path to a file whose first line is this domain's password; `None` falls back to the global
    /// `--password`/`--password-file`. A PATH (never an inline password), read lazily at scan time.
    pub password_file: Option<PathBuf>,
}

/// Split `line` into at most `limit` pieces at commas that are NOT inside a double-quoted (`"`)
/// span; the final piece keeps any remaining text (commas included) verbatim. Mirrors the
/// quote-aware splitting technique in `sm_secrets::rules::toml_lite::parse_list` (an `in_str`
/// toggle on `"`), so a quoted base DN may itself contain commas (`"DC=corp,DC=local"`).
fn splitn_unquoted(line: &str, limit: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut in_str = false;
    let mut start = 0usize;
    for (i, b) in line.bytes().enumerate() {
        if out.len() + 1 >= limit {
            break;
        }
        match b {
            b'"' => in_str = !in_str,
            b',' if !in_str => {
                out.push(&line[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&line[start..]);
    out
}

/// Strip a single surrounding pair of ASCII double quotes (`"..."`) from an already-trimmed field,
/// returning the inner text; a field without BOTH a leading and a trailing quote is returned
/// unchanged. Used to recover a credential value whose quotes were only delimiters for
/// comma-containing content (e.g. a quoted password-file path `"C:\a,b\pw.txt"`), so the stored
/// value matches the base DN, whose surrounding quotes are already stripped by the split above.
fn unquote(field: &str) -> &str {
    let bytes = field.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"' {
        &field[1..field.len() - 1]
    } else {
        field
    }
}

/// Parse a `--domains-file`: one `domain[,dc[,base_dn[,username[,password_file]]]]` per line. `#`
/// comments and blank lines are ignored, a leading UTF-8 BOM is stripped, and each line and field is
/// trimmed.
///
/// The domain (field 0) and DC (field 1) are split off at the first two UNQUOTED commas; the domain
/// is required (empty → error) and the DC defaults to the domain string when omitted. The remainder
/// (base DN onward) is then interpreted two ways:
///
/// * **Legacy** (remainder does NOT start with `"`): the whole remainder, verbatim, is the base DN,
///   so a base DN's own commas (`gamma.local,dc03,DC=gamma,DC=local` → `DC=gamma,DC=local`) are
///   preserved exactly as before and there are no per-domain credentials.
/// * **Per-domain creds** (remainder STARTS WITH `"`): the quoted span is the base DN (`""` → `None`),
///   then the text after the closing quote is quote-aware-split on commas into an optional username
///   (field 3) and password-file PATH (field 4). An unterminated quote or more than five fields is a
///   per-line error. The password field is a FILE PATH, never an inline password.
pub fn domains_from_file(path: &Path) -> anyhow::Result<Vec<DomainSpec>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading domains file {}", path.display()))?;
    // Strip a leading UTF-8 BOM (Windows editors / PowerShell `Set-Content -Encoding utf8` emit
    // one); `\u{feff}` is not whitespace, so `trim()` would leave it on the first field.
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Domain (field 0) and DC (field 1) at the first two UNQUOTED commas; the rest stays as one
        // verbatim remainder so a legacy base DN's internal commas survive.
        let fields = splitn_unquoted(line, 3);
        let domain = fields[0].trim();
        if domain.is_empty() {
            anyhow::bail!(
                "{}: line '{line}' has an empty domain (expected domain[,dc[,base_dn[,username[,password_file]]]])",
                path.display()
            );
        }
        let dc = fields
            .get(1)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(domain)
            .to_string();
        let remainder = fields.get(2).map(|s| s.trim()).unwrap_or("");

        let (base_dn, username, password_file) = if let Some(rest) = remainder.strip_prefix('"') {
            // Quoted base DN unlocks the optional per-domain credential fields.
            let close = rest.find('"').ok_or_else(|| {
                anyhow::anyhow!(
                    "{}: line '{line}' has an unterminated quote in the base DN",
                    path.display()
                )
            })?;
            let base_dn = {
                let content = &rest[..close];
                if content.is_empty() {
                    None
                } else {
                    Some(content.to_string())
                }
            };
            // After the closing quote: nothing, or `,username[,password_file]`.
            let tail = rest[close + 1..].trim();
            let (username, password_file) = if tail.is_empty() {
                (None, None)
            } else {
                let creds = tail.strip_prefix(',').ok_or_else(|| {
                    anyhow::anyhow!(
                        "{}: line '{line}' has unexpected text after the quoted base DN (expected a comma before the username)",
                        path.display()
                    )
                })?;
                let mut cred_fields = splitn_unquoted(creds, 3);
                // Tolerate a single stray trailing comma after the last credential field
                // (`username, pw.txt,` → `["username"," pw.txt",""]`): drop ONE trailing EMPTY
                // field so it is ignored rather than counted as a (confusing) extra field. A
                // genuine non-empty third field is still rejected below.
                if cred_fields.len() > 1 && cred_fields.last().is_some_and(|s| s.trim().is_empty())
                {
                    cred_fields.pop();
                }
                if cred_fields.len() > 2 {
                    anyhow::bail!(
                        "{}: line '{line}' has too many fields (expected at most domain,dc,base_dn,username,password_file)",
                        path.display()
                    );
                }
                // Strip surrounding quotes from each credential field (symmetric with the base DN),
                // so a value quoted only to embed a comma — e.g. a password-file path
                // `"C:\a,b\pw.txt"` — is stored without the literal quote characters.
                let username = {
                    let u = unquote(cred_fields[0].trim());
                    if u.is_empty() {
                        None
                    } else {
                        Some(u.to_string())
                    }
                };
                let password_file = cred_fields
                    .get(1)
                    .map(|s| unquote(s.trim()))
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from);
                (username, password_file)
            };
            (base_dn, username, password_file)
        } else {
            // Legacy: the whole remainder, verbatim, is the base DN; no per-domain creds.
            let base_dn = if remainder.is_empty() {
                None
            } else {
                Some(remainder.to_string())
            };
            (base_dn, None, None)
        };

        out.push(DomainSpec {
            domain: domain.to_string(),
            dc,
            base_dn,
            username,
            password_file,
        });
    }
    Ok(out)
}

/// Build a target list from an explicit host or a host file (one per line, `#` comments allowed).
pub fn targets_from_list(
    single: Option<&str>,
    host_file: Option<&Path>,
) -> anyhow::Result<Vec<Computer>> {
    let mut out = Vec::new();
    if let Some(h) = single {
        out.push(Computer::new(h.trim()));
    }
    if let Some(path) = host_file {
        let content = std::fs::read_to_string(path)?;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            out.push(Computer::new(line));
        }
    }
    Ok(out)
}

/// Filter computers down to those reachable on TCP/445, marking `reachable_445`.
///
/// Scheduled on the tokio [`crate::pipeline::run_bounded`] Semaphore runner with at most
/// `concurrency` checks in flight. Each blocking `connect_timeout` probe runs in `spawn_blocking`;
/// `run_bounded` preserves input order, so the returned vector keeps the input order (and thus the
/// `reachable_445` marking) identical to the previous rayon implementation. Drive it from a tokio
/// runtime (the caller's `rt.block_on`).
pub async fn filter_reachable(
    concurrency: usize,
    computers: Vec<Computer>,
    timeout: Duration,
) -> Vec<Computer> {
    crate::pipeline::run_bounded(computers, concurrency, move |mut c| async move {
        tokio::task::spawn_blocking(move || {
            c.reachable_445 = ports::is_port_open(&c.name, 445, timeout);
            c
        })
        .await
        .expect("port-reachability task panicked")
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_tmp(contents: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("sm_domains_{nanos}.txt"));
        std::fs::write(&p, contents).unwrap();
        p
    }

    #[test]
    fn domains_file_parses_fields_bom_comments_and_defaults() {
        // Leading BOM, a comment, a blank line, then 1-, 2- and 3-field rows.
        let p = write_tmp(
            "\u{feff}# controllers\n\n  alpha.local  \nbeta.local, dc02.beta.local\ngamma.local , dc03 , DC=gamma,DC=local\n",
        );
        let specs = domains_from_file(&p).unwrap();
        std::fs::remove_file(&p).ok();
        assert_eq!(specs.len(), 3);
        // 1 field: dc defaults to the domain; base_dn None.
        assert_eq!(
            specs[0],
            DomainSpec {
                domain: "alpha.local".into(),
                dc: "alpha.local".into(),
                base_dn: None,
                username: None,
                password_file: None,
            }
        );
        // 2 fields: explicit dc; base_dn None.
        assert_eq!(
            specs[1],
            DomainSpec {
                domain: "beta.local".into(),
                dc: "dc02.beta.local".into(),
                base_dn: None,
                username: None,
                password_file: None,
            }
        );
        // 3 fields: an UNQUOTED base DN keeps its internal comma (whole remainder, verbatim).
        assert_eq!(
            specs[2],
            DomainSpec {
                domain: "gamma.local".into(),
                dc: "dc03".into(),
                base_dn: Some("DC=gamma,DC=local".into()),
                username: None,
                password_file: None,
            }
        );
    }

    #[test]
    fn domains_file_quoted_base_dn_with_user_and_pw_file() {
        // Quoted base DN (commas inside) + per-domain username + password-file PATH.
        let p = write_tmp(
            "corp.local, dc01, \"DC=corp,DC=local\", CORP\\svc_scan, C:\\creds\\corp.txt\n",
        );
        let specs = domains_from_file(&p).unwrap();
        std::fs::remove_file(&p).ok();
        assert_eq!(specs.len(), 1);
        assert_eq!(
            specs[0],
            DomainSpec {
                domain: "corp.local".into(),
                dc: "dc01".into(),
                base_dn: Some("DC=corp,DC=local".into()),
                username: Some("CORP\\svc_scan".into()),
                password_file: Some(PathBuf::from("C:\\creds\\corp.txt")),
            }
        );
    }

    #[test]
    fn domains_file_quoted_password_file_path_keeps_comma_without_quotes() {
        // A password-file PATH quoted to embed a comma: the surrounding quotes are stripped (as for
        // the base DN) so the stored PathBuf holds the comma but no literal `"` characters, and the
        // (unquoted) username is unaffected.
        let p =
            write_tmp("corp.local, dc01, \"DC=corp,DC=local\", CORP\\svc, \"C:\\a,b\\pw.txt\"\n");
        let specs = domains_from_file(&p).unwrap();
        std::fs::remove_file(&p).ok();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].username.as_deref(), Some("CORP\\svc"));
        assert_eq!(
            specs[0].password_file,
            Some(PathBuf::from("C:\\a,b\\pw.txt"))
        );
    }

    #[test]
    fn domains_file_trailing_comma_after_last_field_tolerated() {
        // A stray trailing comma after the final credential field is ignored, not treated as a
        // "too many fields" error.
        let p = write_tmp("corp.local, dc01, \"DC=corp,DC=local\", CORP\\svc, pw.txt,\n");
        let specs = domains_from_file(&p).unwrap();
        std::fs::remove_file(&p).ok();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].username.as_deref(), Some("CORP\\svc"));
        assert_eq!(specs[0].password_file, Some(PathBuf::from("pw.txt")));
    }

    #[test]
    fn domains_file_empty_quoted_base_dn_with_creds() {
        // Empty quoted base DN (`""` → None) still unlocks the credential fields.
        let p = write_tmp("delta.local, dc-d, \"\", DELTA\\svc_d, C:\\creds\\delta.txt\n");
        let specs = domains_from_file(&p).unwrap();
        std::fs::remove_file(&p).ok();
        assert_eq!(
            specs[0],
            DomainSpec {
                domain: "delta.local".into(),
                dc: "dc-d".into(),
                base_dn: None,
                username: Some("DELTA\\svc_d".into()),
                password_file: Some(PathBuf::from("C:\\creds\\delta.txt")),
            }
        );
    }

    #[test]
    fn domains_file_per_domain_user_no_pw_file_uses_global_password() {
        // Per-domain username, no password file → password falls back to the global credential.
        let p = write_tmp("epsilon.local, dc-e, \"DC=eps,DC=local\", EPS\\svc_e\n");
        let specs = domains_from_file(&p).unwrap();
        std::fs::remove_file(&p).ok();
        assert_eq!(
            specs[0],
            DomainSpec {
                domain: "epsilon.local".into(),
                dc: "dc-e".into(),
                base_dn: Some("DC=eps,DC=local".into()),
                username: Some("EPS\\svc_e".into()),
                password_file: None,
            }
        );
    }

    #[test]
    fn domains_file_mixed_legacy_and_per_domain_lines() {
        // One legacy line (unquoted base DN, no creds) + one per-domain line in the same file.
        let p = write_tmp(
            "gamma.local, dc03, DC=gamma,DC=local\ncorp.local, dc01, \"DC=corp,DC=local\", CORP\\svc_scan, C:\\creds\\corp.txt\n",
        );
        let specs = domains_from_file(&p).unwrap();
        std::fs::remove_file(&p).ok();
        assert_eq!(specs.len(), 2);
        assert_eq!(
            specs[0],
            DomainSpec {
                domain: "gamma.local".into(),
                dc: "dc03".into(),
                base_dn: Some("DC=gamma,DC=local".into()),
                username: None,
                password_file: None,
            }
        );
        assert_eq!(specs[1].base_dn.as_deref(), Some("DC=corp,DC=local"));
        assert_eq!(specs[1].username.as_deref(), Some("CORP\\svc_scan"));
        assert_eq!(
            specs[1].password_file,
            Some(PathBuf::from("C:\\creds\\corp.txt"))
        );
    }

    #[test]
    fn domains_file_unterminated_quote_is_error() {
        let p = write_tmp("corp.local, dc01, \"DC=corp,DC=local\n");
        let err = domains_from_file(&p);
        std::fs::remove_file(&p).ok();
        assert!(err.is_err(), "unterminated quote must be rejected");
    }

    #[test]
    fn domains_file_too_many_fields_is_error() {
        let p = write_tmp(
            "corp.local, dc01, \"DC=corp,DC=local\", CORP\\svc, C:\\creds\\corp.txt, extra\n",
        );
        let err = domains_from_file(&p);
        std::fs::remove_file(&p).ok();
        assert!(err.is_err(), "more than five fields must be rejected");
    }

    #[test]
    fn domains_file_trims_each_field() {
        let p = write_tmp("  delta.local  ,   dc01.delta.local   \n");
        let specs = domains_from_file(&p).unwrap();
        std::fs::remove_file(&p).ok();
        assert_eq!(specs[0].domain, "delta.local");
        assert_eq!(specs[0].dc, "dc01.delta.local");
        assert_eq!(specs[0].base_dn, None);
    }

    #[test]
    fn domains_file_empty_domain_is_error() {
        // A leading comma means an empty field-0 domain.
        let p = write_tmp("ok.local\n, dc-only.local\n");
        let err = domains_from_file(&p);
        std::fs::remove_file(&p).ok();
        assert!(err.is_err(), "empty domain must be rejected");
    }

    #[test]
    fn domains_file_only_comments_is_empty() {
        let p = write_tmp("# nothing here\n\n   \n");
        let specs = domains_from_file(&p).unwrap();
        std::fs::remove_file(&p).ok();
        assert!(specs.is_empty());
    }
}
