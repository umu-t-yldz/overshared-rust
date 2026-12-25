//! Target discovery: Active Directory (LDAP) and host-list sources, plus TCP/445 filtering.

pub mod ldap;
pub mod ldaptcp;
pub mod ldapwire;
pub mod ports;

use crate::model::Computer;
use anyhow::Context;
use std::path::Path;
use std::time::Duration;

/// One AD domain to scan in a multi-domain (`--domains-file`) run: the domain name, the DC to query
/// for it, and an optional explicit LDAP base DN. Parsed from a `domain[,dc[,base_dn]]` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainSpec {
    /// The AD domain (e.g. `corp.example.com`). Required.
    pub domain: String,
    /// Domain controller host/IP to query; defaults to the domain string when the field is omitted.
    pub dc: String,
    /// Explicit LDAP base DN; `None` falls back to the usual derivation from `domain`.
    pub base_dn: Option<String>,
}

/// Parse a `--domains-file`: one `domain[,dc[,base_dn]]` per line. `#` comments and blank lines are
/// ignored, a leading UTF-8 BOM is stripped, and each line and field is trimmed. Field rules: the
/// domain (field 0) is required (empty → error); the DC (field 1) defaults to the domain string
/// when omitted; the base DN (field 2) is `None` when omitted. Split with `splitn(3, ',')` so a
/// base DN's own commas (`DC=corp,DC=example,DC=com`) are preserved verbatim.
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
        let mut fields = line.splitn(3, ',');
        let domain = fields.next().unwrap_or("").trim();
        if domain.is_empty() {
            anyhow::bail!(
                "{}: line '{line}' has an empty domain (expected domain[,dc[,base_dn]])",
                path.display()
            );
        }
        let dc = fields
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(domain)
            .to_string();
        let base_dn = fields
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        out.push(DomainSpec {
            domain: domain.to_string(),
            dc,
            base_dn,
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
            }
        );
        // 2 fields: explicit dc; base_dn None.
        assert_eq!(
            specs[1],
            DomainSpec {
                domain: "beta.local".into(),
                dc: "dc02.beta.local".into(),
                base_dn: None,
            }
        );
        // 3 fields: the base DN keeps its internal comma (splitn(3) over the whole remainder).
        assert_eq!(
            specs[2],
            DomainSpec {
                domain: "gamma.local".into(),
                dc: "dc03".into(),
                base_dn: Some("DC=gamma,DC=local".into()),
            }
        );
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
