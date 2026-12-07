//! Active Directory computer discovery via LDAP (plaintext/389).
//!
//! TLS/LDAPS and Kerberos/GSSAPI binds are planned behind feature flags; the current
//! build supports anonymous and simple binds over 389 to keep the dependency tree
//! free of C/crypto build requirements.

use crate::model::Computer;
use crate::util::base_dn_from_domain;
use ldap3::{LdapConn, Scope, SearchEntry};

/// Discover domain computers. `base_dn` may be supplied directly, otherwise it is
/// derived from `domain`. A simple bind is used when both `username` and `password`
/// are given, else an anonymous bind is attempted.
pub fn discover_computers(
    dc: &str,
    domain: Option<&str>,
    base_dn: Option<&str>,
    username: Option<&str>,
    password: Option<&str>,
) -> anyhow::Result<Vec<Computer>> {
    let base = match (base_dn, domain) {
        (Some(b), _) => b.to_string(),
        (None, Some(d)) => base_dn_from_domain(d),
        (None, None) => {
            anyhow::bail!("LDAP discovery requires either --domain or an explicit base DN")
        }
    };

    let url = format!("ldap://{}:389", dc);
    let mut ldap = LdapConn::new(&url)?;

    match (username, password) {
        (Some(u), Some(p)) => {
            ldap.simple_bind(u, p)?.success()?;
        }
        _ => {
            // Best-effort anonymous bind; ignore failures and try the search anyway.
            let _ = ldap.simple_bind("", "");
        }
    }

    let filter = "(objectCategory=computer)";
    let attrs = vec!["dNSHostName", "cn", "operatingSystem"];
    let (entries, _res) = ldap
        .search(&base, Scope::Subtree, filter, attrs)?
        .success()?;

    let mut out = Vec::new();
    for entry in entries {
        let e = SearchEntry::construct(entry);
        let dns = first_attr(&e, "dNSHostName");
        let cn = first_attr(&e, "cn").unwrap_or_default();
        let os = first_attr(&e, "operatingSystem");
        let name = dns.clone().unwrap_or(cn);
        if name.is_empty() {
            continue;
        }
        out.push(Computer {
            name,
            dns_hostname: dns,
            operating_system: os,
            reachable_445: false,
        });
    }

    let _ = ldap.unbind();
    Ok(out)
}

fn first_attr(entry: &SearchEntry, key: &str) -> Option<String> {
    entry.attrs.get(key).and_then(|v| v.first()).cloned()
}
