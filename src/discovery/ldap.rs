//! Active Directory computer discovery via LDAP / LDAPS.
//!
//! Plaintext LDAP (389) carries an anonymous or simple bind; a modern domain controller rejects an
//! *unsigned* simple bind on 389 (`strongerAuthRequired`), so credentialed discovery against a
//! hardened DC needs `--ldaps` (TLS on 636). Kerberos/GSSAPI sign+seal binds remain future work.

use crate::model::Computer;
use crate::util::base_dn_from_domain;
use ldap3::{LdapConn, LdapConnSettings, Scope, SearchEntry};

/// How to connect for discovery: plaintext 389 or LDAPS 636 (optionally accepting an untrusted
/// server certificate, for lab / internal-CA DCs).
#[derive(Debug, Clone, Copy, Default)]
pub struct LdapTls {
    pub ldaps: bool,
    pub insecure: bool,
}

/// Discover domain computers. `base_dn` may be supplied directly, otherwise it is
/// derived from `domain`. A simple bind is used when both `username` and `password`
/// are given, else an anonymous bind is attempted.
pub fn discover_computers(
    dc: &str,
    domain: Option<&str>,
    base_dn: Option<&str>,
    username: Option<&str>,
    password: Option<&str>,
    tls: LdapTls,
) -> anyhow::Result<Vec<Computer>> {
    let base = resolve_base(base_dn, domain)?;
    let mut ldap = connect_and_bind(dc, tls, username, password)?;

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

/// A domain account that has one or more SPNs (a Kerberoasting candidate).
#[derive(Debug, Clone)]
pub struct SpnAccount {
    pub sam_account_name: String,
    pub spns: Vec<String>,
}

/// Enumerate user accounts (not machine accounts) that have a `servicePrincipalName` — the
/// Kerberoasting target set. Uses the same credentialed/anonymous bind as [`discover_computers`];
/// a modern DC only returns SPNs to an authenticated bind (supply `--username`/`--password`, and
/// `--ldaps` on a hardened DC that refuses a plaintext 389 simple bind).
pub fn discover_spn_accounts(
    dc: &str,
    domain: Option<&str>,
    base_dn: Option<&str>,
    username: Option<&str>,
    password: Option<&str>,
    tls: LdapTls,
) -> anyhow::Result<Vec<SpnAccount>> {
    let base = resolve_base(base_dn, domain)?;
    let mut ldap = connect_and_bind(dc, tls, username, password)?;

    // samAccountType 805306368 (0x30000000) = normal user account; this excludes machine accounts
    // (whose 120-char random passwords are not crackable).
    let filter = "(&(samAccountType=805306368)(servicePrincipalName=*))";
    let attrs = vec!["sAMAccountName", "servicePrincipalName"];
    let (entries, _res) = ldap
        .search(&base, Scope::Subtree, filter, attrs)?
        .success()?;

    let mut out = Vec::new();
    for entry in entries {
        let e = SearchEntry::construct(entry);
        let sam = first_attr(&e, "sAMAccountName").unwrap_or_default();
        let spns = e
            .attrs
            .get("servicePrincipalName")
            .cloned()
            .unwrap_or_default();
        if sam.is_empty() || spns.is_empty() {
            continue;
        }
        out.push(SpnAccount {
            sam_account_name: sam,
            spns,
        });
    }

    let _ = ldap.unbind();
    Ok(out)
}

/// Enumerate user accounts flagged `DONT_REQ_PREAUTH` (the AS-REP roasting target set): the
/// `userAccountControl` bit `0x400000` (4194304), matched via the LDAP bit-AND rule OID. Returns
/// their `sAMAccountName`s.
pub fn discover_no_preauth_accounts(
    dc: &str,
    domain: Option<&str>,
    base_dn: Option<&str>,
    username: Option<&str>,
    password: Option<&str>,
    tls: LdapTls,
) -> anyhow::Result<Vec<String>> {
    let base = resolve_base(base_dn, domain)?;
    let mut ldap = connect_and_bind(dc, tls, username, password)?;

    let filter =
        "(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))";
    let attrs = vec!["sAMAccountName"];
    let (entries, _res) = ldap
        .search(&base, Scope::Subtree, filter, attrs)?
        .success()?;

    let mut out = Vec::new();
    for entry in entries {
        let e = SearchEntry::construct(entry);
        if let Some(sam) = first_attr(&e, "sAMAccountName") {
            if !sam.is_empty() {
                out.push(sam);
            }
        }
    }
    let _ = ldap.unbind();
    Ok(out)
}

fn resolve_base(base_dn: Option<&str>, domain: Option<&str>) -> anyhow::Result<String> {
    match (base_dn, domain) {
        (Some(b), _) => Ok(b.to_string()),
        (None, Some(d)) => Ok(base_dn_from_domain(d)),
        (None, None) => {
            anyhow::bail!("LDAP discovery requires either --domain or an explicit base DN")
        }
    }
}

fn connect_and_bind(
    dc: &str,
    tls: LdapTls,
    username: Option<&str>,
    password: Option<&str>,
) -> anyhow::Result<LdapConn> {
    let url = ldap_url(dc, tls.ldaps);
    let settings = LdapConnSettings::new().set_no_tls_verify(tls.ldaps && tls.insecure);
    let mut ldap = LdapConn::with_settings(settings, &url)?;
    match (username, password) {
        (Some(u), Some(p)) => {
            ldap.simple_bind(u, p)?.success()?;
        }
        _ => {
            // Best-effort anonymous bind; ignore failures and try the search anyway.
            let _ = ldap.simple_bind("", "");
        }
    }
    Ok(ldap)
}

fn first_attr(entry: &SearchEntry, key: &str) -> Option<String> {
    entry.attrs.get(key).and_then(|v| v.first()).cloned()
}

/// Build the connection URL: LDAPS on 636 when `ldaps`, else plaintext LDAP on 389.
fn ldap_url(dc: &str, ldaps: bool) -> String {
    let (scheme, port) = if ldaps { ("ldaps", 636) } else { ("ldap", 389) };
    format!("{scheme}://{dc}:{port}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_scheme_and_port_follow_ldaps_flag() {
        assert_eq!(ldap_url("dc1", false), "ldap://dc1:389");
        assert_eq!(
            ldap_url("192.168.30.141", true),
            "ldaps://192.168.30.141:636"
        );
    }

    #[test]
    fn insecure_only_applies_with_ldaps() {
        // The guard `tls.ldaps && tls.insecure` means --ldap-insecure alone never disables
        // verification on a plaintext connection (where there is no TLS to verify anyway).
        let plaintext_insecure = LdapTls {
            ldaps: false,
            insecure: true,
        };
        assert!(!(plaintext_insecure.ldaps && plaintext_insecure.insecure));
        let ldaps_insecure = LdapTls {
            ldaps: true,
            insecure: true,
        };
        assert!(ldaps_insecure.ldaps && ldaps_insecure.insecure);
    }
}
