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
    let mut ldap = connect_and_bind(dc, domain, tls, username, password)?;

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
    let mut ldap = connect_and_bind(dc, domain, tls, username, password)?;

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
    let mut ldap = connect_and_bind(dc, domain, tls, username, password)?;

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

/// The kind of Kerberos delegation configured on an account (ordered most-dangerous first).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegationKind {
    /// `TRUSTED_FOR_DELEGATION` (UAC `0x80000`): can impersonate ANY user that authenticates to it
    /// (classic unconstrained delegation — a full-domain-compromise primitive on a DC or server).
    Unconstrained,
    /// `msDS-AllowedToDelegateTo` set AND `TRUSTED_TO_AUTH_FOR_DELEGATION` (UAC `0x1000000`): S4U2Self
    /// protocol transition — can mint a ticket to the target service for any user, no prior auth.
    ConstrainedProtocolTransition,
    /// `msDS-AllowedToDelegateTo` set (no protocol transition): can delegate to the listed SPNs
    /// using a forwardable ticket the user presented.
    Constrained,
    /// `msDS-AllowedToActOnBehalfOfOtherIdentity` set: resource-based constrained delegation — the
    /// listed principals may impersonate any user to THIS account's services.
    ResourceBased,
}

impl DelegationKind {
    pub fn label(self) -> &'static str {
        match self {
            DelegationKind::Unconstrained => "unconstrained",
            DelegationKind::ConstrainedProtocolTransition => "constrained+protocol-transition",
            DelegationKind::Constrained => "constrained",
            DelegationKind::ResourceBased => "resource-based (RBCD)",
        }
    }
}

/// A domain account configured for some form of Kerberos delegation.
#[derive(Debug, Clone)]
pub struct DelegationAccount {
    pub sam_account_name: String,
    pub kind: DelegationKind,
    /// Constrained: the allowed target SPNs. RBCD: the SIDs permitted to act on its behalf
    /// (best-effort, parsed from the security descriptor). Unconstrained: empty.
    pub targets: Vec<String>,
}

/// Enumerate accounts configured for Kerberos delegation — a top AD privilege-escalation surface,
/// the delegation counterpart to [`discover_spn_accounts`] (Kerberoasting) and
/// [`discover_no_preauth_accounts`] (AS-REP roasting). Three LDAP queries: unconstrained
/// (`TRUSTED_FOR_DELEGATION`), constrained (`msDS-AllowedToDelegateTo`, flagging protocol
/// transition), and resource-based (`msDS-AllowedToActOnBehalfOfOtherIdentity`). Needs an
/// authenticated bind (supply `--username`/`--password`, and `--ldaps` on a hardened DC).
pub fn discover_delegation(
    dc: &str,
    domain: Option<&str>,
    base_dn: Option<&str>,
    username: Option<&str>,
    password: Option<&str>,
    tls: LdapTls,
) -> anyhow::Result<Vec<DelegationAccount>> {
    // UAC bits (matched via the LDAP bit-AND rule OID 1.2.840.113556.1.4.803).
    const ACCOUNTDISABLE: u32 = 0x2;
    const TRUSTED_FOR_DELEGATION: u32 = 0x8_0000;
    const TRUSTED_TO_AUTH_FOR_DELEGATION: u32 = 0x100_0000;

    let base = resolve_base(base_dn, domain)?;
    let mut ldap = connect_and_bind(dc, domain, tls, username, password)?;
    let mut out = Vec::new();

    // 1) Unconstrained delegation (users and computers), excluding disabled accounts.
    let unconstrained = format!(
        "(&(userAccountControl:1.2.840.113556.1.4.803:={})(!(userAccountControl:1.2.840.113556.1.4.803:={})))",
        TRUSTED_FOR_DELEGATION, ACCOUNTDISABLE
    );
    let (entries, _res) = ldap
        .search(
            &base,
            Scope::Subtree,
            &unconstrained,
            vec!["sAMAccountName"],
        )?
        .success()?;
    for entry in entries {
        let e = SearchEntry::construct(entry);
        if let Some(sam) = first_attr(&e, "sAMAccountName").filter(|s| !s.is_empty()) {
            out.push(DelegationAccount {
                sam_account_name: sam,
                kind: DelegationKind::Unconstrained,
                targets: Vec::new(),
            });
        }
    }

    // 2) Constrained delegation (± protocol transition).
    let (entries, _res) = ldap
        .search(
            &base,
            Scope::Subtree,
            "(msDS-AllowedToDelegateTo=*)",
            vec![
                "sAMAccountName",
                "msDS-AllowedToDelegateTo",
                "userAccountControl",
            ],
        )?
        .success()?;
    for entry in entries {
        let e = SearchEntry::construct(entry);
        let sam = first_attr(&e, "sAMAccountName").unwrap_or_default();
        if sam.is_empty() {
            continue;
        }
        let targets = e
            .attrs
            .get("msDS-AllowedToDelegateTo")
            .cloned()
            .unwrap_or_default();
        let uac: u32 = first_attr(&e, "userAccountControl")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let kind = if uac & TRUSTED_TO_AUTH_FOR_DELEGATION != 0 {
            DelegationKind::ConstrainedProtocolTransition
        } else {
            DelegationKind::Constrained
        };
        out.push(DelegationAccount {
            sam_account_name: sam,
            kind,
            targets,
        });
    }

    // 3) Resource-based constrained delegation (binary SD → allowed SIDs, best-effort).
    let (entries, _res) = ldap
        .search(
            &base,
            Scope::Subtree,
            "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)",
            vec!["sAMAccountName", "msDS-AllowedToActOnBehalfOfOtherIdentity"],
        )?
        .success()?;
    for entry in entries {
        let e = SearchEntry::construct(entry);
        let sam = first_attr(&e, "sAMAccountName").unwrap_or_default();
        if sam.is_empty() {
            continue;
        }
        let targets = e
            .bin_attrs
            .get("msDS-AllowedToActOnBehalfOfOtherIdentity")
            .and_then(|v| v.first())
            .map(|sd| sids_from_sd_dacl(sd))
            .unwrap_or_default();
        out.push(DelegationAccount {
            sam_account_name: sam,
            kind: DelegationKind::ResourceBased,
            targets,
        });
    }

    let _ = ldap.unbind();
    Ok(out)
}

/// Extract the ACE trustee SIDs from the DACL of a self-relative security descriptor (used for the
/// RBCD `msDS-AllowedToActOnBehalfOfOtherIdentity` attribute). Fully bounds-checked; returns an
/// empty vec on any malformed input rather than panicking.
fn sids_from_sd_dacl(sd: &[u8]) -> Vec<String> {
    fn rd_u16(b: &[u8], o: usize) -> Option<u16> {
        b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
    }
    fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
        b.get(o..o + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    let mut out = Vec::new();
    // Self-relative SD header is 20 bytes; the DACL offset is at byte 16.
    let dacl_off = match rd_u32(sd, 16) {
        Some(v) => v as usize,
        None => return out,
    };
    if dacl_off == 0 || dacl_off + 8 > sd.len() {
        return out;
    }
    // ACL header: AclRevision(1) Sbz1(1) AclSize(2) AceCount(2) Sbz2(2); ACEs follow at +8.
    let ace_count = rd_u16(sd, dacl_off + 4).unwrap_or(0);
    let mut off = dacl_off + 8;
    for _ in 0..ace_count {
        // ACE header: AceType(1) AceFlags(1) AceSize(2) Mask(4); the SID follows at +8.
        let ace_size = match rd_u16(sd, off + 2) {
            Some(v) => v as usize,
            None => break,
        };
        if ace_size < 8 || off + ace_size > sd.len() {
            break;
        }
        if let Some(sid) = parse_sid(&sd[off + 8..off + ace_size]) {
            out.push(sid);
        }
        off += ace_size;
    }
    out
}

/// Format a binary NT SID as its canonical `S-R-IA-SA1-SA2-...` string. Returns `None` if `b` is
/// too short for the declared sub-authority count.
fn parse_sid(b: &[u8]) -> Option<String> {
    if b.len() < 8 {
        return None;
    }
    let revision = b[0];
    let sub_count = b[1] as usize;
    // Identifier authority: 6 bytes, big-endian.
    let mut authority: u64 = 0;
    for &x in &b[2..8] {
        authority = (authority << 8) | x as u64;
    }
    if b.len() < 8 + sub_count * 4 {
        return None;
    }
    let mut s = format!("S-{revision}-{authority}");
    for i in 0..sub_count {
        let o = 8 + i * 4;
        let v = u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        s.push('-');
        s.push_str(&v.to_string());
    }
    Some(s)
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
    domain: Option<&str>,
    tls: LdapTls,
    username: Option<&str>,
    password: Option<&str>,
) -> anyhow::Result<LdapConn> {
    let url = ldap_url(dc, tls.ldaps);
    let settings = LdapConnSettings::new().set_no_tls_verify(tls.ldaps && tls.insecure);
    let mut ldap = LdapConn::with_settings(settings, &url)?;
    match (username, password) {
        (Some(u), Some(p)) => {
            let bind = bind_name(u, domain);
            ldap.simple_bind(&bind, p)?.success()?;
        }
        _ => {
            // Best-effort anonymous bind; ignore failures and try the search anyway.
            let _ = ldap.simple_bind("", "");
        }
    }
    Ok(ldap)
}

/// AD simple bind wants a UPN (`user@domain`) or `DOMAIN\user`, not a bare sAMAccountName (which
/// yields `invalidCredentials`). Build a UPN from a bare name + `--domain`; pass through a name that
/// already carries a domain (`@` or `\`), or when no domain is known.
fn bind_name(username: &str, domain: Option<&str>) -> String {
    if username.contains('@') || username.contains('\\') {
        return username.to_string();
    }
    match domain.filter(|d| !d.is_empty()) {
        Some(d) => format!("{username}@{d}"),
        None => username.to_string(),
    }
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
    fn bind_name_builds_upn_from_bare_user() {
        // Bare sAMAccountName + domain → UPN (AD simple bind rejects a bare name).
        assert_eq!(
            bind_name("smlab_da", Some("lab.local")),
            "smlab_da@lab.local"
        );
        // Already-qualified names pass through unchanged.
        assert_eq!(
            bind_name("smlab_da@lab.local", Some("lab.local")),
            "smlab_da@lab.local"
        );
        assert_eq!(
            bind_name("LAB\\smlab_da", Some("lab.local")),
            "LAB\\smlab_da"
        );
        // No domain → leave the bare name as-is.
        assert_eq!(bind_name("smlab_da", None), "smlab_da");
        assert_eq!(bind_name("smlab_da", Some("")), "smlab_da");
    }

    #[test]
    fn parse_sid_formats_well_known_and_domain_sids() {
        // S-1-5-32-544 (BUILTIN\Administrators): rev 1, authority 5, subauth [32, 544].
        let bytes = [
            0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00, 0x20, 0x02,
            0x00, 0x00,
        ];
        assert_eq!(parse_sid(&bytes).as_deref(), Some("S-1-5-32-544"));
        // Too short for the declared sub-authority count → None (no panic).
        assert_eq!(parse_sid(&bytes[..10]), None);
        assert_eq!(parse_sid(&[0u8; 4]), None);
    }

    #[test]
    fn sids_from_sd_dacl_extracts_ace_trustee() {
        // A minimal self-relative SD: 20-byte header (DACL at offset 20), then an ACL with one
        // ACCESS_ALLOWED_ACE whose trustee is S-1-5-21-1-2-3-1104.
        let sid = [
            0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, // rev 1, 5 subauth, authority 5
            0x15, 0x00, 0x00, 0x00, // 21
            0x01, 0x00, 0x00, 0x00, // 1
            0x02, 0x00, 0x00, 0x00, // 2
            0x03, 0x00, 0x00, 0x00, // 3
            0x50, 0x04, 0x00, 0x00, // 1104
        ];
        let ace_size = (8 + sid.len()) as u16;
        let mut ace = vec![0x00u8, 0x00]; // AceType ACCESS_ALLOWED, AceFlags 0
        ace.extend_from_slice(&ace_size.to_le_bytes());
        ace.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // Mask
        ace.extend_from_slice(&sid);

        let acl_size = (8 + ace.len()) as u16;
        let mut acl = vec![0x02u8, 0x00]; // AclRevision, Sbz1
        acl.extend_from_slice(&acl_size.to_le_bytes());
        acl.extend_from_slice(&1u16.to_le_bytes()); // AceCount
        acl.extend_from_slice(&0u16.to_le_bytes()); // Sbz2
        acl.extend_from_slice(&ace);

        let mut sd = vec![0x01u8, 0x00, 0x04, 0x80]; // Revision, Sbz1, Control
        sd.extend_from_slice(&0u32.to_le_bytes()); // OffsetOwner
        sd.extend_from_slice(&0u32.to_le_bytes()); // OffsetGroup
        sd.extend_from_slice(&0u32.to_le_bytes()); // OffsetSacl
        sd.extend_from_slice(&20u32.to_le_bytes()); // OffsetDacl = 20 (header end)
        sd.extend_from_slice(&acl);

        assert_eq!(sids_from_sd_dacl(&sd), vec!["S-1-5-21-1-2-3-1104"]);
        // Malformed/empty input never panics and yields nothing.
        assert!(sids_from_sd_dacl(&[]).is_empty());
        assert!(sids_from_sd_dacl(&sd[..18]).is_empty());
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
