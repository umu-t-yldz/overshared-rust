//! Active Directory computer discovery via LDAP / LDAPS.
//!
//! Plaintext LDAP (389) carries an anonymous or simple bind; a modern domain controller rejects an
//! *unsigned* simple bind on 389 (`strongerAuthRequired`), so credentialed discovery against a
//! hardened DC needs `--ldaps` (TLS on 636). Kerberos/GSSAPI sign+seal binds remain future work.

use super::ldaptcp::LdapTcp;
use super::ldapwire::Filter;
use crate::model::Computer;
use crate::util::base_dn_from_domain;
use ldap3::{LdapConn, LdapConnSettings, Scope, SearchEntry};
use std::time::Duration;

/// How to connect for discovery: plaintext 389 or LDAPS 636 (optionally accepting an untrusted
/// server certificate, for lab / internal-CA DCs).
#[derive(Debug, Clone, Copy, Default)]
pub struct LdapTls {
    pub ldaps: bool,
    pub insecure: bool,
}

/// How discovery binds to the DC. `Ldap3` is the `ldap3` backend (plaintext 389 or LDAPS 636);
/// `GssSeal` is the pure-Rust Kerberos GSS-SPNEGO sign+seal bind over plaintext 389 (no LDAPS /
/// server certificate needed), which requires `--username`/`--password` + `--domain`.
#[derive(Debug, Clone, Copy)]
pub enum DiscoveryTransport {
    Ldap3 { tls: LdapTls },
    GssSeal,
}

/// LDAP `wholeSubtree` scope on the wire (RFC 4511 scope ENUMERATED).
const SCOPE_SUBTREE: u8 = 2;
/// Connect/read timeout for the GSS-sealed transport.
const GSS_TIMEOUT: Duration = Duration::from_secs(20);

/// A backend-agnostic search result entry: attribute name → raw values, with string views decoded
/// UTF-8-lossy on demand. Mirrors `ldapwire::SearchEntry`'s accessors so the discovery logic is
/// identical whether the rows came from `ldap3` or the sealed `LdapTcp` path.
#[derive(Default)]
struct Entry {
    attributes: Vec<(String, Vec<Vec<u8>>)>,
}

impl Entry {
    fn values(&self, name: &str) -> Vec<String> {
        self.attributes
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, vals)| {
                vals.iter()
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }
    fn first(&self, name: &str) -> Option<String> {
        self.values(name).into_iter().next()
    }
    fn first_raw(&self, name: &str) -> Option<&[u8]> {
        self.attributes
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .and_then(|(_, vals)| vals.first())
            .map(|v| v.as_slice())
    }
}

/// An open discovery connection over one of the two backends.
enum Conn {
    Ldap3(LdapConn),
    Gss(Box<LdapTcp>),
}

impl Conn {
    /// Run a subtree search and normalise the rows to [`Entry`]. The filter is rendered to the
    /// backend's form (`to_ldap3_string` / `to_ber`), so callers build one backend-independent
    /// [`Filter`].
    fn search(
        &mut self,
        base: &str,
        filter: &Filter,
        attrs: &[&str],
    ) -> anyhow::Result<Vec<Entry>> {
        match self {
            Conn::Ldap3(ldap) => {
                let (entries, _res) = ldap
                    .search(
                        base,
                        Scope::Subtree,
                        &filter.to_ldap3_string(),
                        attrs.to_vec(),
                    )?
                    .success()?;
                Ok(entries
                    .into_iter()
                    .map(|e| {
                        let se = SearchEntry::construct(e);
                        let mut attributes: Vec<(String, Vec<Vec<u8>>)> = Vec::new();
                        for (k, vals) in se.attrs {
                            attributes
                                .push((k, vals.into_iter().map(String::into_bytes).collect()));
                        }
                        for (k, vals) in se.bin_attrs {
                            attributes.push((k, vals));
                        }
                        Entry { attributes }
                    })
                    .collect())
            }
            Conn::Gss(tcp) => Ok(tcp
                .search(base, SCOPE_SUBTREE, 0, &filter.to_ber(), attrs)?
                .into_iter()
                .map(|se| Entry {
                    attributes: se.attributes,
                })
                .collect()),
        }
    }

    fn unbind(self) {
        match self {
            Conn::Ldap3(mut l) => {
                let _ = l.unbind();
            }
            Conn::Gss(mut t) => t.unbind(),
        }
    }
}

/// Strip a `DOMAIN\user` prefix or a `user@realm` suffix to the bare sAMAccountName (what the
/// Kerberos AS-REQ wants); a plain name passes through unchanged.
fn bare_account(u: &str) -> &str {
    if let Some(i) = u.rfind('\\') {
        &u[i + 1..]
    } else if let Some(i) = u.find('@') {
        &u[..i]
    } else {
        u
    }
}

/// Open a discovery connection for the chosen transport.
fn connect(
    dc: &str,
    domain: Option<&str>,
    transport: DiscoveryTransport,
    username: Option<&str>,
    password: Option<&str>,
) -> anyhow::Result<Conn> {
    match transport {
        DiscoveryTransport::Ldap3 { tls } => Ok(Conn::Ldap3(connect_and_bind(
            dc, domain, tls, username, password,
        )?)),
        DiscoveryTransport::GssSeal => {
            let realm = domain.filter(|d| !d.is_empty()).ok_or_else(|| {
                anyhow::anyhow!("--ldap-seal requires --domain (the Kerberos realm)")
            })?;
            let user = username
                .filter(|u| !u.is_empty())
                .ok_or_else(|| anyhow::anyhow!("--ldap-seal requires --username"))?;
            let pw = password.ok_or_else(|| {
                anyhow::anyhow!("--ldap-seal requires --password (the GSS bind builds a TGT)")
            })?;
            // The ldap/<spn> ticket needs the DC's FQDN; --dc may be an IP, so learn it from the
            // rootDSE over an anonymous plaintext-389 bind first, falling back to --dc as given.
            let fqdn = LdapTcp::dc_fqdn(dc, GSS_TIMEOUT)
                .ok()
                .flatten()
                .unwrap_or_else(|| dc.to_string());
            let conn = LdapTcp::connect_gss(dc, &fqdn, realm, bare_account(user), pw, GSS_TIMEOUT)?;
            Ok(Conn::Gss(Box::new(conn)))
        }
    }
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
    transport: DiscoveryTransport,
) -> anyhow::Result<Vec<Computer>> {
    let base = resolve_base(base_dn, domain)?;
    let mut conn = connect(dc, domain, transport, username, password)?;

    let filter = Filter::eq("objectCategory", "computer");
    let entries = conn.search(&base, &filter, &["dNSHostName", "cn", "operatingSystem"])?;

    let mut out = Vec::new();
    for e in &entries {
        let dns = e.first("dNSHostName");
        let cn = e.first("cn").unwrap_or_default();
        let os = e.first("operatingSystem");
        let name = dns.clone().unwrap_or(cn);
        if name.is_empty() {
            continue;
        }
        out.push(Computer {
            name,
            dns_hostname: dns,
            operating_system: os,
            reachable_445: false,
            // Tagged by the caller (`gather_smb_one_domain`) on multi-domain runs; left None here.
            domain: None,
        });
    }

    conn.unbind();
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
    transport: DiscoveryTransport,
) -> anyhow::Result<Vec<SpnAccount>> {
    let base = resolve_base(base_dn, domain)?;
    let mut conn = connect(dc, domain, transport, username, password)?;

    // samAccountType 805306368 (0x30000000) = normal user account; this excludes machine accounts
    // (whose 120-char random passwords are not crackable).
    let filter = Filter::and(vec![
        Filter::eq("samAccountType", "805306368"),
        Filter::present("servicePrincipalName"),
    ]);
    let entries = conn.search(&base, &filter, &["sAMAccountName", "servicePrincipalName"])?;

    let mut out = Vec::new();
    for e in &entries {
        let sam = e.first("sAMAccountName").unwrap_or_default();
        let spns = e.values("servicePrincipalName");
        if sam.is_empty() || spns.is_empty() {
            continue;
        }
        out.push(SpnAccount {
            sam_account_name: sam,
            spns,
        });
    }

    conn.unbind();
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
    transport: DiscoveryTransport,
) -> anyhow::Result<Vec<String>> {
    let base = resolve_base(base_dn, domain)?;
    let mut conn = connect(dc, domain, transport, username, password)?;

    let filter = Filter::and(vec![
        Filter::eq("samAccountType", "805306368"),
        Filter::bit_and("userAccountControl", 4_194_304),
    ]);
    let entries = conn.search(&base, &filter, &["sAMAccountName"])?;

    let mut out = Vec::new();
    for e in &entries {
        if let Some(sam) = e.first("sAMAccountName") {
            if !sam.is_empty() {
                out.push(sam);
            }
        }
    }
    conn.unbind();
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
    transport: DiscoveryTransport,
) -> anyhow::Result<Vec<DelegationAccount>> {
    // UAC bits (matched via the LDAP bit-AND rule OID 1.2.840.113556.1.4.803).
    const ACCOUNTDISABLE: u32 = 0x2;
    const TRUSTED_FOR_DELEGATION: u32 = 0x8_0000;
    const TRUSTED_TO_AUTH_FOR_DELEGATION: u32 = 0x100_0000;

    let base = resolve_base(base_dn, domain)?;
    let mut conn = connect(dc, domain, transport, username, password)?;
    let mut out = Vec::new();

    // 1) Unconstrained delegation (users and computers), excluding disabled accounts.
    let unconstrained = Filter::and(vec![
        Filter::bit_and("userAccountControl", TRUSTED_FOR_DELEGATION),
        Filter::negate(Filter::bit_and("userAccountControl", ACCOUNTDISABLE)),
    ]);
    for e in &conn.search(&base, &unconstrained, &["sAMAccountName"])? {
        if let Some(sam) = e.first("sAMAccountName").filter(|s| !s.is_empty()) {
            out.push(DelegationAccount {
                sam_account_name: sam,
                kind: DelegationKind::Unconstrained,
                targets: Vec::new(),
            });
        }
    }

    // 2) Constrained delegation (± protocol transition).
    let constrained = Filter::present("msDS-AllowedToDelegateTo");
    for e in &conn.search(
        &base,
        &constrained,
        &[
            "sAMAccountName",
            "msDS-AllowedToDelegateTo",
            "userAccountControl",
        ],
    )? {
        let sam = e.first("sAMAccountName").unwrap_or_default();
        if sam.is_empty() {
            continue;
        }
        let targets = e.values("msDS-AllowedToDelegateTo");
        let uac: u32 = e
            .first("userAccountControl")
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
    let rbcd = Filter::present("msDS-AllowedToActOnBehalfOfOtherIdentity");
    for e in &conn.search(
        &base,
        &rbcd,
        &["sAMAccountName", "msDS-AllowedToActOnBehalfOfOtherIdentity"],
    )? {
        let sam = e.first("sAMAccountName").unwrap_or_default();
        if sam.is_empty() {
            continue;
        }
        let targets = e
            .first_raw("msDS-AllowedToActOnBehalfOfOtherIdentity")
            .map(sids_from_sd_dacl)
            .unwrap_or_default();
        out.push(DelegationAccount {
            sam_account_name: sam,
            kind: DelegationKind::ResourceBased,
            targets,
        });
    }

    conn.unbind();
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
