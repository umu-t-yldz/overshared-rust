//! Live demo: Kerberos GSS-SPNEGO sealed LDAP over plaintext 389 (no LDAPS), listing the domain
//! computers - the credentialed discovery a hardened DC otherwise refuses on 389.
//! Usage: ldap_gss <dc-addr> <dc-fqdn> <realm> <user> <pass>

use sharemapper::discovery::ldaptcp::LdapTcp;
use sharemapper::discovery::ldapwire::{filter_equality, scope};
use std::time::Duration;

fn main() -> anyhow::Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 5 {
        eprintln!("usage: ldap_gss <dc-addr> <dc-fqdn> <realm> <user> <pass>");
        std::process::exit(2);
    }
    let base = format!("DC={}", a[2].to_lowercase().replace('.', ",DC="));
    let mut c = LdapTcp::connect_gss(&a[0], &a[1], &a[2], &a[3], &a[4], Duration::from_secs(10))?;
    println!("GSS-SPNEGO sealed bind OK; base={base}");
    let entries = c.search(
        &base,
        scope::WHOLE_SUBTREE,
        0,
        &filter_equality("objectCategory", b"computer"),
        &["dNSHostName", "operatingSystem"],
    )?;
    println!("{} computer(s):", entries.len());
    for e in &entries {
        let name = e
            .first("dNSHostName")
            .unwrap_or_else(|| e.object_name.clone());
        println!(
            "  {} [{}]",
            name,
            e.first("operatingSystem").unwrap_or_default()
        );
    }
    c.unbind();
    Ok(())
}
