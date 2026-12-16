//! Live check: anonymous rootDSE read over plaintext LDAP 389, exercising the pure-Rust
//! ldapwire codec + ldaptcp transport against a real DC. Usage: ldap_rootdse <host> [port]

use sharemapper::discovery::ldaptcp::LdapTcp;
use sharemapper::discovery::ldapwire::{filter_present, scope};
use std::time::Duration;

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let host = args.next().unwrap_or_else(|| "127.0.0.1".to_string());
    let port: u16 = args.next().and_then(|p| p.parse().ok()).unwrap_or(389);
    let mut c = LdapTcp::connect(&host, port, Duration::from_secs(8))?;
    c.bind_anonymous()?;
    println!("anonymous bind OK");
    let entries = c.search(
        "",
        scope::BASE_OBJECT,
        0,
        &filter_present("objectClass"),
        &[
            "defaultNamingContext",
            "dnsHostName",
            "supportedSASLMechanisms",
        ],
    )?;
    for e in &entries {
        println!("dn={:?}", e.object_name);
        for (k, _) in &e.attributes {
            println!("  {k} = {:?}", e.values(k));
        }
    }
    c.unbind();
    Ok(())
}
