//! Small shared helpers.

/// Convert a DNS domain like `demo.local` into an LDAP base DN `DC=demo,DC=local`.
pub fn base_dn_from_domain(domain: &str) -> String {
    domain
        .split('.')
        .filter(|p| !p.is_empty())
        .map(|p| format!("DC={}", p))
        .collect::<Vec<_>>()
        .join(",")
}

/// Normalise a trustee/identity string for comparison: lowercase, and keep only the
/// portion after a domain prefix (`DEMO\\Domain Users` -> `domain users`).
pub fn normalize_identity(identity: &str) -> String {
    let tail = identity.rsplit('\\').next().unwrap_or(identity);
    tail.trim().to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_dn() {
        assert_eq!(base_dn_from_domain("demo.local"), "DC=demo,DC=local");
        assert_eq!(base_dn_from_domain("a.b.c"), "DC=a,DC=b,DC=c");
    }

    #[test]
    fn identity() {
        assert_eq!(normalize_identity("DEMO\\Domain Users"), "domain users");
        assert_eq!(normalize_identity("Everyone"), "everyone");
    }
}
