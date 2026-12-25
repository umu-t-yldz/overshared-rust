//! Small shared helpers.

use std::borrow::Cow;

/// Neutralize CSV formula injection: a field originating from scanned data (share name, identity,
/// file path, …) that *begins* with a formula trigger (`=`, `+`, `-`, `@`) or a control character
/// a spreadsheet treats specially (tab, CR, LF) is prefixed with a single quote so Excel / Sheets
/// render it as literal text instead of evaluating it on open. Values that are already safe are
/// returned untouched (borrowed). This only affects how a spreadsheet interprets the cell; the CSV
/// quoting layer still applies on top.
pub fn csv_sanitize(s: &str) -> Cow<'_, str> {
    match s.as_bytes().first() {
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r' | b'\n') => Cow::Owned(format!("'{s}")),
        _ => Cow::Borrowed(s),
    }
}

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

    #[test]
    fn csv_sanitize_neutralizes_formula_triggers() {
        // Formula / control-char leads get a single-quote prefix.
        assert_eq!(csv_sanitize("=HYPERLINK(\"x\")"), "'=HYPERLINK(\"x\")");
        assert_eq!(csv_sanitize("+1"), "'+1");
        assert_eq!(csv_sanitize("-cmd"), "'-cmd");
        assert_eq!(csv_sanitize("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_sanitize("\tlead-tab"), "'\tlead-tab");
        // Ordinary values are returned untouched (and borrowed).
        assert!(matches!(
            csv_sanitize("Everyone"),
            std::borrow::Cow::Borrowed(_)
        ));
        assert_eq!(csv_sanitize("DEMO\\Domain Users"), "DEMO\\Domain Users");
        assert_eq!(csv_sanitize(""), "");
    }
}
