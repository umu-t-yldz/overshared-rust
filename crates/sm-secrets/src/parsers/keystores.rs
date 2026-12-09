//! Certificate / key stores and OLE DB data-link files.
//!
//! These are high-signal finds on shares: a PKCS#12 bundle or a Java keystore carries private
//! keys (reported `encrypted` — the store is password-protected, worth cracking offline), and a
//! `.udl` Data Link file embeds an OLE DB connection string that often holds a plaintext password.

use crate::{FileCtx, FoundSecret, SecretParser, Trigger};

/// Parsers in this module.
pub fn parsers() -> Vec<Box<dyn SecretParser>> {
    vec![
        Box::new(Pkcs12Parser),
        Box::new(JavaKeystoreParser),
        Box::new(UdlParser),
    ]
}

/// PKCS#12 / PFX bundles (`.pfx` / `.p12` / `.pkcs12`): a password-protected container of a
/// certificate **and its private key**. The content is opaque (DER, encrypted), so it is flagged
/// for offline cracking rather than parsed. Sanity-checked to begin with a DER SEQUENCE so a
/// misnamed file is not mislabeled.
struct Pkcs12Parser;

impl SecretParser for Pkcs12Parser {
    fn name(&self) -> &'static str {
        "pkcs12-bundle"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::Extension(".pfx"),
            Trigger::Extension(".p12"),
            Trigger::Extension(".pkcs12"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        // DER PKCS#12 PFX is a top-level SEQUENCE: first byte 0x30. Bail if it clearly is not DER
        // (a renamed/placeholder file) to avoid a false positive.
        if ctx.bytes.first() != Some(&0x30) {
            return Vec::new();
        }
        vec![FoundSecret::new("pkcs12-bundle")
            .note(format!(
                "{} — PKCS#12 bundle (certificate + private key); crack the store password offline",
                ctx.name
            ))
            .encrypted()]
    }
}

/// Java keystores (`.jks` / `.jceks` / `.keystore`, and the JRE `cacerts`): hold private keys and
/// trusted certs behind a store password (and per-key passwords). Identified by magic so a
/// misnamed file is not flagged; the near-universal default password is `changeit`.
struct JavaKeystoreParser;

impl SecretParser for JavaKeystoreParser {
    fn name(&self) -> &'static str {
        "java-keystore"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::Extension(".jks"),
            Trigger::Extension(".jceks"),
            Trigger::Extension(".keystore"),
            Trigger::FileName("cacerts"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        // JKS magic 0xFEEDFEED, JCEKS magic 0xCECECECE (both big-endian, first 4 bytes).
        let kind = match ctx.bytes.get(..4) {
            Some([0xFE, 0xED, 0xFE, 0xED]) => "JKS",
            Some([0xCE, 0xCE, 0xCE, 0xCE]) => "JCEKS",
            _ => return Vec::new(),
        };
        vec![FoundSecret::new("java-keystore")
            .note(format!(
                "{} — Java keystore ({kind}); try default password 'changeit', else crack offline",
                ctx.name
            ))
            .encrypted()]
    }
}

/// Microsoft OLE DB Data Link files (`.udl`, usually UTF-16): an `[oledb]` section followed by an
/// OLE DB init string, which commonly embeds `Password=` / `Pwd=` in cleartext.
struct UdlParser;

impl SecretParser for UdlParser {
    fn name(&self) -> &'static str {
        "ole-db-datalink"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::Extension(".udl")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        for raw in text.lines() {
            let line = raw.trim();
            // The init string is the connection-string line (starts with Provider= or carries a
            // password); comments start with ';' and the section header with '['.
            if line.is_empty() || line.starts_with(';') || line.starts_with('[') {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            if !(lower.contains("password=") || lower.contains("pwd=")) {
                continue;
            }
            let mut rec = FoundSecret::new("ole-db-datalink")
                .secret(line.to_string())
                .note(format!("{} OLE DB init string", ctx.name));
            if let Some(user) =
                conn_str_value(line, "User ID").or_else(|| conn_str_value(line, "uid"))
            {
                rec = rec.user(user);
            }
            out.push(rec);
        }
        out
    }
}

/// Pull `key=value` out of a `;`-delimited connection string (case-insensitive key).
fn conn_str_value(conn: &str, key: &str) -> Option<String> {
    let key_lower = key.to_ascii_lowercase();
    conn.split(';').find_map(|part| {
        let (k, v) = part.split_once('=')?;
        if k.trim().to_ascii_lowercase() == key_lower {
            let v = v.trim();
            (!v.is_empty()).then(|| v.to_string())
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_bytes(parser: &dyn SecretParser, name: &str, bytes: &[u8]) -> Vec<FoundSecret> {
        parser.parse(&FileCtx {
            name,
            path: name,
            bytes,
        })
    }

    #[test]
    fn pkcs12_der_flagged_encrypted() {
        // DER SEQUENCE header (0x30 0x82 len...) — enough for the sanity check.
        let der = [0x30u8, 0x82, 0x0A, 0x00, 0x02, 0x01, 0x03];
        let found = parse_bytes(&Pkcs12Parser, "server.pfx", &der);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "pkcs12-bundle");
        assert!(!found[0].decrypted);
        assert!(found[0].note.as_deref().unwrap().contains("private key"));
    }

    #[test]
    fn pkcs12_non_der_ignored() {
        // A renamed text file with a .pfx extension must not be flagged.
        assert!(parse_bytes(&Pkcs12Parser, "notreally.pfx", b"hello, not DER").is_empty());
    }

    #[test]
    fn java_keystore_jks_and_jceks() {
        let jks = [0xFEu8, 0xED, 0xFE, 0xED, 0x00, 0x00, 0x00, 0x02];
        let f = parse_bytes(&JavaKeystoreParser, "keystore.jks", &jks);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, "java-keystore");
        assert!(!f[0].decrypted);
        assert!(f[0].note.as_deref().unwrap().contains("changeit"));
        assert!(f[0].note.as_deref().unwrap().contains("JKS"));

        let jceks = [0xCEu8, 0xCE, 0xCE, 0xCE, 0x00, 0x00, 0x00, 0x02];
        let f2 = parse_bytes(&JavaKeystoreParser, "store.jceks", &jceks);
        assert_eq!(f2.len(), 1);
        assert!(f2[0].note.as_deref().unwrap().contains("JCEKS"));
    }

    #[test]
    fn java_keystore_wrong_magic_ignored() {
        assert!(parse_bytes(&JavaKeystoreParser, "cacerts", b"\x00\x01\x02\x03plain").is_empty());
    }

    #[test]
    fn udl_extracts_connstring_with_password() {
        let body = "[oledb]\r\n; comment\r\nProvider=SQLOLEDB.1;Data Source=db01;User ID=sa;Password=P@ssw0rd;Initial Catalog=prod\r\n";
        let found = parse_bytes(&UdlParser, "prod.udl", body.as_bytes());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "ole-db-datalink");
        assert_eq!(found[0].username.as_deref(), Some("sa"));
        assert!(found[0]
            .secret
            .as_deref()
            .unwrap()
            .contains("Password=P@ssw0rd"));
        assert!(found[0].decrypted);
    }

    #[test]
    fn udl_without_password_ignored() {
        let body = "[oledb]\r\nProvider=SQLOLEDB.1;Data Source=db01;Integrated Security=SSPI\r\n";
        assert!(parse_bytes(&UdlParser, "trusted.udl", body.as_bytes()).is_empty());
    }
}
