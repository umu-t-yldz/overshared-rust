//! Secret/credential extraction from files found in shares.
//!
//! A [`SecretParser`] turns a file's bytes into [`FoundSecret`] records. The [`Registry`]
//! dispatches a file to the parsers whose [`Trigger`]s match (by exact name, extension, or
//! name substring). Parsers are pure (bytes in → records out) so they unit-test against
//! fixtures without any I/O. Known-key decryption (GPP cpassword, Cisco Type 7) lives in
//! [`crypto`]; DPAPI-protected values are reported with `decrypted = false`, and the [`dpapi`]
//! module provides full offline DPAPI decryption (master-key files + protected blobs) for when
//! the user's password/NT-hash and master keys are available.

#![forbid(unsafe_code)]

pub mod crypto;
pub mod dpapi;
pub mod parsers;

use serde::{Deserialize, Serialize};
use std::borrow::Cow;

/// A credential or secret recovered from a file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FoundSecret {
    /// What kind of secret / where it came from, e.g. "gpp-cpassword", "web.config-connStr".
    pub kind: String,
    pub username: Option<String>,
    pub secret: Option<String>,
    /// Extra context (host, db, URL, "DPAPI blob", etc.).
    pub note: Option<String>,
    /// True if `secret` is plaintext; false if it's still encrypted/encoded (e.g. DPAPI).
    pub decrypted: bool,
}

impl FoundSecret {
    pub fn new(kind: impl Into<String>) -> Self {
        FoundSecret {
            kind: kind.into(),
            username: None,
            secret: None,
            note: None,
            decrypted: true,
        }
    }
    pub fn user(mut self, u: impl Into<String>) -> Self {
        self.username = Some(u.into());
        self
    }
    pub fn secret(mut self, s: impl Into<String>) -> Self {
        self.secret = Some(s.into());
        self
    }
    pub fn note(mut self, n: impl Into<String>) -> Self {
        self.note = Some(n.into());
        self
    }
    pub fn encrypted(mut self) -> Self {
        self.decrypted = false;
        self
    }
}

/// What makes a file interesting to a parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// Exact file name, case-insensitive (ASCII).
    FileName(&'static str),
    /// File extension including the dot, e.g. ".config".
    Extension(&'static str),
    /// The name contains this substring, case-insensitive (ASCII).
    NameContains(&'static str),
}

impl Trigger {
    fn matches(&self, name_lower: &str) -> bool {
        match self {
            Trigger::FileName(n) => name_lower == n.to_ascii_lowercase(),
            Trigger::Extension(e) => name_lower.ends_with(&e.to_ascii_lowercase()),
            Trigger::NameContains(s) => name_lower.contains(&s.to_ascii_lowercase()),
        }
    }
}

/// A file handed to a parser.
pub struct FileCtx<'a> {
    pub name: &'a str,
    pub path: &'a str,
    pub bytes: &'a [u8],
}

impl FileCtx<'_> {
    /// Best-effort text view: decodes UTF-16LE/BE (with BOM) or treats as UTF-8 (lossy).
    pub fn text(&self) -> Cow<'_, str> {
        let b = self.bytes;
        if b.len() >= 2 && b[0] == 0xFF && b[1] == 0xFE {
            let units: Vec<u16> = b[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            return Cow::Owned(String::from_utf16_lossy(&units));
        }
        if b.len() >= 2 && b[0] == 0xFE && b[1] == 0xFF {
            let units: Vec<u16> = b[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            return Cow::Owned(String::from_utf16_lossy(&units));
        }
        String::from_utf8_lossy(b)
    }
}

/// A parser for one or more file formats.
pub trait SecretParser: Send + Sync {
    fn name(&self) -> &'static str;
    fn triggers(&self) -> &'static [Trigger];
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret>;
}

/// Dispatches files to matching parsers.
pub struct Registry {
    parsers: Vec<Box<dyn SecretParser>>,
}

impl Registry {
    /// All built-in parsers.
    pub fn with_defaults() -> Self {
        Registry {
            parsers: parsers::all(),
        }
    }

    pub fn len(&self) -> usize {
        self.parsers.len()
    }
    pub fn is_empty(&self) -> bool {
        self.parsers.is_empty()
    }

    /// True if any parser is interested in this file name (cheap pre-check before reading bytes).
    pub fn wants(&self, name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        self.parsers
            .iter()
            .any(|p| p.triggers().iter().any(|t| t.matches(&lower)))
    }

    /// Run every matching parser over the file.
    pub fn parse_file(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let lower = ctx.name.to_ascii_lowercase();
        let mut out = Vec::new();
        for p in &self.parsers {
            if p.triggers().iter().any(|t| t.matches(&lower)) {
                out.extend(p.parse(ctx));
            }
        }
        out
    }
}

impl Default for Registry {
    fn default() -> Self {
        Registry::with_defaults()
    }
}

/// Extract all values of an XML/INI-ish attribute `attr="value"` (case-insensitive attr).
pub fn attr_values(text: &str, attr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let needle = format!("{}=\"", attr.to_ascii_lowercase());
    let lower = text.to_ascii_lowercase();
    let mut from = 0;
    while let Some(rel) = lower[from..].find(&needle) {
        let start = from + rel + needle.len();
        if let Some(endrel) = text[start..].find('"') {
            out.push(text[start..start + endrel].to_string());
            from = start + endrel + 1;
        } else {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_has_parsers_and_dispatches() {
        let r = Registry::with_defaults();
        assert!(!r.is_empty());
        assert!(r.wants("groups.xml"));
        assert!(r.wants("web.config"));
        assert!(!r.wants("vacation-photo.jpg"));
    }

    #[test]
    fn attr_extraction() {
        let xml = r#"<User name="a"><Properties userName="CORP\svc" cpassword="AAA"/></User>"#;
        assert_eq!(attr_values(xml, "cpassword"), vec!["AAA"]);
        assert_eq!(attr_values(xml, "userName"), vec!["CORP\\svc"]);
    }
}
