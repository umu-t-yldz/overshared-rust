//! Content-rule engine (roadmap M-v2.2 A1): severity-ranked, user-tunable hunting rules that run
//! *beside* the typed [`crate::SecretParser`]s over crawled files.
//!
//! A [`ContentRule`] matches a file by any combination of extension, file-name substring, path
//! substring, content keywords (`content_any` / `content_all`), and a Shannon-entropy threshold
//! (to catch embedded keys/tokens). Rules are loaded from built-in defaults plus an optional
//! user-supplied TOML file, parsed by the dependency-free minimal reader in [`toml_lite`]. Matching
//! is ASCII-case-insensitive (Turkish-locale safe — see the project notes) and regex-free by
//! design, so the engine adds no new dependencies.

use crate::FileCtx;
use serde::{Deserialize, Serialize};

/// How serious a rule's hit is. Ordered so the worst wins when ranking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }

    fn parse(s: &str) -> Option<Severity> {
        match s.to_ascii_lowercase().as_str() {
            "info" | "informational" | "green" => Some(Severity::Info),
            "low" | "green-yellow" => Some(Severity::Low),
            "medium" | "med" | "yellow" => Some(Severity::Medium),
            "high" | "critical" | "red" | "black" => Some(Severity::High),
            _ => None,
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One content-hunting rule. All populated conditions must hold (logical AND) for a match; an empty
/// condition is "don't care". Keyword/name/path/extension values are stored lowercased for
/// case-insensitive matching.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentRule {
    pub id: String,
    pub description: String,
    pub severity: Severity,
    /// File extensions (without the dot), lowercased. Empty = any extension.
    pub extensions: Vec<String>,
    /// File-name substrings; match if the name contains ANY.
    pub name_any: Vec<String>,
    /// Path substrings (separators normalized to `/`); match if the path contains ANY.
    pub path_any: Vec<String>,
    /// Content substrings; match if the text contains ANY.
    pub content_any: Vec<String>,
    /// Content substrings; match only if the text contains ALL.
    pub content_all: Vec<String>,
    /// If > 0, require at least one whitespace/punctuation-delimited token (length ≥ 20) whose
    /// Shannon entropy is ≥ this many bits/char — a cheap "looks like an embedded key" signal.
    pub min_entropy: f64,
}

impl ContentRule {
    /// Whether evaluating this rule requires decoding the file's text.
    pub fn wants_content(&self) -> bool {
        !self.content_any.is_empty() || !self.content_all.is_empty() || self.min_entropy > 0.0
    }

    /// Cheap metadata gate (extension / name / path) — no content read. `check_ext` is false when
    /// matching the *extracted text* of a document (the file's own extension is the container's,
    /// e.g. `docx`, not the content's), so content rules still apply inside documents.
    fn matches_meta(
        &self,
        name_lower: &str,
        path_lower: &str,
        ext_lower: &str,
        check_ext: bool,
    ) -> bool {
        if check_ext
            && !self.extensions.is_empty()
            && !self.extensions.iter().any(|e| e == ext_lower)
        {
            return false;
        }
        if !self.name_any.is_empty() && !self.name_any.iter().any(|n| name_lower.contains(n)) {
            return false;
        }
        if !self.path_any.is_empty() && !self.path_any.iter().any(|p| path_lower.contains(p)) {
            return false;
        }
        true
    }

    /// Evaluate the rule against a file. `text` is the raw decoded text (for entropy); `text_lower`
    /// is its lowercased form (for substring matches). Returns a human-readable reason on a match.
    fn evaluate(
        &self,
        name_lower: &str,
        path_lower: &str,
        ext_lower: &str,
        text: Option<&str>,
        text_lower: Option<&str>,
        check_ext: bool,
    ) -> Option<String> {
        if !self.matches_meta(name_lower, path_lower, ext_lower, check_ext) {
            return None;
        }
        let mut reasons: Vec<String> = Vec::new();

        if self.wants_content() {
            let (text, text_lower) = (text?, text_lower?);
            for kw in &self.content_all {
                if !text_lower.contains(kw) {
                    return None;
                }
            }
            if !self.content_all.is_empty() {
                reasons.push(format!("contains all of [{}]", self.content_all.join(", ")));
            }
            if !self.content_any.is_empty() {
                let k = self
                    .content_any
                    .iter()
                    .find(|kw| text_lower.contains(*kw))?;
                reasons.push(format!("contains '{k}'"));
            }
            if self.min_entropy > 0.0 {
                match highest_entropy_token(text, 20) {
                    Some(e) if e >= self.min_entropy => {
                        reasons.push(format!("high-entropy token (~{e:.1} bits/char)"))
                    }
                    _ => return None,
                }
            }
        }

        if reasons.is_empty() {
            // A metadata-only rule (extension / name / path) matched.
            reasons.push("name/extension match".to_string());
        }
        Some(reasons.join("; "))
    }
}

/// One rule firing on one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMatch {
    pub rule_id: String,
    pub severity: Severity,
    pub reason: String,
}

/// A set of content rules.
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub rules: Vec<ContentRule>,
}

impl RuleSet {
    /// The curated built-in ruleset — a useful default with no config file. Defined directly in
    /// Rust (not parsed) so the defaults never depend on the TOML reader.
    pub fn builtin() -> RuleSet {
        fn r(
            id: &str,
            description: &str,
            severity: Severity,
            extensions: &[&str],
            name_any: &[&str],
            content_any: &[&str],
            min_entropy: f64,
        ) -> ContentRule {
            ContentRule {
                id: id.to_string(),
                description: description.to_string(),
                severity,
                extensions: lower_vec(extensions),
                name_any: lower_vec(name_any),
                path_any: Vec::new(),
                content_any: lower_vec(content_any),
                content_all: Vec::new(),
                min_entropy,
            }
        }
        RuleSet {
            rules: vec![
                r(
                    "private-key-block",
                    "PEM/OpenSSH private key material in file content",
                    Severity::High,
                    &[],
                    &[],
                    &[
                        "-----begin rsa private key-----",
                        "-----begin openssh private key-----",
                        "-----begin private key-----",
                        "-----begin ec private key-----",
                        "-----begin dsa private key-----",
                        "-----begin pgp private key block-----",
                    ],
                    0.0,
                ),
                r(
                    "private-key-file",
                    "Private key / keystore by extension",
                    Severity::High,
                    &[
                        "pem", "key", "ppk", "pfx", "p12", "pkcs12", "jks", "keystore",
                    ],
                    &[],
                    &[],
                    0.0,
                ),
                r(
                    "password-manager-db",
                    "Password-manager database by extension",
                    Severity::High,
                    &["kdbx", "kdb", "psafe3", "agilekeychain", "opvault"],
                    &[],
                    &[],
                    0.0,
                ),
                r(
                    "cloud-token-prefix",
                    "Well-known cloud/API token prefix in content",
                    Severity::High,
                    &[],
                    &[],
                    &[
                        "akia", "asia", "ghp_", "gho_", "ghu_", "ghs_", "xoxb-", "xoxp-",
                        "sk_live_", "aiza", "glpat-",
                    ],
                    0.0,
                ),
                r(
                    "generic-secret-keyword",
                    "Generic secret/API-key assignment keyword in content",
                    Severity::Medium,
                    &[],
                    &[],
                    &[
                        "client_secret",
                        "secret_key",
                        "secretkey",
                        "api_key",
                        "apikey",
                        "access_token",
                        "private_key",
                        "connectionstring",
                    ],
                    0.0,
                ),
                r(
                    "password-assignment",
                    "Password/credential assignment in a config or script",
                    Severity::Medium,
                    &[
                        "env",
                        "config",
                        "cfg",
                        "conf",
                        "ini",
                        "yml",
                        "yaml",
                        "json",
                        "xml",
                        "ps1",
                        "psm1",
                        "bat",
                        "cmd",
                        "sh",
                        "py",
                        "properties",
                        "txt",
                    ],
                    &[],
                    &["password=", "passwd=", "pwd=", "password:", "pass="],
                    0.0,
                ),
                r(
                    "high-entropy-in-config",
                    "High-entropy token (likely an embedded key/secret) in a config/script file",
                    Severity::Medium,
                    &[
                        "env",
                        "config",
                        "cfg",
                        "conf",
                        "ini",
                        "yml",
                        "yaml",
                        "json",
                        "xml",
                        "ps1",
                        "psm1",
                        "sh",
                        "py",
                        "properties",
                    ],
                    &[],
                    &[],
                    4.0,
                ),
                r(
                    "sensitive-doc-name",
                    "File named like it holds credentials",
                    Severity::Low,
                    &[],
                    &[
                        "password",
                        "passwords",
                        "secret",
                        "creds",
                        "credential",
                        "logins",
                    ],
                    &[],
                    0.0,
                ),
            ],
        }
    }

    /// Parse a user TOML ruleset (see [`toml_lite`]). Rules are appended to whatever the caller
    /// already holds via [`RuleSet::merge`].
    pub fn from_toml(s: &str) -> Result<RuleSet, String> {
        toml_lite::parse_rules(s)
    }

    pub fn merge(&mut self, other: RuleSet) {
        self.rules.extend(other.rules);
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Whether any *content*-needing rule's metadata gate (extension/name/path) matches this file —
    /// i.e. whether reading the file's bytes could produce a match. Lets a caller avoid a disk read
    /// for files that only metadata-only rules (or no rules) could hit.
    pub fn wants_bytes(&self, name: &str, path: &str) -> bool {
        let name_lower = name.to_ascii_lowercase();
        let path_lower = path.to_ascii_lowercase().replace('\\', "/");
        let ext_lower = name_lower
            .rsplit_once('.')
            .map(|(_, e)| e.to_string())
            .unwrap_or_default();
        self.rules.iter().any(|r| {
            r.wants_content() && r.matches_meta(&name_lower, &path_lower, &ext_lower, true)
        })
    }

    /// Scan one file's bytes against every rule, returning each rule that fires. Text is decoded at
    /// most once, and only when some candidate rule actually needs content.
    pub fn scan(&self, name: &str, path: &str, bytes: &[u8]) -> Vec<RuleMatch> {
        self.scan_impl(name, path, bytes, false, true)
    }

    /// Scan the *extracted text* of a document. Only content/entropy rules run, and the extension
    /// gate is relaxed (the file's extension is the container's, e.g. `docx`, not the content's) so
    /// both document-scoped and generic content rules hunt inside documents. Extension-/name-only
    /// rules are handled by scanning the document's real name separately.
    pub fn scan_document(&self, name: &str, path: &str, text: &[u8]) -> Vec<RuleMatch> {
        self.scan_impl(name, path, text, true, false)
    }

    fn scan_impl(
        &self,
        name: &str,
        path: &str,
        bytes: &[u8],
        content_only: bool,
        check_ext: bool,
    ) -> Vec<RuleMatch> {
        let name_lower = name.to_ascii_lowercase();
        let path_lower = path.to_ascii_lowercase().replace('\\', "/");
        let ext_lower = name_lower
            .rsplit_once('.')
            .map(|(_, e)| e.to_string())
            .unwrap_or_default();

        let needs_text = self.rules.iter().any(|r| {
            r.wants_content() && r.matches_meta(&name_lower, &path_lower, &ext_lower, check_ext)
        });
        let text: Option<String> = if needs_text {
            Some(FileCtx { name, path, bytes }.text().into_owned())
        } else {
            None
        };
        let text_lower = text.as_ref().map(|t| t.to_ascii_lowercase());

        let mut out = Vec::new();
        for rule in &self.rules {
            if content_only && !rule.wants_content() {
                continue;
            }
            if let Some(reason) = rule.evaluate(
                &name_lower,
                &path_lower,
                &ext_lower,
                text.as_deref(),
                text_lower.as_deref(),
                check_ext,
            ) {
                out.push(RuleMatch {
                    rule_id: rule.id.clone(),
                    severity: rule.severity,
                    reason,
                });
            }
        }
        out
    }
}

fn lower_vec(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_ascii_lowercase()).collect()
}

/// Highest Shannon entropy (bits/char) among whitespace/punctuation-delimited tokens of at least
/// `min_len` characters. `None` if no token qualifies.
fn highest_entropy_token(text: &str, min_len: usize) -> Option<f64> {
    text.split(|c: char| c.is_whitespace() || "\"'`<>(){}[],;:=".contains(c))
        .filter(|t| t.chars().count() >= min_len)
        .map(shannon_entropy)
        .fold(None, |acc, e| match acc {
            Some(best) if best >= e => Some(best),
            _ => Some(e),
        })
}

/// Shannon entropy of a string in bits per character.
fn shannon_entropy(s: &str) -> f64 {
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len() as f64;
    if n == 0.0 {
        return 0.0;
    }
    let mut counts: std::collections::HashMap<char, u32> = std::collections::HashMap::new();
    for c in chars {
        *counts.entry(c).or_insert(0) += 1;
    }
    counts
        .values()
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum()
}

/// A dependency-free parser for the small TOML subset the rules file uses: a sequence of
/// `[[rule]]` array-of-tables, each with `key = "string"`, `key = ["a", "b"]`, `key = 3.5`, and
/// `#` line comments. It is intentionally strict — unknown keys and unsupported syntax are errors —
/// so a typo in a user's rules file is reported rather than silently ignored.
pub mod toml_lite {
    use super::{ContentRule, RuleSet, Severity};

    #[derive(Default)]
    struct RawRule {
        id: Option<String>,
        description: Option<String>,
        severity: Option<Severity>,
        extensions: Vec<String>,
        name_any: Vec<String>,
        path_any: Vec<String>,
        content_any: Vec<String>,
        content_all: Vec<String>,
        min_entropy: f64,
    }

    impl RawRule {
        fn finish(self) -> Result<ContentRule, String> {
            let id = self
                .id
                .filter(|s| !s.is_empty())
                .ok_or("rule is missing `id`")?;
            Ok(ContentRule {
                description: self.description.unwrap_or_else(|| id.clone()),
                id,
                severity: self.severity.unwrap_or(Severity::Medium),
                // Normalize: lowercase, and strip a leading dot from extensions.
                extensions: self
                    .extensions
                    .iter()
                    .map(|e| e.trim_start_matches('.').to_ascii_lowercase())
                    .collect(),
                name_any: lower(&self.name_any),
                path_any: self
                    .path_any
                    .iter()
                    .map(|p| p.to_ascii_lowercase().replace('\\', "/"))
                    .collect(),
                content_any: lower(&self.content_any),
                content_all: lower(&self.content_all),
                min_entropy: self.min_entropy,
            })
        }
    }

    fn lower(v: &[String]) -> Vec<String> {
        v.iter().map(|s| s.to_ascii_lowercase()).collect()
    }

    fn strip_comment(line: &str) -> &str {
        // Comments start at a `#` that is not inside a string. The rules grammar only uses `#` for
        // comments, so a `#` after a closing quote or at line start is a comment; a `#` inside a
        // quoted value is preserved by scanning quote state.
        let bytes = line.as_bytes();
        let mut in_str = false;
        for (i, &b) in bytes.iter().enumerate() {
            match b {
                b'"' => in_str = !in_str,
                b'#' if !in_str => return &line[..i],
                _ => {}
            }
        }
        line
    }

    fn parse_string(v: &str) -> Result<String, String> {
        let v = v.trim();
        if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
            Ok(v[1..v.len() - 1].to_string())
        } else {
            Err(format!("expected a quoted string, got `{v}`"))
        }
    }

    fn parse_list(v: &str) -> Result<Vec<String>, String> {
        let v = v.trim();
        let inner = v
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .ok_or_else(|| format!("expected a [list], got `{v}`"))?;
        // Split on commas that are NOT inside a quoted string, so a keyword may itself contain a
        // comma (e.g. "Smith, John").
        let mut out = Vec::new();
        let mut in_str = false;
        let mut start = 0;
        let bytes = inner.as_bytes();
        for i in 0..bytes.len() {
            match bytes[i] {
                b'"' => in_str = !in_str,
                b',' if !in_str => {
                    let item = inner[start..i].trim();
                    if !item.is_empty() {
                        out.push(parse_string(item)?);
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
        let last = inner[start..].trim();
        if !last.is_empty() {
            out.push(parse_string(last)?);
        }
        Ok(out)
    }

    /// Parse a `[[rule]]` TOML document into a [`RuleSet`].
    pub fn parse_rules(s: &str) -> Result<RuleSet, String> {
        let mut rules = Vec::new();
        let mut cur: Option<RawRule> = None;

        for (i, raw) in s.lines().enumerate() {
            let ln = i + 1;
            let line = strip_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            if line == "[[rule]]" || line == "[[rules]]" {
                if let Some(r) = cur.take() {
                    rules.push(r.finish().map_err(|e| format!("line {ln}: {e}"))?);
                }
                cur = Some(RawRule::default());
                continue;
            }
            if line.starts_with('[') {
                return Err(format!(
                    "line {ln}: only [[rule]] tables are supported, got `{line}`"
                ));
            }
            let (key, val) = line
                .split_once('=')
                .ok_or_else(|| format!("line {ln}: expected `key = value`, got `{line}`"))?;
            let key = key.trim();
            let val = val.trim();
            let rule = cur
                .as_mut()
                .ok_or_else(|| format!("line {ln}: `{key}` appears before any [[rule]]"))?;
            match key {
                "id" => rule.id = Some(parse_string(val).map_err(|e| format!("line {ln}: {e}"))?),
                "description" => {
                    rule.description =
                        Some(parse_string(val).map_err(|e| format!("line {ln}: {e}"))?)
                }
                "severity" => {
                    let s = parse_string(val).map_err(|e| format!("line {ln}: {e}"))?;
                    rule.severity = Some(
                        Severity::parse(&s)
                            .ok_or_else(|| format!("line {ln}: unknown severity `{s}`"))?,
                    );
                }
                "extensions" => {
                    rule.extensions = parse_list(val).map_err(|e| format!("line {ln}: {e}"))?
                }
                "name_any" => {
                    rule.name_any = parse_list(val).map_err(|e| format!("line {ln}: {e}"))?
                }
                "path_any" => {
                    rule.path_any = parse_list(val).map_err(|e| format!("line {ln}: {e}"))?
                }
                "content_any" => {
                    rule.content_any = parse_list(val).map_err(|e| format!("line {ln}: {e}"))?
                }
                "content_all" => {
                    rule.content_all = parse_list(val).map_err(|e| format!("line {ln}: {e}"))?
                }
                "min_entropy" => {
                    rule.min_entropy = val
                        .parse::<f64>()
                        .map_err(|_| format!("line {ln}: `min_entropy` must be a number"))?
                }
                other => return Err(format!("line {ln}: unknown key `{other}`")),
            }
        }
        if let Some(r) = cur.take() {
            rules.push(
                r.finish()
                    .map_err(|e| format!("line {}: {e}", s.lines().count()))?,
            );
        }
        Ok(RuleSet { rules })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_ruleset_is_nonempty_and_well_formed() {
        let rs = RuleSet::builtin();
        assert!(rs.len() >= 8);
        for r in &rs.rules {
            assert!(!r.id.is_empty());
        }
    }

    #[test]
    fn matches_private_key_block_by_content() {
        let rs = RuleSet::builtin();
        let m = rs.scan(
            "deploy.txt",
            "\\\\h\\s\\deploy.txt",
            b"-----BEGIN RSA PRIVATE KEY-----\nMIIE...",
        );
        assert!(m.iter().any(|m| m.rule_id == "private-key-block"));
        assert!(m
            .iter()
            .find(|m| m.rule_id == "private-key-block")
            .is_some_and(|m| m.severity == Severity::High));
    }

    #[test]
    fn matches_private_key_file_by_extension() {
        let rs = RuleSet::builtin();
        let m = rs.scan("server.pfx", "\\\\h\\s\\server.pfx", b"\x30\x82binary");
        assert!(m.iter().any(|m| m.rule_id == "private-key-file"));
    }

    #[test]
    fn case_insensitive_content_match() {
        let rs = RuleSet::builtin();
        // Mixed-case keyword still hits the lowercased rule.
        let m = rs.scan("a.env", "a.env", b"Client_Secret=abc");
        assert!(m.iter().any(|m| m.rule_id == "generic-secret-keyword"));
    }

    #[test]
    fn high_entropy_rule_fires_on_embedded_key() {
        let rs = RuleSet::builtin();
        // A long random-looking token in a config file.
        let m = rs.scan(
            "app.env",
            "app.env",
            b"TOKEN=Zx9Qv7Lm2Pk4Rt6Yw8Nc1Bd3Fg5Hj0Kl",
        );
        assert!(
            m.iter().any(|m| m.rule_id == "high-entropy-in-config"),
            "expected high-entropy rule to fire, got {m:?}"
        );
    }

    #[test]
    fn low_entropy_text_does_not_trip_entropy_rule() {
        let rs = RuleSet::builtin();
        let m = rs.scan(
            "notes.env",
            "notes.env",
            b"this is a perfectly ordinary english sentence without any secrets",
        );
        assert!(!m.iter().any(|m| m.rule_id == "high-entropy-in-config"));
    }

    #[test]
    fn toml_roundtrip_parses_a_custom_rule() {
        let toml = r#"
            # a custom rule
            [[rule]]
            id = "internal-hostname"
            description = "Mentions our internal domain"
            severity = "low"
            extensions = ["txt", "cfg"]
            content_any = ["corp.internal", "dc01"]
        "#;
        let rs = RuleSet::from_toml(toml).expect("parse");
        assert_eq!(rs.len(), 1);
        let r = &rs.rules[0];
        assert_eq!(r.id, "internal-hostname");
        assert_eq!(r.severity, Severity::Low);
        assert_eq!(r.extensions, vec!["txt", "cfg"]);
        // Content keywords are lowercased for matching.
        assert!(r.content_any.contains(&"corp.internal".to_string()));
        let m = rs.scan("readme.txt", "readme.txt", b"see DC01 for details");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rule_id, "internal-hostname");
    }

    #[test]
    fn toml_strips_leading_dot_on_extensions() {
        let toml = "[[rule]]\nid = \"x\"\nextensions = [\".PEM\", \"Key\"]\n";
        let rs = RuleSet::from_toml(toml).unwrap();
        assert_eq!(rs.rules[0].extensions, vec!["pem", "key"]);
    }

    #[test]
    fn toml_rejects_unknown_key_and_bad_severity() {
        assert!(RuleSet::from_toml("[[rule]]\nid=\"x\"\nbogus=\"y\"\n").is_err());
        assert!(RuleSet::from_toml("[[rule]]\nid=\"x\"\nseverity=\"ultra\"\n").is_err());
        // A key before any [[rule]] is an error.
        assert!(RuleSet::from_toml("id=\"x\"\n").is_err());
        // A rule without an id is an error.
        assert!(RuleSet::from_toml("[[rule]]\ndescription=\"no id\"\n").is_err());
    }

    #[test]
    fn toml_comment_inside_quotes_is_preserved() {
        let toml = "[[rule]]\nid = \"x\"\ncontent_any = [\"a#b\"]\n";
        let rs = RuleSet::from_toml(toml).unwrap();
        assert_eq!(rs.rules[0].content_any, vec!["a#b"]);
    }

    #[test]
    fn scan_document_fires_doc_scoped_and_generic_content_rules() {
        // A rule scoped to the docx extension must fire on extracted document text (scan_document
        // relaxes the container extension gate), and so must a generic text-extension rule.
        let toml =
            "[[rule]]\nid=\"doc-scoped\"\nextensions=[\"docx\"]\ncontent_any=[\"confidential\"]\n\
                    [[rule]]\nid=\"env-scoped\"\nextensions=[\"env\"]\ncontent_any=[\"secret\"]\n";
        let rs = RuleSet::from_toml(toml).unwrap();
        let text = b"this memo is confidential and holds a secret";
        let m = rs.scan_document("memo.docx", "\\\\h\\s\\memo.docx", text);
        assert!(
            m.iter().any(|m| m.rule_id == "doc-scoped"),
            "doc-scoped rule must fire: {m:?}"
        );
        assert!(
            m.iter().any(|m| m.rule_id == "env-scoped"),
            "generic rule must fire: {m:?}"
        );
    }

    #[test]
    fn scan_document_skips_extension_only_rules() {
        // An extension-only rule (no content) must NOT fire on extracted text — it belongs to the
        // real-name pass (so a .docx is not mistaken for a .pem).
        let rs = RuleSet::builtin();
        let m = rs.scan_document("notes.docx", "notes.docx", b"ordinary words");
        assert!(m.iter().all(|m| m.rule_id != "private-key-file"));
    }

    #[test]
    fn toml_list_allows_comma_inside_quoted_keyword() {
        let rs = RuleSet::from_toml("[[rule]]\nid=\"x\"\ncontent_any=[\"Smith, John\", \"b\"]\n")
            .unwrap();
        assert_eq!(rs.rules[0].content_any, vec!["smith, john", "b"]);
    }

    #[test]
    fn merge_appends_rules() {
        let mut rs = RuleSet::builtin();
        let before = rs.len();
        rs.merge(RuleSet::from_toml("[[rule]]\nid=\"extra\"\nextensions=[\"zzz\"]\n").unwrap());
        assert_eq!(rs.len(), before + 1);
    }

    #[test]
    fn no_matches_on_unrelated_file() {
        let rs = RuleSet::builtin();
        let m = rs.scan("hello.docx", "hello.docx", b"just some words here");
        assert!(m.is_empty(), "unexpected matches: {m:?}");
    }
}
