//! Parsers for credential/key material carried in files, not config XML.
//!
//! These cover private keys and package/registry credential files that commonly turn up on
//! shares: SSH/PEM keys, PuTTY `.ppk`, `.git-credentials`, `.npmrc`, and `.pypirc`. Each is pure
//! (bytes → records) and follows the shape in [`crate::parsers`]: declare `triggers()`, extract in
//! `parse()` via substring/line scans, and return an empty `Vec` rather than panic on missing
//! fields. Add new ones here and wire them in through [`parsers`].

use crate::{FileCtx, FoundSecret, SecretParser, Trigger};

/// Every key/credential-file parser in this module.
pub fn parsers() -> Vec<Box<dyn SecretParser>> {
    vec![
        Box::new(PrivateKeyParser),
        Box::new(PuttyPpkParser),
        Box::new(GitCredentialsParser),
        Box::new(NpmrcParser),
        Box::new(PypircParser),
    ]
}

/// SSH / PEM private keys (`id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `*.pem`).
struct PrivateKeyParser;

impl SecretParser for PrivateKeyParser {
    fn name(&self) -> &'static str {
        "private-key"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("id_rsa"),
            Trigger::FileName("id_dsa"),
            Trigger::FileName("id_ecdsa"),
            Trigger::FileName("id_ed25519"),
            Trigger::Extension(".pem"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        // Only emit when this really looks like a PEM private key block.
        if !(text.contains("BEGIN") && text.contains("PRIVATE KEY")) {
            return Vec::new();
        }
        // First ~200 chars of the block is enough to identify the key without dumping it all.
        let snippet: String = text.trim_start().chars().take(200).collect();
        let mut rec = FoundSecret::new("private-key")
            .secret(snippet)
            .note(ctx.name.to_string());
        // Password-protected keys carry an ENCRYPTED marker (PEM header or OpenSSH cipher line);
        // an unprotected key stays `decrypted = true` because it's usable as-is.
        if text.contains("ENCRYPTED") {
            rec = rec.encrypted();
        }
        vec![rec]
    }
}

/// PuTTY private keys (`*.ppk`): INI-like header with key type, encryption, and comment.
struct PuttyPpkParser;

impl SecretParser for PuttyPpkParser {
    fn name(&self) -> &'static str {
        "putty-ppk"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::Extension(".ppk")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        // Must look like a PuTTY key file.
        if !text.contains("PuTTY-User-Key-File") {
            return Vec::new();
        }
        let mut encryption = None;
        let mut comment = None;
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("Encryption:") {
                encryption = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("Comment:") {
                comment = Some(v.trim().to_string());
            }
        }
        let enc = encryption.unwrap_or_else(|| "unknown".to_string());
        let note = comment.unwrap_or_else(|| ctx.name.to_string());
        let mut rec = FoundSecret::new("putty-ppk")
            .secret(format!("PuTTY private key ({enc})"))
            .note(note);
        if enc != "none" {
            rec = rec.encrypted();
        }
        vec![rec]
    }
}

/// Git stored credentials (`.git-credentials`): one `scheme://user:token@host` URL per line.
struct GitCredentialsParser;

impl SecretParser for GitCredentialsParser {
    fn name(&self) -> &'static str {
        "git-credentials"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName(".git-credentials")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            // Strip the scheme, then split userinfo from host at the last '@'.
            let after_scheme = match line.split_once("://") {
                Some((_, rest)) => rest,
                None => continue,
            };
            let (userinfo, host) = match after_scheme.rsplit_once('@') {
                Some((u, h)) => (u, h),
                None => continue,
            };
            // userinfo is user[:token]; host may carry a path we trim to the authority.
            let host = host.split(['/', '?', '#']).next().unwrap_or(host);
            let (user, token) = match userinfo.split_once(':') {
                Some((u, t)) => (u, Some(t)),
                None => (userinfo, None),
            };
            let mut rec = FoundSecret::new("git-credentials").note(host.to_string());
            if !user.is_empty() {
                rec = rec.user(user.to_string());
            }
            if let Some(t) = token {
                rec = rec.secret(t.to_string());
            }
            out.push(rec);
        }
        out
    }
}

/// npm registry auth (`.npmrc`): `_authToken`, `_auth`, or `_password` lines, optionally
/// prefixed with a `//registry/:` scope.
struct NpmrcParser;

impl SecretParser for NpmrcParser {
    fn name(&self) -> &'static str {
        "npmrc"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName(".npmrc")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }
            let (key, value) = match line.split_once('=') {
                Some((k, v)) => (k.trim(), v.trim()),
                None => continue,
            };
            if value.is_empty() {
                continue;
            }
            // A scoped key looks like `//registry.npmjs.org/:_authToken`; split the host out.
            let (host, field) = match key.rsplit_once(':') {
                Some((scope, field)) => {
                    let host = scope.trim_start_matches('/').trim_end_matches('/');
                    (Some(host.to_string()), field)
                }
                None => (None, key),
            };
            if !matches!(field, "_authToken" | "_auth" | "_password") {
                continue;
            }
            let mut rec = FoundSecret::new("npmrc").secret(value.to_string());
            if let Some(h) = host {
                if !h.is_empty() {
                    rec = rec.note(h);
                }
            }
            out.push(rec);
        }
        out
    }
}

/// Python package index credentials (`.pypirc`): INI with `username` / `password` per section.
struct PypircParser;

impl SecretParser for PypircParser {
    fn name(&self) -> &'static str {
        "pypirc"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName(".pypirc")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut section = None;
        let mut username = None;
        let mut password = None;
        // Flush the current section's user/pass pair into a record.
        let mut out: Vec<FoundSecret> = Vec::new();
        let flush = |section: &Option<String>,
                     username: &mut Option<String>,
                     password: &mut Option<String>,
                     out: &mut Vec<FoundSecret>| {
            if username.is_some() || password.is_some() {
                let mut rec = FoundSecret::new("pypirc");
                if let Some(u) = username.take() {
                    rec = rec.user(u);
                }
                if let Some(p) = password.take() {
                    rec = rec.secret(p);
                }
                if let Some(s) = section {
                    rec = rec.note(s.clone());
                }
                out.push(rec);
            }
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                flush(&section, &mut username, &mut password, &mut out);
                section = Some(line[1..line.len() - 1].to_string());
                continue;
            }
            let (key, value) = match line.split_once('=') {
                Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim().to_string()),
                None => continue,
            };
            match key.as_str() {
                "username" => username = Some(value),
                "password" => password = Some(value),
                _ => {}
            }
        }
        flush(&section, &mut username, &mut password, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(parser: &dyn SecretParser, name: &str, body: &str) -> Vec<FoundSecret> {
        let ctx = FileCtx {
            name,
            path: name,
            bytes: body.as_bytes(),
        };
        parser.parse(&ctx)
    }

    #[test]
    fn private_key_unencrypted_stays_decrypted() {
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA\n\
                   -----END OPENSSH PRIVATE KEY-----\n";
        let found = parse(&PrivateKeyParser, "id_ed25519", pem);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "private-key");
        assert_eq!(found[0].note.as_deref(), Some("id_ed25519"));
        assert!(found[0].username.is_none());
        assert!(found[0]
            .secret
            .as_deref()
            .unwrap()
            .contains("BEGIN OPENSSH PRIVATE KEY"));
        assert!(found[0].decrypted);
    }

    #[test]
    fn private_key_encrypted_marked() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\
                   DEK-Info: AES-128-CBC,0123\n\nMIIExxx\n-----END RSA PRIVATE KEY-----\n";
        let found = parse(&PrivateKeyParser, "server.pem", pem);
        assert_eq!(found.len(), 1);
        assert!(!found[0].decrypted);
    }

    #[test]
    fn private_key_ignores_non_key_file() {
        let found = parse(
            &PrivateKeyParser,
            "notes.pem",
            "just some text, no key here\n",
        );
        assert!(found.is_empty());
    }

    #[test]
    fn putty_ppk_encrypted_with_comment() {
        let ppk = "PuTTY-User-Key-File-2: ssh-rsa\nEncryption: aes256-cbc\n\
                   Comment: rsa-key-20240101\nPublic-Lines: 6\nAAAAB3Nza\n";
        let found = parse(&PuttyPpkParser, "mykey.ppk", ppk);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "putty-ppk");
        assert_eq!(found[0].note.as_deref(), Some("rsa-key-20240101"));
        assert_eq!(
            found[0].secret.as_deref(),
            Some("PuTTY private key (aes256-cbc)")
        );
        assert!(!found[0].decrypted);
    }

    #[test]
    fn putty_ppk_unencrypted_falls_back_to_filename() {
        let ppk = "PuTTY-User-Key-File-2: ssh-ed25519\nEncryption: none\nPublic-Lines: 2\nAAAA\n";
        let found = parse(&PuttyPpkParser, "deploy.ppk", ppk);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].note.as_deref(), Some("deploy.ppk"));
        assert_eq!(found[0].secret.as_deref(), Some("PuTTY private key (none)"));
        assert!(found[0].decrypted);
    }

    #[test]
    fn git_credentials_multiple_lines() {
        let body = "https://alice:ghp_abc123@github.com\n\
                    https://bob:token456@gitlab.example.com/some/path\n";
        let found = parse(&GitCredentialsParser, ".git-credentials", body);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].kind, "git-credentials");
        assert_eq!(found[0].username.as_deref(), Some("alice"));
        assert_eq!(found[0].secret.as_deref(), Some("ghp_abc123"));
        assert_eq!(found[0].note.as_deref(), Some("github.com"));
        assert_eq!(found[1].username.as_deref(), Some("bob"));
        assert_eq!(found[1].secret.as_deref(), Some("token456"));
        assert_eq!(found[1].note.as_deref(), Some("gitlab.example.com"));
    }

    #[test]
    fn npmrc_scoped_and_plain() {
        let body = "//registry.npmjs.org/:_authToken=npm_SeCrEt\n\
                    _auth=dXNlcjpwYXNz\n; a comment\nregistry=https://registry.npmjs.org/\n";
        let found = parse(&NpmrcParser, ".npmrc", body);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].kind, "npmrc");
        assert_eq!(found[0].secret.as_deref(), Some("npm_SeCrEt"));
        assert_eq!(found[0].note.as_deref(), Some("registry.npmjs.org"));
        assert_eq!(found[1].secret.as_deref(), Some("dXNlcjpwYXNz"));
        assert!(found[1].note.is_none());
    }

    #[test]
    fn pypirc_user_and_password() {
        let body = "[distutils]\nindex-servers =\n    pypi\n\n\
                    [pypi]\nusername = __token__\npassword = pypi-AgEIcHk\n";
        let found = parse(&PypircParser, ".pypirc", body);
        assert!(found.iter().any(|f| f.kind == "pypirc"
            && f.username.as_deref() == Some("__token__")
            && f.secret.as_deref() == Some("pypi-AgEIcHk")
            && f.note.as_deref() == Some("pypi")));
    }
}
