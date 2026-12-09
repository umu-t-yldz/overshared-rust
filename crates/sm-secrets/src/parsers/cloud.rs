//! Cloud credential & token parsers (AWS, dotenv, kubeconfig, Docker, Azure, gcloud, SFTP,
//! rclone).
//!
//! Same shape as [`crate::parsers`]: each type implements [`SecretParser`], declares its
//! [`Trigger`]s, and extracts records in `parse()` with std-only string scanning. Base64 and
//! other still-encoded values are generally surfaced verbatim via [`FoundSecret::encrypted`] with
//! a note rather than decoded — the exception is rclone's reversible "obscure" scheme, which
//! [`crate::crypto::rclone_reveal`] decodes with the workspace's existing AES primitives.

use crate::{FileCtx, FoundSecret, SecretParser, Trigger};

/// Every cloud parser in this module.
pub fn parsers() -> Vec<Box<dyn SecretParser>> {
    vec![
        Box::new(AwsCredentialsParser),
        Box::new(DotenvParser),
        Box::new(KubeconfigParser),
        Box::new(DockerConfigParser),
        Box::new(AzureTokensParser),
        Box::new(SftpConfigParser),
        Box::new(GcloudCredentialsParser),
        Box::new(RcloneConfParser),
        Box::new(BotoParser),
        Box::new(WpaSupplicantParser),
        Box::new(AwsSsoCacheParser),
    ]
}

/// `.boto` (gsutil / boto): Google Cloud Storage and AWS keys plus a GCS OAuth2 refresh token.
/// Plaintext INI; the secret is paired with the most recent access-key id in the same file.
struct BotoParser;

impl SecretParser for BotoParser {
    fn name(&self) -> &'static str {
        "boto"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName(".boto"), Trigger::FileName("boto.cfg")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        let mut access: Option<String> = None;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let (key, value) = match line.split_once('=') {
                Some((k, v)) => (k.trim().to_ascii_lowercase(), strip_quotes(v.trim())),
                None => continue,
            };
            if value.is_empty() {
                continue;
            }
            match key.as_str() {
                "aws_access_key_id" | "gs_access_key_id" => access = Some(value.to_string()),
                "aws_secret_access_key" | "gs_secret_access_key" => {
                    let mut rec = FoundSecret::new("boto")
                        .secret(value.to_string())
                        .note(key.clone());
                    if let Some(a) = access.as_deref().filter(|a| !a.is_empty()) {
                        rec = rec.user(a.to_string());
                    }
                    out.push(rec);
                }
                "gs_oauth2_refresh_token" | "gs_oauth2_client_secret" => out.push(
                    FoundSecret::new("boto")
                        .secret(value.to_string())
                        .note(key.clone()),
                ),
                _ => {}
            }
        }
        out
    }
}

/// `wpa_supplicant.conf`: Wi-Fi credentials. A quoted `psk="…"` (or `wep_key0="…"`) is the
/// plaintext passphrase, attached to its network `ssid`; a bare 64-hex `psk` is the already-derived
/// PSK (a one-way PBKDF2 hash) and is surfaced as still-encoded.
struct WpaSupplicantParser;

impl SecretParser for WpaSupplicantParser {
    fn name(&self) -> &'static str {
        "wpa-supplicant"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("wpa_supplicant.conf"),
            Trigger::NameContains("wpa_supplicant"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        let mut ssid: Option<String> = None;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // A new network block resets the remembered ssid.
            if line.starts_with("network=") {
                ssid = None;
                continue;
            }
            let (key, value) = match line.split_once('=') {
                Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim()),
                None => continue,
            };
            match key.as_str() {
                "ssid" => ssid = Some(strip_quotes(value).to_string()),
                "psk" | "wep_key0" | "password" => {
                    let quoted = value.len() >= 2 && value.starts_with('"') && value.ends_with('"');
                    let inner = strip_quotes(value);
                    if inner.is_empty() {
                        continue;
                    }
                    // A bare 64-hex psk is the derived key (one-way), not a passphrase.
                    let is_derived = !quoted
                        && key == "psk"
                        && inner.len() == 64
                        && inner.bytes().all(|b| b.is_ascii_hexdigit());
                    let mut rec =
                        FoundSecret::new("wpa-psk")
                            .secret(inner.to_string())
                            .note(match &ssid {
                                Some(s) if !s.is_empty() => format!("ssid {s}"),
                                _ => key.clone(),
                            });
                    if is_derived {
                        rec = rec.encrypted();
                    }
                    out.push(rec);
                }
                _ => {}
            }
        }
        out
    }
}

/// rclone config (`rclone.conf`): per-remote credentials. rclone "obscured" passwords (`pass`,
/// `password`, `password2`) are reversible, so [`crate::crypto::rclone_reveal`] recovers the
/// plaintext. Also surfaces plaintext S3 `secret_access_key`, OAuth `client_secret`, and the
/// `access_token`/`refresh_token` inside a `token = {...}` OAuth blob. The remote's section name
/// is attached as the username for context.
struct RcloneConfParser;

/// `"<section> <suffix>"`, or just `<suffix>` when the key sits outside any section.
fn scoped_note(section: &str, suffix: &str) -> String {
    if section.is_empty() {
        suffix.to_string()
    } else {
        format!("{section} {suffix}")
    }
}

impl SecretParser for RcloneConfParser {
    fn name(&self) -> &'static str {
        "rclone"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName("rclone.conf")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        let mut section = String::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_string();
                continue;
            }
            let (key, value) = match line.split_once('=') {
                Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim().to_string()),
                None => continue,
            };
            if value.is_empty() {
                continue;
            }
            let with_user = |mut rec: FoundSecret| {
                if !section.is_empty() {
                    rec = rec.user(section.clone());
                }
                rec
            };
            match key.as_str() {
                "pass" | "password" | "password2" => {
                    let rec = match crate::crypto::rclone_reveal(&value) {
                        Some(pw) => FoundSecret::new("rclone")
                            .secret(pw)
                            .note(scoped_note(&section, &key)),
                        None => FoundSecret::new("rclone")
                            .secret(value.clone())
                            .note(scoped_note(&section, &format!("{key} (obscured)")))
                            .encrypted(),
                    };
                    out.push(with_user(rec));
                }
                "secret_access_key" => {
                    out.push(with_user(
                        FoundSecret::new("rclone")
                            .secret(value.clone())
                            .note(scoped_note(&section, "secret_access_key")),
                    ));
                }
                "client_secret" => {
                    out.push(with_user(
                        FoundSecret::new("rclone")
                            .secret(value.clone())
                            .note(scoped_note(&section, "client_secret")),
                    ));
                }
                "token" => {
                    for (jk, label) in [
                        ("access_token", "oauth access_token"),
                        ("refresh_token", "oauth refresh_token"),
                    ] {
                        for v in json_string_values(&value, jk) {
                            if !v.is_empty() {
                                out.push(with_user(
                                    FoundSecret::new("rclone")
                                        .secret(v)
                                        .note(scoped_note(&section, label)),
                                ));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        out
    }
}

/// Google Cloud credentials: the `gcloud` application-default / authorized-user file
/// (`refresh_token` + `client_secret`) and service-account key JSON (`private_key` + the
/// `client_email` it belongs to). Service-account key material is plaintext PEM.
struct GcloudCredentialsParser;

impl SecretParser for GcloudCredentialsParser {
    fn name(&self) -> &'static str {
        "gcloud"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("application_default_credentials.json"),
            Trigger::NameContains("service_account"),
            Trigger::NameContains("service-account"),
            Trigger::NameContains("gcloud"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        let email = json_string_values(&text, "client_email")
            .into_iter()
            .find(|e| !e.is_empty());
        for v in json_string_values(&text, "refresh_token") {
            if !v.is_empty() {
                out.push(
                    FoundSecret::new("gcloud-adc")
                        .secret(v)
                        .note("refresh_token"),
                );
            }
        }
        for v in json_string_values(&text, "client_secret") {
            if !v.is_empty() {
                out.push(
                    FoundSecret::new("gcloud-adc")
                        .secret(v)
                        .note("client_secret"),
                );
            }
        }
        for v in json_string_values(&text, "private_key") {
            if v.is_empty() {
                continue;
            }
            let mut rec = FoundSecret::new("gcp-service-account")
                .secret(v)
                .note("private_key (service account)");
            if let Some(e) = &email {
                rec = rec.user(e.clone());
            }
            out.push(rec);
        }
        out
    }
}

/// Sublime Text SFTP plugin config (`sftp-config.json`): plaintext `password` with `user`/`host`.
struct SftpConfigParser;

impl SecretParser for SftpConfigParser {
    fn name(&self) -> &'static str {
        "sublime-sftp"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("sftp-config.json"),
            Trigger::FileName("sftp-config-alt.json"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let host = json_string_values(&text, "host").into_iter().next();
        let user = json_string_values(&text, "user").into_iter().next();
        let mut out = Vec::new();
        for pw in json_string_values(&text, "password") {
            if pw.is_empty() {
                continue;
            }
            let note = host
                .as_deref()
                .filter(|h| !h.is_empty())
                .unwrap_or("sftp-config.json");
            let mut rec = FoundSecret::new("sublime-sftp")
                .secret(pw)
                .note(note.to_string());
            if let Some(u) = user.as_deref().filter(|u| !u.is_empty()) {
                rec = rec.user(u.to_string());
            }
            out.push(rec);
        }
        out
    }
}

/// AWS shared credentials file / s3cmd config: access keys and session tokens.
struct AwsCredentialsParser;

impl SecretParser for AwsCredentialsParser {
    fn name(&self) -> &'static str {
        "aws-credentials"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("credentials"),
            Trigger::FileName(".s3cfg"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();

        // Current section's accumulated keys.
        let mut section = String::new();
        let mut access_key: Option<String> = None;
        let mut secret_key: Option<String> = None;
        let mut session_token: Option<String> = None;

        // Emit a record for the section just finished (if it carried a secret).
        fn flush(
            out: &mut Vec<FoundSecret>,
            section: &str,
            access: &Option<String>,
            secret: &Option<String>,
            token: &Option<String>,
        ) {
            let secret = match secret {
                Some(s) if !s.is_empty() => s,
                _ => return,
            };
            let mut note = if section.is_empty() {
                "aws credentials".to_string()
            } else {
                format!("profile {section}")
            };
            if token.as_deref().map(|t| !t.is_empty()).unwrap_or(false) {
                note.push_str(" (+ session token)");
            }
            let mut rec = FoundSecret::new("aws-credentials")
                .secret(secret.clone())
                .note(note);
            if let Some(a) = access {
                if !a.is_empty() {
                    rec = rec.user(a.clone());
                }
            }
            out.push(rec);
        }

        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                flush(&mut out, &section, &access_key, &secret_key, &session_token);
                section = line[1..line.len() - 1].trim().to_string();
                access_key = None;
                secret_key = None;
                session_token = None;
                continue;
            }
            let (key, value) = match line.split_once('=') {
                Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim().to_string()),
                None => continue,
            };
            match key.as_str() {
                "aws_access_key_id" | "access_key" => access_key = Some(value),
                "aws_secret_access_key" | "secret_key" => secret_key = Some(value),
                "aws_session_token" | "access_token" => session_token = Some(value),
                _ => {}
            }
        }
        flush(&mut out, &section, &access_key, &secret_key, &session_token);
        out
    }
}

/// `.env` dotenv files: `KEY=VALUE` lines whose key names a credential.
struct DotenvParser;

impl SecretParser for DotenvParser {
    fn name(&self) -> &'static str {
        "dotenv"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName(".env"), Trigger::Extension(".env")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        const MARKERS: &[&str] = &[
            "PASSWORD",
            "PASSWD",
            "SECRET",
            "TOKEN",
            "APIKEY",
            "API_KEY",
            "PRIVATE_KEY",
            "ACCESS_KEY",
        ];
        let text = ctx.text();
        let mut out = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // Allow an optional `export ` prefix.
            let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
            let (key, value) = match line.split_once('=') {
                Some((k, v)) => (k.trim(), v.trim()),
                None => continue,
            };
            let key_upper = key.to_ascii_uppercase();
            if !MARKERS.iter().any(|m| key_upper.contains(m)) {
                continue;
            }
            let value = strip_quotes(value);
            if value.is_empty() {
                continue;
            }
            out.push(
                FoundSecret::new("dotenv")
                    .user(key.to_string())
                    .secret(value.to_string())
                    .note(ctx.name.to_string()),
            );
        }
        out
    }
}

/// Kubernetes `kubeconfig`: bearer tokens, basic-auth passwords, client key data.
struct KubeconfigParser;

impl SecretParser for KubeconfigParser {
    fn name(&self) -> &'static str {
        "kubeconfig"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("kubeconfig"),
            Trigger::NameContains("kube"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        for raw in text.lines() {
            let line = raw.trim().trim_start_matches('-').trim();
            let (key, value) = match line.split_once(':') {
                Some((k, v)) => (k.trim().to_ascii_lowercase(), strip_quotes(v.trim())),
                None => continue,
            };
            if value.is_empty() {
                continue;
            }
            match key.as_str() {
                "token" => out.push(
                    FoundSecret::new("kubeconfig")
                        .secret(value.to_string())
                        .note("token"),
                ),
                "password" => out.push(
                    FoundSecret::new("kubeconfig")
                        .secret(value.to_string())
                        .note("password"),
                ),
                "client-key-data" => out.push(
                    FoundSecret::new("kubeconfig")
                        .secret(value.to_string())
                        .note("client-key-data (base64 DER)")
                        .encrypted(),
                ),
                _ => {}
            }
        }
        out
    }
}

/// Docker config (`.dockercfg` / `config.json`): registry auth blobs and passwords.
struct DockerConfigParser;

impl SecretParser for DockerConfigParser {
    fn name(&self) -> &'static str {
        "docker-config"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName(".dockercfg"),
            Trigger::FileName("config.json"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        for auth in json_string_values(&text, "auth") {
            if auth.is_empty() {
                continue;
            }
            // `auth` is base64("user:pass"); decode it to plaintext when we can.
            match crate::crypto::b64_decode_utf8(&auth).and_then(|d| {
                d.split_once(':')
                    .map(|(u, p)| (u.to_string(), p.to_string()))
            }) {
                Some((user, pass)) => out.push(
                    FoundSecret::new("docker-auth")
                        .user(user)
                        .secret(pass)
                        .note("docker auth (decoded from base64)"),
                ),
                None => out.push(
                    FoundSecret::new("docker-auth")
                        .secret(auth)
                        .note("docker auth (base64 user:pass)")
                        .encrypted(),
                ),
            }
        }
        for pw in json_string_values(&text, "password") {
            if pw.is_empty() {
                continue;
            }
            out.push(
                FoundSecret::new("docker-password")
                    .secret(pw)
                    .note(ctx.name.to_string()),
            );
        }
        out
    }
}

/// Azure CLI token store: `accessTokens.json` / `azureProfile.json`.
struct AzureTokensParser;

impl SecretParser for AzureTokensParser {
    fn name(&self) -> &'static str {
        "azure-token"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("accesstokens.json"),
            Trigger::FileName("azureprofile.json"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        let user = json_string_values(&text, "userId")
            .into_iter()
            .find(|u| !u.is_empty());
        for access in json_string_values(&text, "accessToken") {
            if access.is_empty() {
                continue;
            }
            let mut rec = FoundSecret::new("azure-token")
                .secret(access)
                .note("accessToken");
            if let Some(u) = &user {
                rec = rec.user(u.clone());
            }
            out.push(rec);
        }
        for refresh in json_string_values(&text, "refreshToken") {
            if refresh.is_empty() {
                continue;
            }
            let mut rec = FoundSecret::new("azure-token")
                .secret(refresh)
                .note("refreshToken");
            if let Some(u) = &user {
                rec = rec.user(u.clone());
            }
            out.push(rec);
        }
        out
    }
}

/// AWS SSO / CLI token caches — the sha-named `*.json` files under `~/.aws/sso/cache/` and
/// `~/.aws/cli/cache/`. Identified by their **directory** (a `PathContains` trigger) since the file
/// names are opaque hashes. All values are plaintext on disk. Two shapes are handled: the SSO cache
/// holds a live `accessToken` bearer (mints AWS creds for every account/role the user can assume via
/// `aws sso`) plus the SSO client registration `clientSecret`; the CLI/STS cache holds temporary STS
/// credentials — `SecretAccessKey` (paired with `AccessKeyId`) and a `SessionToken`.
struct AwsSsoCacheParser;

impl SecretParser for AwsSsoCacheParser {
    fn name(&self) -> &'static str {
        "aws-token-cache"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::PathContains(".aws/sso/cache"),
            Trigger::PathContains(".aws/cli/cache"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        let start_url = json_string_values(&text, "startUrl")
            .into_iter()
            .find(|u| !u.is_empty());
        // SSO access token (bearer).
        for tok in json_string_values(&text, "accessToken") {
            if tok.is_empty() {
                continue;
            }
            let note = match &start_url {
                Some(u) => format!("AWS SSO access token ({u})"),
                None => "AWS SSO access token".to_string(),
            };
            out.push(FoundSecret::new("aws-sso-token").secret(tok).note(note));
        }
        // SSO client registration secret.
        for cs in json_string_values(&text, "clientSecret") {
            if cs.is_empty() {
                continue;
            }
            out.push(
                FoundSecret::new("aws-sso-client-secret")
                    .secret(cs)
                    .note("AWS SSO client registration secret"),
            );
        }
        // Temporary STS credentials (CLI cache).
        let akid = json_string_values(&text, "accessKeyId")
            .into_iter()
            .find(|k| !k.is_empty());
        for sk in json_string_values(&text, "secretAccessKey") {
            if sk.is_empty() {
                continue;
            }
            let mut rec = FoundSecret::new("aws-sts-credentials")
                .secret(sk)
                .note("AWS temporary STS secret key (CLI cache)");
            if let Some(k) = &akid {
                rec = rec.user(k.clone());
            }
            out.push(rec);
        }
        for st in json_string_values(&text, "sessionToken") {
            if st.is_empty() {
                continue;
            }
            out.push(
                FoundSecret::new("aws-sts-credentials")
                    .secret(st)
                    .note("AWS temporary STS session token (CLI cache)"),
            );
        }
        out
    }
}

/// Strip a single pair of matching surrounding quotes (single or double) from `v`.
fn strip_quotes(v: &str) -> &str {
    let v = v.trim();
    if v.len() >= 2 {
        let b = v.as_bytes();
        if (b[0] == b'"' && b[b.len() - 1] == b'"') || (b[0] == b'\'' && b[b.len() - 1] == b'\'') {
            return &v[1..v.len() - 1];
        }
    }
    v
}

/// Scan for every `"key"` : `"value"` string field in loose JSON, tolerating whitespace around
/// the colon. Returns the raw (unescaped) value text for each occurrence. Case-insensitive key.
fn json_string_values(text: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let needle = format!("\"{}\"", key.to_ascii_lowercase());
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(rel) = lower[from..].find(&needle) {
        let mut i = from + rel + needle.len();
        // Skip whitespace, the colon, then whitespace before the opening quote.
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            from = from + rel + needle.len();
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'"' {
            from = i;
            continue;
        }
        i += 1;
        let start = i;
        // Read to the closing quote, honoring backslash escapes.
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 2,
                b'"' => break,
                _ => i += 1,
            }
        }
        if i <= bytes.len() {
            let end = i.min(bytes.len());
            out.push(text[start..end].to_string());
        }
        from = (i + 1).min(bytes.len());
    }
    out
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
    fn aws_sso_cache_access_token() {
        let body = r#"{"startUrl":"https://corp.awsapps.com/start","region":"us-east-1",
          "accessToken":"aoa-FAKEssoAccessTokenAAA","expiresAt":"2026-12-10T00:00:00Z",
          "clientId":"abc","clientSecret":"FAKEclientSecretBBB"}"#;
        let found = parse(&AwsSsoCacheParser, "7f3b.json", body);
        assert!(found.iter().any(|f| f.kind == "aws-sso-token"
            && f.secret.as_deref() == Some("aoa-FAKEssoAccessTokenAAA")
            && f.decrypted
            && f.note.as_deref().unwrap().contains("corp.awsapps.com")));
        assert!(found.iter().any(|f| f.kind == "aws-sso-client-secret"
            && f.secret.as_deref() == Some("FAKEclientSecretBBB")));
    }

    #[test]
    fn aws_cli_cache_sts_credentials() {
        let body = r#"{"Credentials":{"AccessKeyId":"ASIAFAKE","SecretAccessKey":"FAKEstsSecretCCC",
          "SessionToken":"FAKEsessionTokenDDD","Expiration":"2026-12-10T00:00:00Z"}}"#;
        let found = parse(&AwsSsoCacheParser, "a1b2.json", body);
        assert!(found.iter().any(|f| f.kind == "aws-sts-credentials"
            && f.secret.as_deref() == Some("FAKEstsSecretCCC")
            && f.username.as_deref() == Some("ASIAFAKE")));
        assert!(found
            .iter()
            .any(|f| f.secret.as_deref() == Some("FAKEsessionTokenDDD")));
    }

    #[test]
    fn aws_sso_cache_dispatched_by_path_not_name() {
        use crate::Registry;
        let reg = Registry::with_defaults();
        let body = r#"{"startUrl":"https://x.awsapps.com/start","accessToken":"aoa-TOKEN"}"#;
        // A sha-named json whose *path* is under .aws/sso/cache must be wanted and parsed.
        let under = "\\\\FS01\\Users$\\alice\\.aws\\sso\\cache\\9b2c.json";
        assert!(reg.wants_path("9b2c.json", under), "path trigger must fire");
        let ctx = FileCtx {
            name: "9b2c.json",
            path: under,
            bytes: body.as_bytes(),
        };
        assert!(reg
            .parse_file(&ctx)
            .iter()
            .any(|f| f.kind == "aws-sso-token"));
        // The same file name elsewhere (not under the cache dir) must NOT be wanted.
        assert!(
            !reg.wants_path("9b2c.json", "\\\\FS01\\Public\\9b2c.json"),
            "a random json outside the cache dir must not match"
        );
    }

    #[test]
    fn aws_credentials_sections() {
        let body = "\
[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
aws_session_token = FwoGZXIvYXdzE

[empty]
region = us-east-1
";
        let found = parse(&AwsCredentialsParser, "credentials", body);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "aws-credentials");
        assert_eq!(found[0].username.as_deref(), Some("AKIAIOSFODNN7EXAMPLE"));
        assert_eq!(
            found[0].secret.as_deref(),
            Some("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
        );
        assert_eq!(
            found[0].note.as_deref(),
            Some("profile default (+ session token)")
        );
        assert!(found[0].decrypted);

        // s3cmd style keys.
        let s3 = "[default]\naccess_key = AKIA123\nsecret_key = topsecret\n";
        let f2 = parse(&AwsCredentialsParser, ".s3cfg", s3);
        assert_eq!(f2.len(), 1);
        assert_eq!(f2[0].secret.as_deref(), Some("topsecret"));
    }

    #[test]
    fn dotenv_only_credential_keys() {
        let body = "\
# comment
HOST=db.internal
DB_PASSWORD=\"hunter2\"
API_KEY='abc123'
export JWT_TOKEN=eyJhbGc
PLAIN=nothing
";
        let found = parse(&DotenvParser, ".env", body);
        assert_eq!(found.len(), 3);
        assert!(found
            .iter()
            .any(|f| f.username.as_deref() == Some("DB_PASSWORD")
                && f.secret.as_deref() == Some("hunter2")));
        assert!(found
            .iter()
            .any(|f| f.username.as_deref() == Some("API_KEY")
                && f.secret.as_deref() == Some("abc123")));
        assert!(found
            .iter()
            .any(|f| f.username.as_deref() == Some("JWT_TOKEN")
                && f.secret.as_deref() == Some("eyJhbGc")));
        assert!(found.iter().all(|f| f.kind == "dotenv"));
    }

    #[test]
    fn kubeconfig_token_password_and_key() {
        let body = "\
users:
- name: admin
  user:
    token: abcdef.0123456789
    password: s3cr3t
    client-key-data: LS0tLS1CRUdJTkt
";
        let found = parse(&KubeconfigParser, "kubeconfig", body);
        assert_eq!(found.len(), 3);
        let token = found
            .iter()
            .find(|f| f.note.as_deref() == Some("token"))
            .unwrap();
        assert_eq!(token.secret.as_deref(), Some("abcdef.0123456789"));
        assert!(token.decrypted);
        let key = found
            .iter()
            .find(|f| f.note.as_deref() == Some("client-key-data (base64 DER)"))
            .unwrap();
        assert_eq!(key.secret.as_deref(), Some("LS0tLS1CRUdJTkt"));
        assert!(!key.decrypted);
    }

    #[test]
    fn docker_config_auth_and_password() {
        let body = r#"{
            "auths": {
                "registry.example.com": {
                    "auth": "dXNlcjpwYXNz",
                    "password" : "plaintextpw"
                }
            }
        }"#;
        let found = parse(&DockerConfigParser, "config.json", body);
        let auth = found.iter().find(|f| f.kind == "docker-auth").unwrap();
        // "dXNlcjpwYXNz" = base64("user:pass") — now split into user + plaintext secret.
        assert_eq!(auth.username.as_deref(), Some("user"));
        assert_eq!(auth.secret.as_deref(), Some("pass"));
        assert!(auth.decrypted);
        let pw = found.iter().find(|f| f.kind == "docker-password").unwrap();
        assert_eq!(pw.secret.as_deref(), Some("plaintextpw"));
        assert!(pw.decrypted);
    }

    #[test]
    fn sftp_config_json_password() {
        let body =
            r#"{ "host": "sftp.example.com", "user": "deploy", "password": "p@ss", "port": 22 }"#;
        let found = parse(&SftpConfigParser, "sftp-config.json", body);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "sublime-sftp");
        assert_eq!(found[0].username.as_deref(), Some("deploy"));
        assert_eq!(found[0].secret.as_deref(), Some("p@ss"));
        assert_eq!(found[0].note.as_deref(), Some("sftp.example.com"));
    }

    #[test]
    fn azure_tokens_with_user() {
        let body = r#"[
            {
                "tokenType": "Bearer",
                "accessToken": "eyJ0eXAiOiJKV1Qi",
                "refreshToken": "0.AReFRESH",
                "userId": "alice@contoso.com"
            }
        ]"#;
        let found = parse(&AzureTokensParser, "accessTokens.json", body);
        assert_eq!(found.len(), 2);
        assert!(found.iter().all(|f| f.kind == "azure-token"));
        assert!(found
            .iter()
            .all(|f| f.username.as_deref() == Some("alice@contoso.com")));
        assert!(found
            .iter()
            .any(|f| f.note.as_deref() == Some("accessToken")
                && f.secret.as_deref() == Some("eyJ0eXAiOiJKV1Qi")));
        assert!(found
            .iter()
            .any(|f| f.note.as_deref() == Some("refreshToken")
                && f.secret.as_deref() == Some("0.AReFRESH")));
    }

    #[test]
    fn rclone_conf_reveals_obscured_and_tokens() {
        let body = "\
[myremote]
type = sftp
host = sftp.example.com
user = deploy
pass = YWFhYWFhYWFhYWFhYWFhYXMaGgIlEQ

[mydrive]
type = drive
client_id = x.apps.googleusercontent.com
client_secret = GOCSPX-topsecret
token = {\"access_token\":\"ya29.ACCESS\",\"refresh_token\":\"1//0gREFRESH\",\"token_type\":\"Bearer\"}
";
        let found = parse(&RcloneConfParser, "rclone.conf", body);
        // The obscured `pass` is revealed to its plaintext ("potato", rclone's own test vector),
        // tagged with the remote's section name.
        let pass = found
            .iter()
            .find(|f| f.note.as_deref() == Some("myremote pass"))
            .expect("pass record");
        assert_eq!(pass.secret.as_deref(), Some("potato"));
        assert_eq!(pass.username.as_deref(), Some("myremote"));
        assert!(pass.decrypted);
        // client_secret is plaintext.
        assert!(found
            .iter()
            .any(|f| f.secret.as_deref() == Some("GOCSPX-topsecret")
                && f.note.as_deref() == Some("mydrive client_secret")));
        // OAuth access/refresh tokens are pulled out of the `token = {...}` blob.
        assert!(found
            .iter()
            .any(|f| f.secret.as_deref() == Some("ya29.ACCESS")
                && f.note.as_deref() == Some("mydrive oauth access_token")));
        assert!(found
            .iter()
            .any(|f| f.secret.as_deref() == Some("1//0gREFRESH")
                && f.note.as_deref() == Some("mydrive oauth refresh_token")));
    }

    #[test]
    fn rclone_conf_falls_back_when_not_obscured() {
        // A `pass` that isn't a valid obscured blob (`@` is outside the base64url alphabet, so
        // reveal fails) is surfaced encoded, not dropped.
        let body = "[r]\npass = @@@not-base64@@@\n";
        let found = parse(&RcloneConfParser, "rclone.conf", body);
        assert_eq!(found.len(), 1);
        assert!(!found[0].decrypted);
        assert_eq!(found[0].note.as_deref(), Some("r pass (obscured)"));
    }

    #[test]
    fn boto_pairs_secret_with_access_id() {
        let body = "\
[Credentials]
gs_access_key_id = GOOG123
gs_secret_access_key = topsecretgs
gs_oauth2_refresh_token = 1//refresh
aws_access_key_id = AKIA1
aws_secret_access_key = awssecret
";
        let f = parse(&BotoParser, ".boto", body);
        assert!(f.iter().all(|x| x.kind == "boto"));
        assert!(f.iter().any(|x| x.secret.as_deref() == Some("topsecretgs")
            && x.username.as_deref() == Some("GOOG123")));
        assert!(f
            .iter()
            .any(|x| x.secret.as_deref() == Some("awssecret")
                && x.username.as_deref() == Some("AKIA1")));
        assert!(f.iter().any(|x| x.secret.as_deref() == Some("1//refresh")
            && x.note.as_deref() == Some("gs_oauth2_refresh_token")));
    }

    #[test]
    fn wpa_supplicant_plaintext_and_derived_psk() {
        let body = "\
network={
    ssid=\"HomeNet\"
    psk=\"s3cr3twifi\"
}
network={
    ssid=\"Corp\"
    psk=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
}
";
        let f = parse(&WpaSupplicantParser, "wpa_supplicant.conf", body);
        let plain = f
            .iter()
            .find(|x| x.note.as_deref() == Some("ssid HomeNet"))
            .expect("home network psk");
        assert_eq!(plain.secret.as_deref(), Some("s3cr3twifi"));
        assert!(plain.decrypted);
        let derived = f
            .iter()
            .find(|x| x.note.as_deref() == Some("ssid Corp"))
            .expect("corp network psk");
        assert!(!derived.decrypted); // 64-hex derived key, not a passphrase
        assert_eq!(derived.secret.as_deref().map(|s| s.len()), Some(64));
    }

    #[test]
    fn gcloud_adc_and_service_account() {
        let adc = r#"{ "client_id": "x.apps.googleusercontent.com",
            "client_secret": "GOCSPX-abc123", "refresh_token": "1//0gRefresh",
            "type": "authorized_user" }"#;
        let f = parse(
            &GcloudCredentialsParser,
            "application_default_credentials.json",
            adc,
        );
        assert!(f
            .iter()
            .any(|s| s.kind == "gcloud-adc" && s.secret.as_deref() == Some("1//0gRefresh")));
        assert!(f
            .iter()
            .any(|s| s.kind == "gcloud-adc" && s.secret.as_deref() == Some("GOCSPX-abc123")));

        let sa = r#"{ "type": "service_account", "project_id": "p",
            "private_key": "-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----\n",
            "client_email": "svc@p.iam.gserviceaccount.com" }"#;
        let f2 = parse(&GcloudCredentialsParser, "my-service_account.json", sa);
        let key = f2
            .iter()
            .find(|s| s.kind == "gcp-service-account")
            .expect("service-account key");
        assert!(key.secret.as_deref().unwrap().contains("BEGIN PRIVATE KEY"));
        assert_eq!(
            key.username.as_deref(),
            Some("svc@p.iam.gserviceaccount.com")
        );
    }
}
