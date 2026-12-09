//! Built-in secret parsers. Each is pure (bytes → records); add new ones to [`all`].
//!
//! The pattern: implement [`SecretParser`], declare `triggers()`, extract in `parse()` using
//! [`crate::attr_values`] / substring scans and [`crate::crypto`] for known-key decryption.
//! This first batch covers the highest-signal formats; the remaining ~30 config formats follow
//! the same shape and can be added incrementally.

use crate::{attr_values, crypto, FileCtx, FoundSecret, SecretParser, Trigger};

mod apps;
mod cloud;
mod keys;
mod keystores;

/// Every built-in parser.
pub fn all() -> Vec<Box<dyn SecretParser>> {
    let mut v: Vec<Box<dyn SecretParser>> = vec![
        Box::new(GppParser),
        Box::new(WebConfigParser),
        Box::new(UnattendParser),
        Box::new(NetrcParser),
        Box::new(RdpParser),
        Box::new(PshHistoryParser),
        Box::new(KeepassParser),
        Box::new(SnmpParser),
        Box::new(ChromeLocalStateParser),
        Box::new(VaultTokenParser),
        Box::new(FirefoxLoginsParser),
        Box::new(TerraformCloudCredsParser),
        Box::new(MsalTokenCacheParser),
        Box::new(GhCliTokenParser),
    ];
    v.extend(keys::parsers());
    v.extend(cloud::parsers());
    v.extend(apps::parsers());
    v.extend(keystores::parsers());
    v
}

/// Group Policy Preferences XML with reversible `cpassword` (MS14-025).
struct GppParser;

impl SecretParser for GppParser {
    fn name(&self) -> &'static str {
        "gpp-cpassword"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("groups.xml"),
            Trigger::FileName("services.xml"),
            Trigger::FileName("scheduledtasks.xml"),
            Trigger::FileName("datasources.xml"),
            Trigger::FileName("printers.xml"),
            Trigger::FileName("drives.xml"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let cpasswords = attr_values(&text, "cpassword");
        if cpasswords.is_empty() {
            return Vec::new();
        }
        // Pair each cpassword with the first available account attribute (best-effort).
        let mut users = Vec::new();
        for a in ["userName", "accountName", "runAs", "username", "newName"] {
            users.extend(attr_values(&text, a));
        }
        let mut out = Vec::new();
        for (i, cp) in cpasswords.iter().enumerate() {
            if cp.trim().is_empty() {
                continue; // empty cpassword = policy sets no password
            }
            let user = users.get(i).or_else(|| users.first()).cloned();
            let mut rec = FoundSecret::new("gpp-cpassword").note(ctx.name.to_string());
            if let Some(u) = user {
                rec = rec.user(u);
            }
            match crypto::gpp_decrypt(cp) {
                Some(pw) => rec = rec.secret(pw),
                None => rec = rec.secret(cp.clone()).encrypted(),
            }
            out.push(rec);
        }
        out
    }
}

/// ASP.NET `web.config` / `app.config`: connection strings and credential app-settings.
struct WebConfigParser;

impl SecretParser for WebConfigParser {
    fn name(&self) -> &'static str {
        "web.config"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("web.config"),
            Trigger::FileName("app.config"),
            Trigger::Extension(".config"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();

        // <add name="X" connectionString="...Password=...;User ID=..." />
        for cs in attr_values(&text, "connectionString") {
            let lower = cs.to_ascii_lowercase();
            if lower.contains("password") || lower.contains("pwd") {
                out.push(
                    FoundSecret::new("connection-string")
                        .secret(cs)
                        .note(format!("{} connectionString", ctx.name)),
                );
            }
        }

        // <add key="..." value="..." /> where the key names a credential.
        let keys = attr_values(&text, "key");
        let values = attr_values(&text, "value");
        for (k, v) in keys.iter().zip(values.iter()) {
            let kl = k.to_ascii_lowercase();
            if (kl.contains("password") || kl.contains("pwd") || kl.contains("secret"))
                && !v.is_empty()
            {
                out.push(
                    FoundSecret::new("appsetting")
                        .user(k.clone())
                        .secret(v.clone())
                        .note(format!("{} appSetting", ctx.name)),
                );
            }
        }
        out
    }
}

/// Windows unattended-install answer files: plaintext local/admin passwords.
struct UnattendParser;

impl SecretParser for UnattendParser {
    fn name(&self) -> &'static str {
        "unattend"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("unattend.xml"),
            Trigger::FileName("autounattend.xml"),
            Trigger::FileName("sysprep.xml"),
            Trigger::FileName("sysprep.inf"),
            Trigger::FileName("unattended.xml"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        // Values live in <Password><Value>...</Value></Password> (optionally base64 if
        // PlainText=false); capture the <Value> contents.
        for val in element_values(&text, "Value") {
            if val.trim().is_empty() {
                continue;
            }
            // Heuristic: unattend passwords are often base64 of "<pw>Password". We surface the raw
            // value; the plaintext-vs-base64 call is left to review (mark encrypted if PlainText=false).
            let plain_text_false = text.to_ascii_lowercase().contains("<plaintext>false");
            let mut rec = FoundSecret::new("unattend-password")
                .secret(val.clone())
                .note(format!("{} <Value>", ctx.name));
            if plain_text_false {
                rec = rec.encrypted();
            }
            out.push(rec);
        }
        out
    }
}

/// Unix `.netrc`: machine/login/password lines.
struct NetrcParser;

impl SecretParser for NetrcParser {
    fn name(&self) -> &'static str {
        "netrc"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName(".netrc"), Trigger::FileName("_netrc")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut machine = None;
        let mut login = None;
        let mut out = Vec::new();
        let toks: Vec<&str> = text.split_whitespace().collect();
        let mut i = 0;
        while i + 1 < toks.len() {
            match toks[i] {
                "machine" => machine = Some(toks[i + 1].to_string()),
                "login" => login = Some(toks[i + 1].to_string()),
                "password" => {
                    let mut rec = FoundSecret::new("netrc").secret(toks[i + 1].to_string());
                    if let Some(l) = &login {
                        rec = rec.user(l.clone());
                    }
                    if let Some(m) = &machine {
                        rec = rec.note(format!("machine {m}"));
                    }
                    out.push(rec);
                }
                _ => {}
            }
            i += 2;
        }
        out
    }
}

/// `.rdp` files: saved RDP username and the DPAPI-sealed password blob (`password 51:b:`).
struct RdpParser;

impl SecretParser for RdpParser {
    fn name(&self) -> &'static str {
        "rdp"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::Extension(".rdp")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut user = None;
        let mut host = None;
        let mut pw_blob = None;
        for line in text.lines() {
            let l = line.trim();
            if let Some(v) = l.strip_prefix("username:s:") {
                user = Some(v.trim().to_string());
            } else if let Some(v) = l.strip_prefix("full address:s:") {
                host = Some(v.trim().to_string());
            } else if let Some(v) = l.strip_prefix("password 51:b:") {
                pw_blob = Some(v.trim().to_string());
            }
        }
        let mut out = Vec::new();
        if pw_blob.is_some() || user.is_some() {
            let mut rec = FoundSecret::new("rdp").note(format!(
                "{}{}",
                ctx.name,
                host.map(|h| format!(" -> {h}")).unwrap_or_default()
            ));
            if let Some(u) = user {
                rec = rec.user(u);
            }
            if let Some(b) = pw_blob {
                // 51:b is a DPAPI blob (user's context) — not plaintext.
                rec = rec.secret(b).encrypted();
            }
            out.push(rec);
        }
        out
    }
}

/// PowerShell console history: command lines that embed credentials.
struct PshHistoryParser;

impl SecretParser for PshHistoryParser {
    fn name(&self) -> &'static str {
        "powershell-history"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName("consolehost_history.txt")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        for line in text.lines() {
            let l = line.trim();
            let low = l.to_ascii_lowercase();
            let interesting = low.contains("password")
                || low.contains("-asplaintext")
                || low.contains("convertto-securestring")
                || low.contains("/user:")
                || low.contains("net use");
            if interesting && !l.is_empty() {
                out.push(
                    FoundSecret::new("powershell-history")
                        .secret(l.to_string())
                        .note(ctx.name.to_string()),
                );
            }
        }
        out
    }
}

/// KeePass databases: flagged for offline cracking (content is opaque, not parsed).
struct KeepassParser;

impl SecretParser for KeepassParser {
    fn name(&self) -> &'static str {
        "keepass-db"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::Extension(".kdbx"), Trigger::Extension(".kdb")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        vec![FoundSecret::new("keepass-db")
            .note(format!(
                "{} — KeePass database; crack master password offline",
                ctx.name
            ))
            .encrypted()]
    }
}

/// SNMP daemon config: community strings (ro/rw).
struct SnmpParser;

impl SecretParser for SnmpParser {
    fn name(&self) -> &'static str {
        "snmp-community"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("snmpd.conf"),
            Trigger::FileName("snmp.conf"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        for line in text.lines() {
            let l = line.trim();
            if l.starts_with('#') {
                continue;
            }
            let mut push = |kind: &str, community: &str| {
                if !community.is_empty() {
                    out.push(
                        FoundSecret::new("snmp-community")
                            .secret(community.to_string())
                            .note(format!("{} ({kind})", ctx.name)),
                    );
                }
            };
            if let Some(rest) = l.strip_prefix("rocommunity ") {
                push("ro", rest.split_whitespace().next().unwrap_or(""));
            } else if let Some(rest) = l.strip_prefix("rwcommunity ") {
                push("rw", rest.split_whitespace().next().unwrap_or(""));
            } else if let Some(rest) = l.strip_prefix("com2sec ") {
                // com2sec <name> <source> <community>
                let fields: Vec<&str> = rest.split_whitespace().collect();
                if let Some(c) = fields.get(2) {
                    push("com2sec", c);
                }
            }
        }
        out
    }
}

/// Extract the text content of every `<tag>...</tag>` (shallow, no nesting). ASCII-case tag match.
fn element_values(text: &str, tag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let open = format!("<{}>", tag.to_ascii_lowercase());
    let close = format!("</{}>", tag.to_ascii_lowercase());
    let lower = text.to_ascii_lowercase();
    let mut from = 0;
    while let Some(rel) = lower[from..].find(&open) {
        let start = from + rel + open.len();
        if let Some(endrel) = lower[start..].find(&close) {
            out.push(text[start..start + endrel].trim().to_string());
            from = start + endrel + close.len();
        } else {
            break;
        }
    }
    out
}

/// Extract the string value of a JSON key: finds `"<key>"`, then the first `"..."` after the
/// following colon. Good enough for config blobs whose values are quoted scalars (e.g. base64);
/// not a general JSON parser (no escaped-quote handling, which base64 values never need).
fn json_string_value(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let after = text.find(&needle)? + needle.len();
    let rest = &text[after..];
    let colon = rest.find(':')?;
    let rest = &rest[colon + 1..];
    let open = rest.find('"')?;
    let rest = &rest[open + 1..];
    let close = rest.find('"')?;
    Some(rest[..close].to_string())
}

/// Like [`json_string_value`] but collects *every* occurrence of the key's quoted scalar value, in
/// document order (for JSON holding a list of objects that each repeat the key). Same limitation:
/// no escaped-quote handling (the values it targets — base64 blobs, tokens — never contain `"`).
fn json_all_string_values(text: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\"");
    let mut out = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = text[from..].find(&needle) {
        let after = from + rel + needle.len();
        let rest = &text[after..];
        if let Some(colon) = rest.find(':') {
            let r2 = &rest[colon + 1..];
            if let Some(open) = r2.find('"') {
                let r3 = &r2[open + 1..];
                if let Some(close) = r3.find('"') {
                    out.push(r3[..close].to_string());
                    from = after + colon + 1 + open + 1 + close + 1;
                    continue;
                }
            }
        }
        from = after;
    }
    out
}

/// Chromium "Local State" (`Local State`, no extension — Chrome/Edge/Brave): `os_crypt.encrypted_key`
/// is the browser's master key for saved passwords and cookies, stored as base64 of the ASCII tag
/// `DPAPI` followed by a DPAPI blob. Reported as the inner blob (hex, encrypted) so offline DPAPI
/// decryption — or the scan's DPAPI resolver — can unseal it to the AES-256-GCM key.
struct ChromeLocalStateParser;

impl SecretParser for ChromeLocalStateParser {
    fn name(&self) -> &'static str {
        "chrome-master-key"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName("Local State")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let Some(b64) = json_string_value(&text, "encrypted_key") else {
            return Vec::new();
        };
        let Some(raw) = crypto::b64_decode_bytes(&b64) else {
            return Vec::new();
        };
        // Chromium prefixes the DPAPI blob with the ASCII tag "DPAPI".
        let blob = raw
            .strip_prefix(b"DPAPI".as_slice())
            .unwrap_or(raw.as_slice());
        if blob.is_empty() {
            return Vec::new();
        }
        let hex: String = blob.iter().map(|b| format!("{b:02x}")).collect();
        vec![FoundSecret::new("chrome-master-key")
            .secret(hex)
            .note(format!(
                "{} os_crypt.encrypted_key (DPAPI-sealed browser AES key)",
                ctx.name
            ))
            .encrypted()]
    }
}

/// HashiCorp Vault CLI token cache (`.vault-token`, usually `~/.vault-token`): the whole file is a
/// bare Vault token (`hvs.…`, `s.…`, or a UUID). High-value — a live token to a secrets manager.
struct VaultTokenParser;

impl SecretParser for VaultTokenParser {
    fn name(&self) -> &'static str {
        "hashicorp-vault-token"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName(".vault-token")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let token = text.trim();
        // A token cache holds exactly one whitespace-free token; anything else isn't one.
        if token.is_empty() || token.contains(char::is_whitespace) {
            return Vec::new();
        }
        vec![FoundSecret::new("hashicorp-vault-token")
            .secret(token.to_string())
            .note("Vault CLI token (.vault-token)")]
    }
}

/// Firefox / Thunderbird saved logins (`logins.json`): each entry's `encryptedUsername` and
/// `encryptedPassword` are base64 of NSS ciphertext (3DES-CBC / AES) under the profile's `key4.db`
/// master key (optionally guarded by a master password). Reported `encrypted`, paired with the
/// site, so the operator knows to grab `key4.db` and crack/decrypt offline.
struct FirefoxLoginsParser;

impl SecretParser for FirefoxLoginsParser {
    fn name(&self) -> &'static str {
        "firefox-login"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName("logins.json")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let hosts = json_all_string_values(&text, "hostname");
        let users = json_all_string_values(&text, "encryptedUsername");
        let passes = json_all_string_values(&text, "encryptedPassword");
        let mut out = Vec::new();
        for (i, pw) in passes.iter().enumerate() {
            if pw.is_empty() {
                continue;
            }
            let host = hosts.get(i).map(|h| format!(" @ {h}")).unwrap_or_default();
            let mut rec = FoundSecret::new("firefox-login")
                .secret(pw.clone())
                .encrypted()
                .note(format!(
                    "{}{host} — Firefox/NSS; needs key4.db (+ master password)",
                    ctx.name
                ));
            if let Some(u) = users.get(i) {
                rec = rec.user(u.clone());
            }
            out.push(rec);
        }
        out
    }
}

/// Terraform / OpenTofu CLI credentials (`credentials.tfrc.json`, usually under `~/.terraform.d/`):
/// a plaintext API token per host — `{"credentials":{"app.terraform.io":{"token":"…"}}}`. A live
/// Terraform Cloud / Enterprise token, stored in the clear.
struct TerraformCloudCredsParser;

impl SecretParser for TerraformCloudCredsParser {
    fn name(&self) -> &'static str {
        "terraform-cloud-token"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName("credentials.tfrc.json")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        json_all_string_values(&text, "token")
            .into_iter()
            .filter(|t| !t.is_empty())
            .map(|t| {
                FoundSecret::new("terraform-cloud-token")
                    .secret(t)
                    .note(format!(
                        "{} (Terraform Cloud/Enterprise API token)",
                        ctx.name
                    ))
            })
            .collect()
    }
}

/// MSAL token cache (`msal_token_cache.json` — Azure CLI's `az`, Azure PowerShell, and other MSAL
/// apps): AccessToken / RefreshToken / IdToken records each hold the live bearer token in a
/// `"secret"` field. The refresh token is the prize — a long-lived credential to mint Azure AD
/// access tokens. Reported plaintext (the tokens are usable as-is), paired with the account where
/// one is present. `credential_type` labels each token when the counts line up 1:1.
struct MsalTokenCacheParser;

impl SecretParser for MsalTokenCacheParser {
    fn name(&self) -> &'static str {
        "msal-token"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName("msal_token_cache.json")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let secrets = json_all_string_values(&text, "secret");
        if secrets.is_empty() {
            return Vec::new();
        }
        let kinds = json_all_string_values(&text, "credential_type");
        let labelled = kinds.len() == secrets.len();
        let account = json_all_string_values(&text, "username")
            .into_iter()
            .find(|u| !u.is_empty());
        secrets
            .into_iter()
            .enumerate()
            .filter(|(_, s)| !s.is_empty())
            .map(|(i, s)| {
                let kind = if labelled { kinds[i].as_str() } else { "token" };
                let mut rec = FoundSecret::new("msal-token").secret(s).note(format!(
                    "{} — MSAL {kind} (Azure AD bearer token)",
                    ctx.name
                ));
                if let Some(u) = &account {
                    rec = rec.user(u.clone());
                }
                rec
            })
            .collect()
    }
}

/// GitHub CLI config (`hosts.yml` — `~/.config/gh/hosts.yml` or `%APPDATA%\GitHub CLI\hosts.yml`):
/// stores the OAuth token per host as `oauth_token: gho_…` (also `ghu_`/`ghs_`/`ghp_`). A live token
/// to the user's GitHub — repo, org and often workflow access. Plaintext. Yields nothing for an
/// unrelated `hosts.yml` (only lines with an `oauth_token` are emitted).
struct GhCliTokenParser;

impl SecretParser for GhCliTokenParser {
    fn name(&self) -> &'static str {
        "github-cli-token"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName("hosts.yml")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        // Track the most recent `user:` so a token is attributed to the account above it.
        let mut user: Option<String> = None;
        let mut out = Vec::new();
        for line in text.lines() {
            let l = line.trim();
            if let Some(v) = l.strip_prefix("user:") {
                let v = v.trim();
                if !v.is_empty() {
                    user = Some(v.to_string());
                }
            } else if let Some(v) = l.strip_prefix("oauth_token:") {
                let tok = v.trim();
                if tok.is_empty() {
                    continue;
                }
                let mut rec = FoundSecret::new("github-cli-token")
                    .secret(tok.to_string())
                    .note(format!("{} — GitHub CLI OAuth token", ctx.name));
                if let Some(u) = &user {
                    rec = rec.user(u.clone());
                }
                out.push(rec);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Registry;

    fn run(name: &str, body: &str) -> Vec<FoundSecret> {
        let ctx = FileCtx {
            name,
            path: name,
            bytes: body.as_bytes(),
        };
        Registry::with_defaults().parse_file(&ctx)
    }

    #[test]
    fn firefox_logins_flagged_encrypted_with_site() {
        let json = r#"{"nextId":3,"logins":[
          {"id":1,"hostname":"https://portal.corp","encryptedUsername":"BASE64USER==","encryptedPassword":"BASE64PASS=="},
          {"id":2,"hostname":"https://mail.corp","encryptedUsername":"U2==","encryptedPassword":"P2=="}
        ]}"#;
        let found = run("logins.json", json);
        assert_eq!(found.len(), 2);
        assert!(found
            .iter()
            .all(|f| f.kind == "firefox-login" && !f.decrypted));
        assert_eq!(found[0].username.as_deref(), Some("BASE64USER=="));
        assert_eq!(found[0].secret.as_deref(), Some("BASE64PASS=="));
        assert!(found[0].note.as_deref().unwrap().contains("portal.corp"));
    }

    #[test]
    fn terraform_cloud_token_plaintext() {
        let json = r#"{"credentials":{"app.terraform.io":{"token":"xxxx.atlasv1.ZZZZ"}}}"#;
        let found = run("credentials.tfrc.json", json);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "terraform-cloud-token");
        assert_eq!(found[0].secret.as_deref(), Some("xxxx.atlasv1.ZZZZ"));
        assert!(found[0].decrypted, "a .tfrc token is plaintext");
    }

    #[test]
    fn msal_token_cache_extracts_labelled_tokens() {
        let json = r#"{
          "AccessToken": {"k1": {"credential_type":"AccessToken","secret":"eyJ0.access.AAA","username":"alice@corp.com","home_account_id":"x"}},
          "RefreshToken": {"k2": {"credential_type":"RefreshToken","secret":"0.ARoA.refresh.BBB","username":"alice@corp.com"}}
        }"#;
        let found = run("msal_token_cache.json", json);
        assert_eq!(found.len(), 2);
        assert!(found.iter().all(|f| f.kind == "msal-token" && f.decrypted));
        assert!(found
            .iter()
            .any(|f| f.secret.as_deref() == Some("0.ARoA.refresh.BBB")
                && f.note.as_deref().unwrap().contains("RefreshToken")));
        assert_eq!(found[0].username.as_deref(), Some("alice@corp.com"));
    }

    #[test]
    fn gh_cli_token_from_hosts_yml_with_user() {
        let yml = "github.com:\n    user: monalisa\n    oauth_token: gho_16CharsOfToken\n    git_protocol: https\n";
        let found = run("hosts.yml", yml);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "github-cli-token");
        assert_eq!(found[0].secret.as_deref(), Some("gho_16CharsOfToken"));
        assert_eq!(found[0].username.as_deref(), Some("monalisa"));
        assert!(found[0].decrypted);
    }

    #[test]
    fn unrelated_hosts_yml_yields_nothing() {
        // A hosts.yml without an oauth_token (e.g. an Ansible inventory) must not emit a secret.
        let yml = "webservers:\n  hosts:\n    web1.corp:\n      ansible_user: deploy\n";
        assert!(run("hosts.yml", yml).is_empty());
    }

    #[test]
    fn gpp_decrypts_cpassword() {
        let xml = r#"<Groups><User name="x"><Properties userName="CORP\svc"
            cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw"/></User></Groups>"#;
        let found = run("groups.xml", xml);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].username.as_deref(), Some("CORP\\svc"));
        assert_eq!(found[0].secret.as_deref(), Some("Local*P4ssword!"));
        assert!(found[0].decrypted);
    }

    #[test]
    fn gpp_skips_empty_cpassword() {
        let xml = r#"<Groups><User cpassword=""/></Groups>"#;
        assert!(run("groups.xml", xml).is_empty());
    }

    #[test]
    fn webconfig_connstr_and_appsetting() {
        let xml = r#"<configuration>
            <connectionStrings>
              <add name="db" connectionString="Server=s;User ID=sa;Password=P@ss1;"/>
            </connectionStrings>
            <appSettings><add key="ApiPassword" value="hunter2"/></appSettings>
            </configuration>"#;
        let found = run("web.config", xml);
        assert!(found.iter().any(
            |f| f.kind == "connection-string" && f.secret.as_deref().unwrap().contains("P@ss1")
        ));
        assert!(found
            .iter()
            .any(|f| f.kind == "appsetting" && f.secret.as_deref() == Some("hunter2")));
    }

    #[test]
    fn netrc_parsed() {
        let found = run(
            ".netrc",
            "machine ftp.example.com login bob password s3cr3t\n",
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].username.as_deref(), Some("bob"));
        assert_eq!(found[0].secret.as_deref(), Some("s3cr3t"));
    }

    #[test]
    fn unattend_value() {
        let xml = r#"<AutoLogon><Password><Value>SuperSecret</Value><PlainText>true</PlainText></Password></AutoLogon>"#;
        let found = run("unattend.xml", xml);
        assert!(found
            .iter()
            .any(|f| f.secret.as_deref() == Some("SuperSecret") && f.decrypted));
    }

    #[test]
    fn chrome_local_state_extracts_dpapi_master_key() {
        use base64::Engine;
        // Chromium stores base64("DPAPI" + <DPAPI blob>); here a stand-in blob body.
        let raw = [b"DPAPI".as_slice(), &[0xDE, 0xAD, 0xBE, 0xEF]].concat();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
        let json =
            format!("{{\"os_crypt\":{{\"audit_enabled\":true,\"encrypted_key\":\"{b64}\"}}}}");
        let found = run("Local State", &json);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "chrome-master-key");
        assert!(!found[0].decrypted);
        // Inner blob stored as hex (the "DPAPI" tag stripped).
        assert_eq!(found[0].secret.as_deref(), Some("deadbeef"));
    }

    #[test]
    fn chrome_local_state_without_key_is_empty() {
        assert!(run("Local State", "{\"os_crypt\":{}}").is_empty());
    }

    #[test]
    fn vault_token_extracted() {
        let found = run(".vault-token", "hvs.CAESIJ1a2b3c4d5e6f7g8h9i0\n");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "hashicorp-vault-token");
        assert_eq!(
            found[0].secret.as_deref(),
            Some("hvs.CAESIJ1a2b3c4d5e6f7g8h9i0")
        );
        assert!(found[0].decrypted);
        // A non-token blob in the file (whitespace) is rejected.
        assert!(run(".vault-token", "this is not a token").is_empty());
    }

    #[test]
    fn rdp_blob_marked_encrypted() {
        let rdp = "full address:s:dc01.corp.local\r\nusername:s:CORP\\admin\r\npassword 51:b:01000000AABB\r\n";
        let found = run("session.rdp", rdp);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].username.as_deref(), Some("CORP\\admin"));
        assert_eq!(found[0].secret.as_deref(), Some("01000000AABB"));
        assert!(!found[0].decrypted);
        assert!(found[0]
            .note
            .as_deref()
            .unwrap()
            .contains("dc01.corp.local"));
    }

    #[test]
    fn psh_history_hits_credential_lines() {
        let hist = "Get-Process\nnet use \\\\srv\\c$ /user:CORP\\adm P@ss\nls\n";
        let found = run("ConsoleHost_history.txt", hist);
        assert_eq!(found.len(), 1);
        assert!(found[0].secret.as_deref().unwrap().contains("/user:"));
    }

    #[test]
    fn keepass_flagged() {
        let found = run("secrets.kdbx", "binary kdbx content");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "keepass-db");
        assert!(!found[0].decrypted);
    }

    #[test]
    fn snmp_communities() {
        let conf = "# comment\nrocommunity public 10.0.0.0/8\nrwcommunity s3cr3t\n";
        let found = run("snmpd.conf", conf);
        assert!(found.iter().any(|f| f.secret.as_deref() == Some("public")));
        assert!(found.iter().any(|f| f.secret.as_deref() == Some("s3cr3t")));
    }
}
