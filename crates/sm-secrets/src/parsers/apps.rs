//! Database and application config credential parsers (my.cnf, .pgpass, wp-config.php,
//! tomcat-users.xml, Jenkins credentials.xml, FileZilla site manager).
//!
//! Same shape as the core batch in [`crate::parsers`]: each type implements [`SecretParser`],
//! declares `triggers()`, and extracts in `parse()` using [`attr_values`] / small scans. All
//! parsers are robust to missing fields (they return an empty `Vec` rather than panic).

use crate::{attr_values, FileCtx, FoundSecret, SecretParser, Trigger};

/// Every parser in this module.
pub fn parsers() -> Vec<Box<dyn SecretParser>> {
    vec![
        Box::new(MyCnfParser),
        Box::new(PgpassParser),
        Box::new(WpConfigParser),
        Box::new(TomcatUsersParser),
        Box::new(JenkinsCredentialsParser),
        Box::new(FileZillaParser),
        Box::new(WinScpParser),
        Box::new(VncParser),
        Box::new(HtpasswdParser),
        Box::new(MavenSettingsParser),
        Box::new(PropertiesParser),
        Box::new(TerraformVarsParser),
        Box::new(RedisConfParser),
        Box::new(AnsibleParser),
        Box::new(TomcatConfigParser),
        Box::new(CiscoConfigParser),
        Box::new(AppSettingsParser),
        Box::new(NuGetConfigParser),
        Box::new(DockerComposeParser),
        Box::new(EtcShadowParser),
        Box::new(OpenVpnParser),
        Box::new(JavaJdbcParser),
        Box::new(TerraformStateParser),
        Box::new(PsCredentialParser),
    ]
}

/// PowerShell `Export-Clixml` of a `PSCredential` (`*.clixml`): the username in `<S N="UserName">`
/// and the DPAPI-protected SecureString password in `<SS N="Password">` (hex). The password is
/// user/machine-bound DPAPI ciphertext (reported encrypted, hex preserved for offline cracking).
struct PsCredentialParser;

impl SecretParser for PsCredentialParser {
    fn name(&self) -> &'static str {
        "ps-credential"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::Extension(".clixml"),
            Trigger::NameContains("credential"),
            Trigger::NameContains("pscred"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        // Only a serialized credential/secure-string, not arbitrary CLIXML.
        if !text.contains("PSCredential") && !text.contains("SecureString") {
            return Vec::new();
        }
        let field = |nattr: &str| -> Option<String> {
            let needle = format!("N=\"{nattr}\">");
            let start = text.find(&needle)? + needle.len();
            let rest = &text[start..];
            let end = rest.find('<')?;
            let v = rest[..end].trim();
            if v.is_empty() {
                None
            } else {
                Some(v.to_string())
            }
        };
        let user = field("UserName");
        let pw = field("Password");
        let mut out = Vec::new();
        if let Some(blob) = pw {
            let mut rec = FoundSecret::new("ps-credential")
                .secret(blob)
                .note("DPAPI-protected PSCredential SecureString")
                .encrypted();
            if let Some(u) = user {
                rec = rec.user(u);
            }
            out.push(rec);
        }
        out
    }
}

/// Terraform state (`*.tfstate`, `terraform.tfstate`): resource attributes frequently hold
/// plaintext secrets (DB passwords, cloud keys, tokens). Scans the JSON for credential-named
/// string keys, de-duplicating repeated (key, value) pairs so one secret isn't reported many
/// times across the state's resource graph.
struct TerraformStateParser;

impl SecretParser for TerraformStateParser {
    fn name(&self) -> &'static str {
        "terraform-state"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::Extension(".tfstate"),
            Trigger::FileName("terraform.tfstate"),
            Trigger::NameContains("tfstate"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (k, v) in json_pairs(&text) {
            if v.is_empty() || !is_cred_key(&k) {
                continue;
            }
            // Skip interpolation references and empty sentinels.
            if v.starts_with("${") {
                continue;
            }
            if seen.insert((k.clone(), v.clone())) {
                out.push(FoundSecret::new("terraform-state").secret(v).note(k));
            }
        }
        out
    }
}

/// OpenVPN `.ovpn` profile: inline `<auth-user-pass>\n<user>\n<password>\n</auth-user-pass>`
/// credentials embedded in the profile.
struct OpenVpnParser;

impl SecretParser for OpenVpnParser {
    fn name(&self) -> &'static str {
        "openvpn"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::Extension(".ovpn")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        const OPEN: &str = "<auth-user-pass>";
        const CLOSE: &str = "</auth-user-pass>";
        if let (Some(s), Some(e)) = (text.find(OPEN), text.find(CLOSE)) {
            if e > s {
                let inner = &text[s + OPEN.len()..e];
                let lines: Vec<&str> = inner
                    .lines()
                    .map(|l| l.trim())
                    .filter(|l| !l.is_empty())
                    .collect();
                if lines.len() >= 2 {
                    out.push(
                        FoundSecret::new("openvpn")
                            .user(lines[0].to_string())
                            .secret(lines[1].to_string())
                            .note("inline auth-user-pass"),
                    );
                }
            }
        }
        out
    }
}

/// Java JDBC config — JPA `persistence.xml`, `hibernate.cfg.xml`, and `hibernate.properties`:
/// `<property name="...password..." value="..."/>` (or element-text value) and the line form
/// `...connection.password = ...`. The matching `...user...` property is attached as the account.
struct JavaJdbcParser;

impl SecretParser for JavaJdbcParser {
    fn name(&self) -> &'static str {
        "java-jdbc"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("persistence.xml"),
            Trigger::FileName("hibernate.cfg.xml"),
            Trigger::FileName("hibernate.properties"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();

        // Each `<property .../>` is examined in isolation (split on `<`) so attributes never pair
        // across elements (persistence.xml's `<persistence-unit name=...>` has no value sibling).
        let prop_value = |frag: &str| -> Option<String> {
            attr_values(frag, "value").into_iter().next().or_else(|| {
                // element-text form: `property name="..">VALUE`
                let rest = frag.split_once('>').map(|(_, r)| r.trim().to_string())?;
                if rest.is_empty() || rest.starts_with('/') || rest.starts_with('<') {
                    None
                } else {
                    Some(rest)
                }
            })
        };
        let mut user = None;
        for frag in text.split('<') {
            let f = frag.trim_start();
            if !f.to_ascii_lowercase().starts_with("property") {
                continue;
            }
            let Some(name) = attr_values(f, "name").into_iter().next() else {
                continue;
            };
            let nl = name.to_ascii_lowercase();
            if nl.contains("user") && !nl.contains("password") {
                if let Some(v) = prop_value(f).filter(|v| !v.is_empty()) {
                    user = Some(v);
                }
            }
        }
        for frag in text.split('<') {
            let f = frag.trim_start();
            if !f.to_ascii_lowercase().starts_with("property") {
                continue;
            }
            let Some(name) = attr_values(f, "name").into_iter().next() else {
                continue;
            };
            if !name.to_ascii_lowercase().contains("password") {
                continue;
            }
            if let Some(v) = prop_value(f).filter(|v| !v.is_empty()) {
                let mut rec = FoundSecret::new("java-jdbc").secret(v).note(name);
                if let Some(u) = &user {
                    rec = rec.user(u.clone());
                }
                out.push(rec);
            }
        }

        // Line form (hibernate.properties): `key = value` where the key names a password.
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('<') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            if key.trim().to_ascii_lowercase().contains("password") && !value.is_empty() {
                let mut rec = FoundSecret::new("java-jdbc")
                    .secret(value.to_string())
                    .note(key.trim().to_string());
                if let Some(u) = &user {
                    rec = rec.user(u.clone());
                }
                out.push(rec);
            }
        }
        out
    }
}

/// Cisco IOS / IOS-XE config (`running-config`, `startup-config`, `*.cfg`): reversible **Type 7**
/// passwords are decrypted in place (via [`crate::crypto::cisco_type7`]); Type 0 / no-type
/// passwords are plaintext; Type 5/8/9 (`$1$` / `$8$` / `$9$`) are one-way and marked encrypted.
/// `username ... password 7 <hex>` attaches the account name.
struct CiscoConfigParser;

impl SecretParser for CiscoConfigParser {
    fn name(&self) -> &'static str {
        "cisco-config"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("running-config"),
            Trigger::FileName("startup-config"),
            Trigger::Extension(".cfg"),
            Trigger::NameContains("ios-config"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('!') {
                continue;
            }
            let t: Vec<&str> = line.split_whitespace().collect();
            // `username <name> ... password|secret ...`
            let user = if t.first() == Some(&"username") {
                t.get(1).copied()
            } else {
                None
            };

            for i in 0..t.len() {
                if t[i] != "password" && t[i] != "secret" {
                    continue;
                }
                let kw = t[i];
                match (t.get(i + 1).copied(), t.get(i + 2).copied()) {
                    (Some("7"), Some(hex)) => {
                        if let Some(pt) = crate::crypto::cisco_type7(hex) {
                            out.push(mk("cisco-type7", user, pt, format!("{kw} 7")));
                        }
                    }
                    (Some("0"), Some(v)) => {
                        out.push(mk("cisco-config", user, v.to_string(), format!("{kw} 0")));
                    }
                    (Some(ty @ ("5" | "8" | "9")), Some(v)) => {
                        let mut rec = mk("cisco-secret", user, v.to_string(), format!("{kw} {ty}"));
                        rec = rec.encrypted();
                        out.push(rec);
                    }
                    // `password <plaintext...>` with no type digit.
                    (Some(first), _) if !matches!(first, "5" | "7" | "8" | "9") => {
                        let v = t[i + 1..].join(" ");
                        if !v.is_empty() {
                            out.push(mk("cisco-config", user, v, format!("{kw} (plaintext)")));
                        }
                    }
                    _ => {}
                }
                break; // one credential per line
            }
        }
        out
    }
}

/// Small builder shared by the Cisco parser.
fn mk(kind: &'static str, user: Option<&str>, secret: String, note: String) -> FoundSecret {
    let mut rec = FoundSecret::new(kind).secret(secret).note(note);
    if let Some(u) = user.filter(|u| !u.is_empty()) {
        rec = rec.user(u.to_string());
    }
    rec
}

/// Ansible YAML: the `$ANSIBLE_VAULT` header (marked encrypted) and plaintext inventory vars like
/// `ansible_password` / `ansible_become_password` / `vault_*` (ignoring Jinja `{{ ... }}` refs).
struct AnsibleParser;

impl SecretParser for AnsibleParser {
    fn name(&self) -> &'static str {
        "ansible"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::Extension(".yml"), Trigger::Extension(".yaml")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        if text.contains("$ANSIBLE_VAULT") {
            out.push(
                FoundSecret::new("ansible-vault")
                    .secret("$ANSIBLE_VAULT".to_string())
                    .note("ansible-vault encrypted blob")
                    .encrypted(),
            );
        }
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let key = key.trim();
            let key_l = key.to_ascii_lowercase();
            let is_cred = (key_l.starts_with("ansible_") || key_l.starts_with("vault_"))
                && (key_l.contains("pass") || key_l.contains("secret") || key_l.contains("token"));
            if !is_cred {
                continue;
            }
            let value = unquote(value.trim());
            if value.is_empty() || value.starts_with("{{") {
                continue; // empty or a Jinja variable reference, not a literal
            }
            out.push(
                FoundSecret::new("ansible")
                    .secret(value)
                    .note(key.to_string()),
            );
        }
        out
    }
}

/// Tomcat `context.xml` / `server.xml`: `password="..."` attributes on Resource/Connector/user
/// elements (JDBC DataSources, admin users). Usernames are attached as a note when present.
struct TomcatConfigParser;

impl SecretParser for TomcatConfigParser {
    fn name(&self) -> &'static str {
        "tomcat-config"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("context.xml"),
            Trigger::FileName("server.xml"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let users = attr_values(&text, "username");
        let mut out = Vec::new();
        for (i, pw) in attr_values(&text, "password").iter().enumerate() {
            if pw.is_empty() {
                continue;
            }
            let mut rec = FoundSecret::new("tomcat-config")
                .secret(pw.clone())
                .note(format!("{} datasource/connector", ctx.name));
            if let Some(u) = users.get(i).filter(|u| !u.is_empty()) {
                rec = rec.user(u.clone());
            }
            out.push(rec);
        }
        out
    }
}

/// Terraform variable files (`.tfvars`): HCL `key = "value"` assignments with credential-named
/// keys (passwords, tokens, secret/access keys often live here in plaintext).
struct TerraformVarsParser;

impl SecretParser for TerraformVarsParser {
    fn name(&self) -> &'static str {
        "terraform"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::Extension(".tfvars"),
            Trigger::NameContains("terraform.tfvars"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        const KEYS: &[&str] = &[
            "password",
            "passwd",
            "secret",
            "token",
            "apikey",
            "api_key",
            "access_key",
            "private_key",
        ];
        let text = ctx.text();
        let mut out = Vec::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            let Some((key, rest)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let key_l = key.to_ascii_lowercase();
            if !KEYS.iter().any(|k| key_l.contains(k)) {
                continue;
            }
            let value = unquote(rest.trim().trim_end_matches(','));
            if value.is_empty() {
                continue;
            }
            out.push(
                FoundSecret::new("terraform")
                    .secret(value)
                    .note(key.to_string()),
            );
        }
        out
    }
}

/// Redis config (`redis.conf`): `requirepass` / `masterauth` plaintext passwords.
struct RedisConfParser;

impl SecretParser for RedisConfParser {
    fn name(&self) -> &'static str {
        "redis"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName("redis.conf")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.splitn(2, char::is_whitespace);
            let directive = parts.next().unwrap_or("").to_ascii_lowercase();
            if directive != "requirepass" && directive != "masterauth" {
                continue;
            }
            let value = unquote(parts.next().unwrap_or("").trim());
            if value.is_empty() {
                continue;
            }
            out.push(FoundSecret::new("redis").secret(value).note(directive));
        }
        out
    }
}

/// Apache `.htpasswd`: `user:hash` lines. Hashes (bcrypt/MD5-crypt/SHA) are one-way, so they are
/// surfaced as encoded (crackable) rather than decrypted.
struct HtpasswdParser;

impl SecretParser for HtpasswdParser {
    fn name(&self) -> &'static str {
        "htpasswd"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName(".htpasswd"),
            Trigger::FileName("htpasswd"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((user, hash)) = line.split_once(':') {
                let (user, hash) = (user.trim(), hash.trim());
                if user.is_empty() || hash.is_empty() {
                    continue;
                }
                out.push(
                    FoundSecret::new("htpasswd")
                        .user(user.to_string())
                        .secret(hash.to_string())
                        .note("htpasswd password hash")
                        .encrypted(),
                );
            }
        }
        out
    }
}

/// Maven `settings.xml`: `<server>` blocks with `<username>`/`<password>`. A password wrapped in
/// `{...}` is Maven master-encrypted (marked encoded); otherwise it is plaintext.
struct MavenSettingsParser;

impl SecretParser for MavenSettingsParser {
    fn name(&self) -> &'static str {
        "maven-settings"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName("settings.xml")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        if !text.contains("<server") {
            return Vec::new(); // not a Maven settings file
        }
        let users = element_values(&text, "username");
        let passes = element_values(&text, "password");
        let mut out = Vec::new();
        for (i, pass) in passes.iter().enumerate() {
            if pass.is_empty() {
                continue;
            }
            let encrypted = pass.trim_start().starts_with('{');
            let mut rec = FoundSecret::new("maven-settings")
                .secret(pass.clone())
                .note("maven settings.xml server".to_string());
            if let Some(u) = users.get(i).filter(|u| !u.is_empty()) {
                rec = rec.user(u.clone());
            }
            if encrypted {
                rec = rec.encrypted();
            }
            out.push(rec);
        }
        out
    }
}

/// Java `.properties`: `key=value` (or `key:value`) lines whose key names a credential.
struct PropertiesParser;

impl SecretParser for PropertiesParser {
    fn name(&self) -> &'static str {
        "properties"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::Extension(".properties")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        const CREDENTIAL_KEYS: &[&str] = &[
            "password",
            "passwd",
            "pwd",
            "secret",
            "apikey",
            "api.key",
            "api_key",
            "token",
            "accesskey",
        ];
        let text = ctx.text();
        let mut out = Vec::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                continue;
            }
            // Properties separate key/value with '=' or ':'.
            let sep = line.find('=').into_iter().chain(line.find(':')).min();
            let Some(idx) = sep else { continue };
            let key = line[..idx].trim();
            let value = line[idx + 1..].trim();
            if value.is_empty() {
                continue;
            }
            let key_l = key.to_ascii_lowercase();
            if CREDENTIAL_KEYS.iter().any(|k| key_l.contains(k)) {
                out.push(
                    FoundSecret::new("properties")
                        .secret(value.to_string())
                        .note(key.to_string()),
                );
            }
        }
        out
    }
}

/// VNC server config (`ultravnc.ini` / `vnc.ini`): `passwd=` / `passwd2=` hex blobs, recovered
/// with the fixed-key DES scheme in [`crate::crypto::vnc_decrypt`].
struct VncParser;

impl SecretParser for VncParser {
    fn name(&self) -> &'static str {
        "vnc"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("ultravnc.ini"),
            Trigger::FileName("vnc.ini"),
            Trigger::FileName("vncviewer.ini"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        for raw in text.lines() {
            let Some((k, v)) = raw.trim().split_once('=') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            if key != "passwd" && key != "passwd2" {
                continue;
            }
            let hex = v.trim();
            if hex.is_empty() {
                continue;
            }
            let note = if key == "passwd2" {
                "vnc view-only password"
            } else {
                "vnc password"
            };
            match crate::crypto::vnc_decrypt(hex) {
                Some(pw) => out.push(FoundSecret::new("vnc").secret(pw).note(note.to_string())),
                None => out.push(
                    FoundSecret::new("vnc")
                        .secret(hex.to_string())
                        .note(format!("{note} (undecodable)"))
                        .encrypted(),
                ),
            }
        }
        out
    }
}

/// WinSCP session store (`WinSCP.ini`): each `[Sessions\<name>]` block carries `HostName`,
/// `UserName`, and either a plaintext `PasswordPlain` or an obfuscated `Password` hex blob
/// (decoded with [`crate::crypto::winscp_decrypt`], keyed by host+user).
struct WinScpParser;

#[derive(Default)]
struct WinScpSession {
    in_sessions: bool,
    host: Option<String>,
    user: Option<String>,
    password: Option<String>,
    password_plain: Option<String>,
}

impl SecretParser for WinScpParser {
    fn name(&self) -> &'static str {
        "winscp"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName("winscp.ini")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut sessions: Vec<WinScpSession> = Vec::new();
        let mut cur: Option<WinScpSession> = None;

        for raw in text.lines() {
            let line = raw.trim();
            if line.starts_with('[') && line.ends_with(']') {
                if let Some(s) = cur.take() {
                    sessions.push(s);
                }
                let name = &line[1..line.len() - 1];
                // Session blocks are `Sessions\<name>` (the bare `Sessions` block holds defaults).
                const PFX: &str = "Sessions\\";
                let in_sessions = name.len() > PFX.len()
                    && name
                        .get(..PFX.len())
                        .is_some_and(|p| p.eq_ignore_ascii_case(PFX));
                cur = Some(WinScpSession {
                    in_sessions,
                    ..Default::default()
                });
                continue;
            }
            if let (Some(s), Some((k, v))) = (cur.as_mut(), line.split_once('=')) {
                let (k, v) = (k.trim(), v.trim());
                if k.eq_ignore_ascii_case("HostName") {
                    s.host = Some(v.to_string());
                } else if k.eq_ignore_ascii_case("UserName") {
                    s.user = Some(v.to_string());
                } else if k.eq_ignore_ascii_case("Password") {
                    s.password = Some(v.to_string());
                } else if k.eq_ignore_ascii_case("PasswordPlain") {
                    s.password_plain = Some(v.to_string());
                }
            }
        }
        if let Some(s) = cur.take() {
            sessions.push(s);
        }

        let mut out = Vec::new();
        for s in sessions.into_iter().filter(|s| s.in_sessions) {
            let host = s.host.unwrap_or_default();
            let user = s.user.unwrap_or_default();
            let note = |suffix: &str| {
                if host.is_empty() {
                    format!("winscp session{suffix}")
                } else {
                    format!("{host}{suffix}")
                }
            };
            let with_user = |rec: FoundSecret| {
                if user.is_empty() {
                    rec
                } else {
                    rec.user(user.clone())
                }
            };

            if let Some(plain) = s.password_plain.filter(|p| !p.is_empty()) {
                out.push(with_user(
                    FoundSecret::new("winscp").secret(plain).note(note("")),
                ));
            }
            if let Some(enc) = s.password.filter(|p| !p.is_empty()) {
                match crate::crypto::winscp_decrypt(&host, &user, &enc) {
                    Some(pw) => out.push(with_user(
                        FoundSecret::new("winscp")
                            .secret(pw)
                            .note(note(" (decoded)")),
                    )),
                    None => out.push(with_user(
                        FoundSecret::new("winscp")
                            .secret(enc)
                            .note(note(" (encrypted)"))
                            .encrypted(),
                    )),
                }
            }
        }
        out
    }
}

/// MySQL option file (`my.cnf` / `.my.cnf`): `user=`/`password=` under `[client]`-style sections.
struct MyCnfParser;

impl SecretParser for MyCnfParser {
    fn name(&self) -> &'static str {
        "mysql-cnf"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName("my.cnf"), Trigger::FileName(".my.cnf")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        let mut section = String::new();
        let mut user: Option<String> = None;
        let mut password: Option<String> = None;

        // Flush the current section's user/password pair (if any password was seen).
        let mut flush =
            |section: &str, user: &mut Option<String>, password: &mut Option<String>| {
                if let Some(pw) = password.take() {
                    let mut rec = FoundSecret::new("mysql-cnf")
                        .secret(pw)
                        .note(section.to_string());
                    if let Some(u) = user.clone() {
                        rec = rec.user(u);
                    }
                    out.push(rec);
                }
                *user = None;
            };

        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                flush(&section, &mut user, &mut password);
                section = line[1..line.len() - 1].trim().to_string();
                continue;
            }
            if let Some((key, val)) = line.split_once('=') {
                let key = key.trim().to_ascii_lowercase();
                let val = unquote(val.trim());
                match key.as_str() {
                    "user" => user = Some(val),
                    "password" => password = Some(val),
                    _ => {}
                }
            }
        }
        flush(&section, &mut user, &mut password);
        out
    }
}

/// PostgreSQL `.pgpass`: `host:port:db:user:password` per line.
struct PgpassParser;

impl SecretParser for PgpassParser {
    fn name(&self) -> &'static str {
        "pgpass"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName(".pgpass")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // Five colon-separated fields; `\:` escapes a colon within a field.
            let fields = split_pgpass(line);
            if fields.len() != 5 {
                continue;
            }
            let secret = &fields[4];
            if secret.is_empty() {
                continue;
            }
            out.push(
                FoundSecret::new("pgpass")
                    .user(fields[3].clone())
                    .secret(secret.clone())
                    .note(format!("{}:{}:{}", fields[0], fields[1], fields[2])),
            );
        }
        out
    }
}

/// WordPress `wp-config.php`: `define('DB_USER', ...)` / `define('DB_PASSWORD', ...)`.
struct WpConfigParser;

impl SecretParser for WpConfigParser {
    fn name(&self) -> &'static str {
        "wordpress"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName("wp-config.php")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let user = php_define(&text, "DB_USER");
        let password = php_define(&text, "DB_PASSWORD");
        if password.is_none() && user.is_none() {
            return Vec::new();
        }
        let mut rec = FoundSecret::new("wordpress");
        if let Some(u) = user {
            rec = rec.user(u);
        }
        if let Some(p) = password {
            rec = rec.secret(p);
        }
        if let Some(host) = php_define(&text, "DB_HOST") {
            rec = rec.note(host);
        }
        vec![rec]
    }
}

/// Apache Tomcat `tomcat-users.xml`: `<user username=".." password=".." roles=".."/>`.
struct TomcatUsersParser;

impl SecretParser for TomcatUsersParser {
    fn name(&self) -> &'static str {
        "tomcat-user"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName("tomcat-users.xml")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let users = attr_values(&text, "username");
        let passwords = attr_values(&text, "password");
        let roles = attr_values(&text, "roles");
        let mut out = Vec::new();
        for (i, user) in users.iter().enumerate() {
            let pw = match passwords.get(i) {
                Some(p) if !p.is_empty() => p,
                _ => continue,
            };
            let mut rec = FoundSecret::new("tomcat-user")
                .user(user.clone())
                .secret(pw.clone());
            if let Some(r) = roles.get(i) {
                rec = rec.note(r.clone());
            }
            out.push(rec);
        }
        out
    }
}

/// Jenkins `credentials.xml`: `<username>`, `<password>`, `<passphrase>` element text.
/// Jenkins-encrypted values start with `{` (e.g. `{AQAAABAA...}`) and are not plaintext.
struct JenkinsCredentialsParser;

impl SecretParser for JenkinsCredentialsParser {
    fn name(&self) -> &'static str {
        "jenkins-credential"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName("credentials.xml")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let users = element_values(&text, "username");
        let mut secrets = element_values(&text, "password");
        secrets.extend(element_values(&text, "passphrase"));
        let mut out = Vec::new();
        for (i, s) in secrets.iter().enumerate() {
            if s.is_empty() {
                continue;
            }
            let mut rec = FoundSecret::new("jenkins-credential").secret(s.clone());
            if let Some(u) = users.get(i).or_else(|| users.first()) {
                rec = rec.user(u.clone());
            }
            // A Jenkins `{...}` secret is still encrypted, not a plaintext credential.
            if s.starts_with('{') {
                rec = rec.encrypted();
            }
            out.push(rec);
        }
        out
    }
}

/// FileZilla site manager / recent servers: `<Server>` with `<Host>`, `<User>`, `<Pass>`.
struct FileZillaParser;

impl SecretParser for FileZillaParser {
    fn name(&self) -> &'static str {
        "filezilla"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("sitemanager.xml"),
            Trigger::FileName("recentservers.xml"),
            Trigger::FileName("filezilla.xml"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let hosts = element_values(&text, "Host");
        let users = element_values(&text, "User");
        let passes = element_values(&text, "Pass");
        // Base64-encoded passwords carry `encoding="base64"` on the <Pass> element.
        let encodings = attr_values(&text, "encoding");
        let mut out = Vec::new();
        for (i, pass) in passes.iter().enumerate() {
            if pass.is_empty() {
                continue;
            }
            let base64 = encodings
                .get(i)
                .map(|e| e.eq_ignore_ascii_case("base64"))
                .unwrap_or(false);
            let decoded = if base64 {
                crate::crypto::b64_decode_utf8(pass)
            } else {
                None
            };
            let host = hosts.get(i).cloned();
            let mut rec = FoundSecret::new("filezilla");
            if let Some(u) = users.get(i) {
                rec = rec.user(u.clone());
            }
            match decoded {
                // Base64 decoded to plaintext.
                Some(plain) => {
                    rec = rec.secret(plain).note(match &host {
                        Some(h) => format!("{h} (decoded from base64)"),
                        None => "decoded from base64".to_string(),
                    });
                }
                None => {
                    rec = rec.secret(pass.clone());
                    match (host, base64) {
                        (Some(h), true) => {
                            rec = rec.note(format!("{h} (base64-encoded)")).encrypted()
                        }
                        (Some(h), false) => rec = rec.note(h),
                        (None, true) => rec = rec.note("base64-encoded".to_string()).encrypted(),
                        (None, false) => {}
                    }
                }
            }
            out.push(rec);
        }
        out
    }
}

/// .NET Core `appsettings.json` (and `appsettings.<env>.json`): any string value under a
/// credential-named key, plus any string value that is itself a connection string carrying a
/// `Password=` / `Pwd=` token. Loose-JSON scan (robust to comments/trailing commas).
struct AppSettingsParser;

impl SecretParser for AppSettingsParser {
    fn name(&self) -> &'static str {
        "appsettings"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::NameContains("appsettings")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        for (k, v) in json_pairs(&text) {
            if v.is_empty() {
                continue;
            }
            let vl = v.to_ascii_lowercase();
            if is_cred_key(&k) {
                out.push(
                    FoundSecret::new("appsettings")
                        .secret(v.clone())
                        .note(k.clone()),
                );
            } else if vl.contains("password=") || vl.contains("pwd=") {
                out.push(
                    FoundSecret::new("connection-string")
                        .secret(v)
                        .note(format!("{k} (connection string)")),
                );
            }
        }
        out
    }
}

/// `NuGet.config`: `<packageSourceCredentials>` entries — `<add key="ClearTextPassword"
/// value="..."/>` (plaintext) and `<add key="Password" value="..."/>` (DPAPI-encrypted, marked
/// encrypted). The sibling `Username` key is attached as the account.
struct NuGetConfigParser;

impl SecretParser for NuGetConfigParser {
    fn name(&self) -> &'static str {
        "nuget"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName("nuget.config")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        // `<add>` elements expose parallel `key="..."` / `value="..."` attributes in document order.
        let keys = attr_values(&text, "key");
        let vals = attr_values(&text, "value");
        let mut out = Vec::new();
        let mut user: Option<String> = None;
        for (k, v) in keys.iter().zip(vals.iter()) {
            let kl = k.to_ascii_lowercase();
            if kl == "username" || kl == "user" {
                if !v.is_empty() {
                    user = Some(v.clone());
                }
                continue;
            }
            if kl.contains("password") && !v.is_empty() {
                let mut rec = FoundSecret::new("nuget").secret(v.clone()).note(k.clone());
                if let Some(u) = &user {
                    rec = rec.user(u.clone());
                }
                // Only `ClearTextPassword` is plaintext; a plain `Password` is a DPAPI blob.
                if kl != "cleartextpassword" {
                    rec = rec.encrypted();
                }
                out.push(rec);
            }
        }
        out
    }
}

/// `docker-compose.yml` / `compose.yml`: credential-named `environment:` entries in either the
/// mapping form (`KEY: value`) or the list form (`- KEY=value`). Values that are env-interpolated
/// (`${VAR}`) or Jinja refs (`{{ ... }}`) are skipped — they are references, not literals.
struct DockerComposeParser;

impl SecretParser for DockerComposeParser {
    fn name(&self) -> &'static str {
        "docker-compose"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[
            Trigger::FileName("docker-compose.yml"),
            Trigger::FileName("docker-compose.yaml"),
            Trigger::FileName("compose.yml"),
            Trigger::FileName("compose.yaml"),
            Trigger::NameContains("docker-compose"),
        ]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        for raw in text.lines() {
            let line = raw.trim().trim_start_matches('-').trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // Prefer the `KEY=value` (list) form; else the `KEY: value` (mapping) form.
            let (key, value) = if let Some(kv) = line.split_once('=') {
                kv
            } else if let Some(kv) = line.split_once(':') {
                kv
            } else {
                continue;
            };
            let key = key.trim();
            let value = unquote(value.trim());
            if value.is_empty() || value.starts_with("${") || value.starts_with("{{") {
                continue;
            }
            if is_cred_key(key) {
                out.push(
                    FoundSecret::new("docker-compose")
                        .secret(value)
                        .note(key.to_string()),
                );
            }
        }
        out
    }
}

/// Unix `/etc/shadow`: `user:$id$salt$hash:...` password hashes (one-way, marked encrypted).
/// Locked/empty entries (`*`, `!`, `!!`, `x`, blank) are skipped; a `!`-prefixed lock on a real
/// hash is unwrapped so the underlying hash is still reported.
struct EtcShadowParser;

impl SecretParser for EtcShadowParser {
    fn name(&self) -> &'static str {
        "unix-shadow"
    }
    fn triggers(&self) -> &'static [Trigger] {
        &[Trigger::FileName("shadow")]
    }
    fn parse(&self, ctx: &FileCtx) -> Vec<FoundSecret> {
        let text = ctx.text();
        let mut out = Vec::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 2 {
                continue;
            }
            let (user, field) = (fields[0], fields[1]);
            if user.is_empty() || field.is_empty() || matches!(field, "*" | "!" | "!!" | "x") {
                continue;
            }
            let hash = field.trim_start_matches('!');
            // A real crypt hash is `$id$...`; ignore anything else (tokens, placeholders).
            if !hash.starts_with('$') {
                continue;
            }
            out.push(
                FoundSecret::new("unix-shadow")
                    .user(user.to_string())
                    .secret(hash.to_string())
                    .note("password hash")
                    .encrypted(),
            );
        }
        out
    }
}

/// Credential-named key predicate (ASCII case-insensitive `contains`), shared by the JSON/YAML
/// credential scanners.
fn is_cred_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "pwd",
        "secret",
        "apikey",
        "api_key",
        "accesskey",
        "access_key",
        "token",
        "connectionstring",
        "privatekey",
    ]
    .iter()
    .any(|n| k.contains(n))
}

/// Walk loose JSON for every `"key" : "value"` string pair (whitespace-tolerant), returning the
/// raw (still-escaped) value text. Non-string values and nested structure are skipped.
fn json_pairs(text: &str) -> Vec<(String, String)> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'"' {
            i += 1;
            continue;
        }
        let (key, after) = match read_quoted(text, i) {
            Some(v) => v,
            None => {
                i += 1;
                continue;
            }
        };
        let mut j = skip_ws(text, after);
        if j < b.len() && b[j] == b':' {
            j = skip_ws(text, j + 1);
            if j < b.len() && b[j] == b'"' {
                if let Some((val, after_val)) = read_quoted(text, j) {
                    out.push((key, val));
                    i = after_val;
                    continue;
                }
            }
        }
        i = after;
    }
    out
}

/// Strip a single layer of matching single or double quotes from a value.
fn unquote(s: &str) -> String {
    let b = s.as_bytes();
    if b.len() >= 2 && (b[0] == b'"' || b[0] == b'\'') && b[b.len() - 1] == b[0] {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

/// Split a `.pgpass` line into fields on unescaped colons, unescaping `\:` and `\\`.
fn split_pgpass(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            ':' => {
                fields.push(std::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    fields.push(cur);
    fields
}

/// Find a PHP `define('NAME', 'VALUE')` and return VALUE, allowing single/double quotes and
/// arbitrary whitespace. Returns the first match for `name` (case-insensitive name).
fn php_define(text: &str, name: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let name_lower = name.to_ascii_lowercase();
    let mut from = 0;
    while let Some(rel) = lower[from..].find("define") {
        let mut i = from + rel + "define".len();
        from = i;
        i = skip_ws(text, i);
        if text[i..].starts_with('(') {
            i += 1;
        } else {
            continue;
        }
        i = skip_ws(text, i);
        let (got_name, after) = match read_quoted(text, i) {
            Some(v) => v,
            None => continue,
        };
        if !got_name.eq_ignore_ascii_case(&name_lower) {
            continue;
        }
        i = skip_ws(text, after);
        if text[i..].starts_with(',') {
            i += 1;
        } else {
            continue;
        }
        i = skip_ws(text, i);
        if let Some((val, _)) = read_quoted(text, i) {
            return Some(val);
        }
    }
    None
}

/// Advance past ASCII whitespace starting at byte index `i`.
fn skip_ws(text: &str, mut i: usize) -> usize {
    let b = text.as_bytes();
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// Read a single- or double-quoted string starting at `i` (which must be the quote).
/// Returns the unquoted contents and the byte index just past the closing quote.
fn read_quoted(text: &str, i: usize) -> Option<(String, usize)> {
    let b = text.as_bytes();
    if i >= b.len() || (b[i] != b'\'' && b[i] != b'"') {
        return None;
    }
    let quote = b[i];
    let start = i + 1;
    let mut j = start;
    while j < b.len() {
        if b[j] == b'\\' {
            j += 2;
            continue;
        }
        if b[j] == quote {
            return Some((text[start..j].to_string(), j + 1));
        }
        j += 1;
    }
    None
}

/// Extract the text content of every `<tag>...</tag>` (shallow, no nesting). ASCII-case tag match.
fn element_values(text: &str, tag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let tag_lower = tag.to_ascii_lowercase();
    let lower = text.to_ascii_lowercase();
    let open_prefix = format!("<{tag_lower}");
    let close = format!("</{tag_lower}>");
    let mut from = 0;
    while let Some(rel) = lower[from..].find(&open_prefix) {
        let tag_start = from + rel;
        // Reject a longer tag name that merely shares this prefix (e.g. <User> vs <UserName>).
        let after = tag_start + open_prefix.len();
        let next = lower[after..].chars().next();
        if !matches!(
            next,
            Some('>') | Some(' ') | Some('\t') | Some('\r') | Some('\n') | Some('/')
        ) {
            from = after;
            continue;
        }
        // Find the end of the opening tag.
        let content_start = match lower[tag_start..].find('>') {
            Some(gt) => tag_start + gt + 1,
            None => break,
        };
        // Self-closing (<tag .../>) has no text content.
        if lower[tag_start..content_start].ends_with("/>") {
            from = content_start;
            continue;
        }
        match lower[content_start..].find(&close) {
            Some(endrel) => {
                let end = content_start + endrel;
                out.push(text[content_start..end].trim().to_string());
                from = end + close.len();
            }
            None => break,
        }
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
    fn mycnf_client_section() {
        let body = "[client]\nuser = root\npassword = \"s3cr3t\"\n[mysqld]\nport=3306\n";
        let found = parse(&MyCnfParser, "my.cnf", body);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "mysql-cnf");
        assert_eq!(found[0].username.as_deref(), Some("root"));
        assert_eq!(found[0].secret.as_deref(), Some("s3cr3t"));
        assert_eq!(found[0].note.as_deref(), Some("client"));
    }

    #[test]
    fn pgpass_fields() {
        // A literal colon in the password must be escaped as `\:` in a real .pgpass.
        let body = "# comment\nlocalhost:5432:mydb:appuser:p@ss\\:word\n*:*:*:bob:\n";
        let found = parse(&PgpassParser, ".pgpass", body);
        // Second line has an empty password and is skipped; the escaped colon rejoins the password.
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "pgpass");
        assert_eq!(found[0].username.as_deref(), Some("appuser"));
        assert_eq!(found[0].secret.as_deref(), Some("p@ss:word"));
        assert_eq!(found[0].note.as_deref(), Some("localhost:5432:mydb"));
    }

    #[test]
    fn wpconfig_defines() {
        let body = r#"<?php
            define('DB_NAME', 'wp');
            define( "DB_USER" , 'wpuser' );
            define('DB_PASSWORD',   'hunter2');
            define('DB_HOST', 'db.internal:3306');
        "#;
        let found = parse(&WpConfigParser, "wp-config.php", body);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "wordpress");
        assert_eq!(found[0].username.as_deref(), Some("wpuser"));
        assert_eq!(found[0].secret.as_deref(), Some("hunter2"));
        assert_eq!(found[0].note.as_deref(), Some("db.internal:3306"));
    }

    #[test]
    fn tomcat_users_paired() {
        let body = r#"<tomcat-users>
            <user username="admin" password="tomcat" roles="manager-gui"/>
            <user username="deploy" password="d3ploy" roles="manager-script"/>
        </tomcat-users>"#;
        let found = parse(&TomcatUsersParser, "tomcat-users.xml", body);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].kind, "tomcat-user");
        assert_eq!(found[0].username.as_deref(), Some("admin"));
        assert_eq!(found[0].secret.as_deref(), Some("tomcat"));
        assert_eq!(found[0].note.as_deref(), Some("manager-gui"));
        assert_eq!(found[1].username.as_deref(), Some("deploy"));
    }

    #[test]
    fn jenkins_marks_encrypted() {
        let body = r#"<credential>
            <username>svc_build</username>
            <password>{AQAAABAAAAAgabcdef==}</password>
            <passphrase>plaintextpass</passphrase>
        </credential>"#;
        let found = parse(&JenkinsCredentialsParser, "credentials.xml", body);
        assert_eq!(found.len(), 2);
        let enc = found
            .iter()
            .find(|f| f.secret.as_deref() == Some("{AQAAABAAAAAgabcdef==}"));
        let enc = enc.expect("encrypted password present");
        assert_eq!(enc.username.as_deref(), Some("svc_build"));
        assert!(!enc.decrypted);
        let plain = found
            .iter()
            .find(|f| f.secret.as_deref() == Some("plaintextpass"));
        assert!(plain.expect("passphrase present").decrypted);
    }

    #[test]
    fn filezilla_base64_pass() {
        let body = r#"<FileZilla3>
            <Servers>
              <Server>
                <Host>ftp.example.com</Host>
                <User>ftpuser</User>
                <Pass encoding="base64">czNjcjN0</Pass>
              </Server>
            </Servers>
        </FileZilla3>"#;
        let found = parse(&FileZillaParser, "sitemanager.xml", body);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "filezilla");
        assert_eq!(found[0].username.as_deref(), Some("ftpuser"));
        // base64("s3cr3t") = "czNjcjN0" — now decoded to plaintext.
        assert_eq!(found[0].secret.as_deref(), Some("s3cr3t"));
        assert_eq!(
            found[0].note.as_deref(),
            Some("ftp.example.com (decoded from base64)")
        );
        assert!(found[0].decrypted);
    }

    #[test]
    fn filezilla_bad_base64_stays_encoded() {
        let body = r#"<FileZilla3><Servers><Server>
            <Host>h</Host><User>u</User>
            <Pass encoding="base64">!!!not-base64!!!</Pass>
        </Server></Servers></FileZilla3>"#;
        let found = parse(&FileZillaParser, "sitemanager.xml", body);
        assert_eq!(found.len(), 1);
        assert!(!found[0].decrypted);
        assert_eq!(found[0].secret.as_deref(), Some("!!!not-base64!!!"));
    }

    #[test]
    fn winscp_ini_decodes_session_and_skips_defaults() {
        // "a35c585c29342c2b" is the verified vector (host "h", user "u" -> "pw").
        let body = "[Sessions]\nDefaultDir=/tmp\n\
                    [Sessions\\myserver]\nHostName=h\nUserName=u\nPassword=a35c585c29342c2b\n\
                    [Sessions\\plainbox]\nHostName=box\nUserName=admin\nPasswordPlain=hunter2\n";
        let found = parse(&WinScpParser, "winscp.ini", body);
        assert_eq!(found.len(), 2);
        let dec = found
            .iter()
            .find(|f| f.note.as_deref() == Some("h (decoded)"))
            .unwrap();
        assert_eq!(dec.username.as_deref(), Some("u"));
        assert_eq!(dec.secret.as_deref(), Some("pw"));
        assert!(dec.decrypted);
        let plain = found
            .iter()
            .find(|f| f.secret.as_deref() == Some("hunter2"))
            .unwrap();
        assert_eq!(plain.username.as_deref(), Some("admin"));
        assert!(plain.decrypted);
    }

    #[test]
    fn vnc_ini_decodes_passwd() {
        let body = "[ultravnc]\npasswd=6BCF2A4B6E5ACA0F\npasswd2=D7A514D8C556AADE\n";
        let found = parse(&VncParser, "ultravnc.ini", body);
        assert_eq!(found.len(), 2);
        let pw = found
            .iter()
            .find(|f| f.note.as_deref() == Some("vnc password"))
            .unwrap();
        assert_eq!(pw.secret.as_deref(), Some("sT333ve2"));
        assert!(pw.decrypted);
        let vo = found
            .iter()
            .find(|f| f.note.as_deref() == Some("vnc view-only password"))
            .unwrap();
        assert_eq!(vo.secret.as_deref(), Some("Secure!"));
    }

    #[test]
    fn htpasswd_pairs_user_and_hash() {
        let body = "# comment\nadmin:$apr1$abc$def\nbob:$2y$05$xyz\nbroken\n";
        let found = parse(&HtpasswdParser, ".htpasswd", body);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].username.as_deref(), Some("admin"));
        assert_eq!(found[0].secret.as_deref(), Some("$apr1$abc$def"));
        assert!(!found[0].decrypted); // hashes are one-way
    }

    #[test]
    fn maven_settings_plain_and_encrypted() {
        let body = r#"<settings><servers>
            <server><id>a</id><username>deploy</username><password>s3cr3t</password></server>
            <server><id>b</id><username>enc</username><password>{COQLCE6DU6}</password></server>
        </servers></settings>"#;
        let found = parse(&MavenSettingsParser, "settings.xml", body);
        assert_eq!(found.len(), 2);
        let plain = found
            .iter()
            .find(|f| f.secret.as_deref() == Some("s3cr3t"))
            .unwrap();
        assert_eq!(plain.username.as_deref(), Some("deploy"));
        assert!(plain.decrypted);
        let enc = found
            .iter()
            .find(|f| f.username.as_deref() == Some("enc"))
            .unwrap();
        assert!(!enc.decrypted);
    }

    #[test]
    fn maven_settings_ignores_non_maven_xml() {
        assert!(parse(
            &MavenSettingsParser,
            "settings.xml",
            "<config><x>1</x></config>"
        )
        .is_empty());
    }

    #[test]
    fn properties_only_credential_keys() {
        let body = "db.url=jdbc:mysql://h/db\ndb.password=hunter2\napi.token = abc123\nname=app\n";
        let found = parse(&PropertiesParser, "app.properties", body);
        assert_eq!(found.len(), 2);
        assert!(found.iter().any(|f| f.secret.as_deref() == Some("hunter2")));
        assert!(found.iter().any(|f| f.secret.as_deref() == Some("abc123")));
        assert!(!found.iter().any(|f| f.secret.as_deref() == Some("app")));
    }

    #[test]
    fn terraform_tfvars_credential_keys() {
        let body = "region = \"us-east-1\"\ndb_password = \"hunter2\"\napi_token = \"abc123\",\nname = \"app\"\n";
        let found = parse(&TerraformVarsParser, "prod.tfvars", body);
        assert_eq!(found.len(), 2);
        assert!(found.iter().any(|f| f.secret.as_deref() == Some("hunter2")));
        assert!(found.iter().any(|f| f.secret.as_deref() == Some("abc123")));
        assert!(!found.iter().any(|f| f.secret.as_deref() == Some("app")));
    }

    #[test]
    fn redis_conf_requirepass() {
        let body = "# redis\nport 6379\nrequirepass \"S3cr3tPass\"\nmasterauth replpw\n";
        let found = parse(&RedisConfParser, "redis.conf", body);
        assert_eq!(found.len(), 2);
        assert!(found
            .iter()
            .any(|f| f.secret.as_deref() == Some("S3cr3tPass")
                && f.note.as_deref() == Some("requirepass")));
        assert!(found.iter().any(|f| f.secret.as_deref() == Some("replpw")));
    }

    #[test]
    fn ansible_vault_and_plaintext_vars() {
        let body = "ansible_user: deploy\nansible_become_password: r00tpw\nansible_password: \"{{ vault_pw }}\"\ndb_host: h\n";
        let found = parse(&AnsibleParser, "hosts.yml", body);
        assert_eq!(found.len(), 1); // only the literal; the Jinja ref is skipped
        assert_eq!(found[0].secret.as_deref(), Some("r00tpw"));
        assert_eq!(found[0].note.as_deref(), Some("ansible_become_password"));

        let vault = parse(
            &AnsibleParser,
            "secret.yml",
            "$ANSIBLE_VAULT;1.1;AES256\n66386439...",
        );
        assert!(vault
            .iter()
            .any(|f| f.kind == "ansible-vault" && !f.decrypted));
    }

    #[test]
    fn tomcat_config_datasource_password() {
        let body =
            r#"<Context><Resource name="jdbc/db" username="dbuser" password="dbpass" /></Context>"#;
        let found = parse(&TomcatConfigParser, "context.xml", body);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].username.as_deref(), Some("dbuser"));
        assert_eq!(found[0].secret.as_deref(), Some("dbpass"));
    }

    #[test]
    fn cisco_config_type7_and_plaintext_and_secret() {
        let body = "!\nenable secret 5 $1$mERr$abc\nusername admin privilege 15 password 7 070C285F4D06\nenable password 0 plainpw\nline vty\n password letmein\n";
        let found = parse(&CiscoConfigParser, "running-config", body);
        // type7 decodes to "cisco", with the username attached
        let t7 = found
            .iter()
            .find(|f| f.kind == "cisco-type7")
            .expect("type7");
        assert_eq!(t7.secret.as_deref(), Some("cisco"));
        assert_eq!(t7.username.as_deref(), Some("admin"));
        // type 0 plaintext
        assert!(found
            .iter()
            .any(|f| f.secret.as_deref() == Some("plainpw") && f.decrypted));
        // enable secret 5 is one-way → encrypted
        assert!(found
            .iter()
            .any(|f| f.kind == "cisco-secret" && !f.decrypted));
        // bare `password letmein` (no type) → plaintext
        assert!(found.iter().any(|f| f.secret.as_deref() == Some("letmein")));
    }

    #[test]
    fn empty_inputs_do_not_panic() {
        assert!(parse(&MyCnfParser, "my.cnf", "").is_empty());
        assert!(parse(&PgpassParser, ".pgpass", "").is_empty());
        assert!(parse(&WpConfigParser, "wp-config.php", "<?php // nothing").is_empty());
        assert!(parse(&TomcatUsersParser, "tomcat-users.xml", "<tomcat-users/>").is_empty());
        assert!(parse(&JenkinsCredentialsParser, "credentials.xml", "<x/>").is_empty());
        assert!(parse(&FileZillaParser, "sitemanager.xml", "<FileZilla3/>").is_empty());
        assert!(parse(&WinScpParser, "winscp.ini", "[Sessions]\nFoo=bar\n").is_empty());
        assert!(parse(&AppSettingsParser, "appsettings.json", "{}").is_empty());
        assert!(parse(&NuGetConfigParser, "nuget.config", "<configuration/>").is_empty());
        assert!(parse(&DockerComposeParser, "docker-compose.yml", "services:\n").is_empty());
        assert!(parse(&EtcShadowParser, "shadow", "root:*:19000:0:99999:7:::\n").is_empty());
        assert!(parse(&OpenVpnParser, "corp.ovpn", "client\ndev tun\n").is_empty());
        assert!(parse(&JavaJdbcParser, "persistence.xml", "<persistence/>").is_empty());
        assert!(parse(
            &TerraformStateParser,
            "terraform.tfstate",
            "{\"version\":4}"
        )
        .is_empty());
        assert!(parse(&PsCredentialParser, "cred.clixml", "<Objs/>").is_empty());
    }

    #[test]
    fn ps_credential_clixml_user_and_dpapi_blob() {
        let body = r#"<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">
          <Obj RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCredential</T></TN>
          <ToString>System.Management.Automation.PSCredential</ToString>
          <Props>
            <S N="UserName">CORP\svc_backup</S>
            <SS N="Password">01000000d08c9ddf0115d1118c7a00c04fc297eb0100000001a2b3c4</SS>
          </Props></Obj></Objs>"#;
        let f = parse(&PsCredentialParser, "backup-cred.clixml", body);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].username.as_deref(), Some("CORP\\svc_backup"));
        assert_eq!(
            f[0].secret.as_deref(),
            Some("01000000d08c9ddf0115d1118c7a00c04fc297eb0100000001a2b3c4")
        );
        assert!(!f[0].decrypted); // DPAPI-bound, still encrypted
    }

    #[test]
    fn terraform_state_cred_attrs_deduped() {
        let body = r#"{ "resources": [
          { "instances": [ { "attributes": {
              "name": "db", "password": "Sup3rDB!", "endpoint": "db.local:5432" } } ] },
          { "instances": [ { "attributes": {
              "password": "Sup3rDB!", "secret_key": "AKIAsecret", "public_ip": "1.2.3.4" } } ] }
        ] }"#;
        let f = parse(&TerraformStateParser, "terraform.tfstate", body);
        // The repeated password is reported once; the access secret_key is reported; non-cred
        // attributes (name/endpoint/public_ip) are not.
        assert!(f
            .iter()
            .any(|s| s.secret.as_deref() == Some("Sup3rDB!")
                && s.note.as_deref() == Some("password")));
        assert_eq!(
            f.iter()
                .filter(|s| s.secret.as_deref() == Some("Sup3rDB!"))
                .count(),
            1
        );
        assert!(f.iter().any(|s| s.secret.as_deref() == Some("AKIAsecret")));
        assert!(!f.iter().any(|s| s.secret.as_deref() == Some("1.2.3.4")));
    }

    #[test]
    fn openvpn_inline_auth_user_pass() {
        let body = "client\ndev tun\n<auth-user-pass>\nvpnuser\nvpnP@ss\n</auth-user-pass>\n\
            remote vpn.example 1194\n";
        let f = parse(&OpenVpnParser, "corp.ovpn", body);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].username.as_deref(), Some("vpnuser"));
        assert_eq!(f[0].secret.as_deref(), Some("vpnP@ss"));
    }

    #[test]
    fn java_persistence_xml_attr_with_user() {
        let body = r#"<persistence><persistence-unit name="myPU"><properties>
            <property name="javax.persistence.jdbc.user" value="dbuser"/>
            <property name="javax.persistence.jdbc.password" value="dbpw"/>
        </properties></persistence-unit></persistence>"#;
        let f = parse(&JavaJdbcParser, "persistence.xml", body);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].secret.as_deref(), Some("dbpw"));
        assert_eq!(f[0].username.as_deref(), Some("dbuser"));
    }

    #[test]
    fn java_hibernate_properties_line_form() {
        let body = "hibernate.connection.username=sa\nhibernate.connection.password=secretpw\n";
        let f = parse(&JavaJdbcParser, "hibernate.properties", body);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].secret.as_deref(), Some("secretpw"));
    }

    #[test]
    fn java_hibernate_cfg_element_text_form() {
        let body = r#"<hibernate-configuration><session-factory>
            <property name="connection.password">elempw</property>
        </session-factory></hibernate-configuration>"#;
        let f = parse(&JavaJdbcParser, "hibernate.cfg.xml", body);
        assert!(f.iter().any(|s| s.secret.as_deref() == Some("elempw")));
    }

    #[test]
    fn appsettings_cred_key_and_connection_string() {
        let body = r#"{
            "ConnectionStrings": {
                "Default": "Server=db;Database=app;User Id=sa;Password=P@ss123;"
            },
            "ApiKey": "sk-live-abcdef",
            "Logging": { "LogLevel": { "Default": "Information" } }
        }"#;
        let found = parse(&AppSettingsParser, "appsettings.json", body);
        // The ApiKey is a credential-named key.
        assert!(found.iter().any(|f| f.kind == "appsettings"
            && f.secret.as_deref() == Some("sk-live-abcdef")
            && f.decrypted));
        // The connection string carrying Password= is captured by value.
        assert!(found.iter().any(|f| f.kind == "connection-string"
            && f.secret.as_deref() == Some("Server=db;Database=app;User Id=sa;Password=P@ss123;")));
        // Non-credential values (log levels) are not emitted.
        assert!(!found
            .iter()
            .any(|f| f.secret.as_deref() == Some("Information")));
    }

    #[test]
    fn nuget_cleartext_and_encrypted_with_user() {
        let body = r#"<configuration>
          <packageSourceCredentials>
            <MyFeed>
              <add key="Username" value="deploybot" />
              <add key="ClearTextPassword" value="s3cret!" />
            </MyFeed>
            <Other>
              <add key="Username" value="svc" />
              <add key="Password" value="AQAAANCMnd8BFdERj...==" />
            </Other>
          </packageSourceCredentials>
        </configuration>"#;
        let found = parse(&NuGetConfigParser, "NuGet.Config", body);
        let cleartext = found
            .iter()
            .find(|f| f.secret.as_deref() == Some("s3cret!"))
            .expect("cleartext password");
        assert!(cleartext.decrypted);
        assert_eq!(cleartext.username.as_deref(), Some("deploybot"));
        let enc = found
            .iter()
            .find(|f| f.secret.as_deref() == Some("AQAAANCMnd8BFdERj...=="))
            .expect("encrypted password");
        assert!(!enc.decrypted); // plain `Password` is a DPAPI blob
        assert_eq!(enc.username.as_deref(), Some("svc"));
    }

    #[test]
    fn docker_compose_env_both_forms_skips_interpolation() {
        let body = "services:\n  db:\n    image: postgres:16\n    environment:\n      \
            POSTGRES_PASSWORD: pgpw\n      POSTGRES_USER: app\n  web:\n    environment:\n      \
            - API_TOKEN=abc123\n      - PUBLIC_URL=http://x\n      - DB_PASSWORD=${DB_PASSWORD}\n";
        let found = parse(&DockerComposeParser, "docker-compose.yml", body);
        assert!(found.iter().any(|f| f.secret.as_deref() == Some("pgpw")
            && f.note.as_deref() == Some("POSTGRES_PASSWORD")));
        assert!(found.iter().any(|f| f.secret.as_deref() == Some("abc123")));
        // POSTGRES_USER is not a credential key; the ${...}-interpolated DB_PASSWORD is skipped.
        assert!(!found.iter().any(|f| f.secret.as_deref() == Some("app")));
        assert!(!found
            .iter()
            .any(|f| f.note.as_deref() == Some("DB_PASSWORD")));
    }

    #[test]
    fn etc_shadow_reports_hashes_skips_locked() {
        let body = "root:$6$salt$abcdefHASH:19000:0:99999:7:::\n\
            daemon:*:19000:0:99999:7:::\n\
            alice:!$6$x$lockedHASH:19000::::::\n\
            bob:!!:0:0:99999:7:::\n\
            sys:x:0:0:::::\n";
        let found = parse(&EtcShadowParser, "shadow", body);
        // root's real hash is reported, marked encrypted.
        let root = found
            .iter()
            .find(|f| f.username.as_deref() == Some("root"))
            .expect("root hash");
        assert_eq!(root.secret.as_deref(), Some("$6$salt$abcdefHASH"));
        assert!(!root.decrypted);
        // The locked-but-real alice hash is unwrapped and still reported.
        assert!(found.iter().any(|f| f.username.as_deref() == Some("alice")
            && f.secret.as_deref() == Some("$6$x$lockedHASH")));
        // daemon (*), bob (!!), and sys (x) are locked/empty → skipped.
        assert_eq!(found.len(), 2);
    }
}
