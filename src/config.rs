//! Scan-profile config (`--config <FILE>`): a small, dependency-free TOML reader for NON-secret
//! scan-tuning options.
//!
//! Precedence is **explicit CLI arg > profile value > built-in default**. The explicit-vs-default
//! decision is made in `main` from clap's `ValueSource` (NOT by comparing a value to its default),
//! so `--threads 50` passed explicitly still beats a profile that also says `50`. When `--config`
//! is absent none of this runs and behavior is byte-for-byte unchanged.
//!
//! A profile is a single `[scan]` table whose kebab-case keys mirror the long flags. It carries
//! **no credentials, targets, or mode-switches** — those keys are rejected with a distinct hard
//! error (see [`EXCLUDED_KEYS`]) so a profile can never smuggle in a password or a target host.
//!
//! The reader is intentionally strict and regex-free (ASCII-case-insensitive only, Turkish-locale
//! safe) and adds no dependencies — it mirrors the `toml_lite` idioms already used by the
//! content-rule engine.

use crate::analysis::FailOn;
use anyhow::Context;
use clap::ValueEnum;
use std::path::{Path, PathBuf};

/// A parsed scan profile. Every field is `Option` so "absent from the profile" (leave the CLI
/// value alone) is distinct from "present" (override the built-in default when the CLI did not set
/// it explicitly). The set mirrors exactly the profile-able `Cli` fields.
#[derive(Debug, Default, PartialEq)]
pub struct Profile {
    pub threads: Option<usize>,
    pub timeout_ms: Option<u64>,
    pub rate_limit: Option<f64>,
    pub max_depth: Option<usize>,
    pub max_files: Option<usize>,
    pub no_crawl: Option<bool>,
    pub no_secrets: Option<bool>,
    pub no_content_rules: Option<bool>,
    pub no_port_filter: Option<bool>,
    pub crawl_admin: Option<bool>,
    pub pure: Option<bool>,
    pub bloodhound: Option<bool>,
    pub ldaps: Option<bool>,
    pub ldap_insecure: Option<bool>,
    pub fail_on: Option<FailOn>,
    pub rules: Option<PathBuf>,
    pub output: Option<PathBuf>,
    pub interesting_ext: Option<String>,
    pub interesting_name: Option<String>,
    pub extra_trustees: Option<String>,
    pub compat: Option<String>,
}

/// Keys that are NEVER allowed in a scan profile: credentials, targets, and mode-switches. A
/// profile tunes a scan; it must not choose *what* to scan, *as whom*, or *which mode* to run. In
/// kebab-case (the long-flag spelling). `config` is itself here so a profile cannot chain another.
pub const EXCLUDED_KEYS: &[&str] = &[
    "username",
    "password",
    "password-file",
    "nt-hash",
    "ticket",
    "aes-key",
    "dpapi-sid",
    "domain",
    "dc",
    "base-dn",
    "target",
    "host-file",
    "domains-file",
    "local-path",
    "kerberos",
    "ldap-seal",
    "dpapi-backupkey",
    "kerberoast",
    "asrep-roast",
    "delegation",
    "userlist",
    "resume",
    "diff",
    "config",
    // Opt-in LLM enrichment is a mode-switch + network egress decision, not a scan-tuning knob, so
    // it is never allowed in a scan profile (the API key is env-only and these keys are rejected).
    "llm-enrich",
    "llm-endpoint",
    "llm-model",
    "llm-timeout",
    "llm-max-shares",
];

/// Read and parse a scan profile from `path`, with errors that name the path.
pub fn load_profile(path: &Path) -> anyhow::Result<Profile> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading --config {}", path.display()))?;
    parse_profile(&text).with_context(|| format!("parsing --config {}", path.display()))
}

/// Parse a scan profile from TOML text. Empty / comment-only text yields [`Profile::default`].
pub fn parse_profile(text: &str) -> anyhow::Result<Profile> {
    // Strip a single leading UTF-8 BOM (Windows editors / PowerShell `Set-Content -Encoding utf8`
    // emit one). `\u{feff}` is not whitespace, so the first line would otherwise read as
    // `\u{feff}[scan]` — not recognised as the `[scan]` header and mis-reported as a bad `key = value`.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut p = Profile::default();
    let mut in_scan = false;

    for (i, raw) in text.lines().enumerate() {
        let ln = i + 1;
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[scan]" {
            in_scan = true;
            continue;
        }
        if line.starts_with('[') {
            anyhow::bail!("line {ln}: only the [scan] table is supported, got `{line}`");
        }
        let (key, val) = line
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("line {ln}: expected `key = value`, got `{line}`"))?;
        let key = key.trim();
        let val = val.trim();
        if !in_scan {
            anyhow::bail!("line {ln}: key \"{key}\" must appear under the [scan] table");
        }
        if EXCLUDED_KEYS.contains(&key) {
            anyhow::bail!(
                "line {ln}: key \"{key}\" is not allowed in a scan profile (no credentials or targets)"
            );
        }
        apply_key(&mut p, key, val, ln)?;
    }

    Ok(p)
}

/// Dispatch one `key = value` line into the profile. Each key is parsed according to its target
/// type so a wrong value (e.g. a string where an integer is expected) is a clear error.
fn apply_key(p: &mut Profile, key: &str, val: &str, ln: usize) -> anyhow::Result<()> {
    match key {
        "threads" => p.threads = Some(parse_int(val, key, ln)?),
        "timeout-ms" => p.timeout_ms = Some(parse_int(val, key, ln)?),
        "rate-limit" => p.rate_limit = Some(parse_float(val, key, ln)?),
        "max-depth" => p.max_depth = Some(parse_int(val, key, ln)?),
        "max-files" => p.max_files = Some(parse_int(val, key, ln)?),
        "no-crawl" => p.no_crawl = Some(parse_bool(val, key, ln)?),
        "no-secrets" => p.no_secrets = Some(parse_bool(val, key, ln)?),
        "no-content-rules" => p.no_content_rules = Some(parse_bool(val, key, ln)?),
        "no-port-filter" => p.no_port_filter = Some(parse_bool(val, key, ln)?),
        "crawl-admin" => p.crawl_admin = Some(parse_bool(val, key, ln)?),
        "pure" => p.pure = Some(parse_bool(val, key, ln)?),
        "bloodhound" => p.bloodhound = Some(parse_bool(val, key, ln)?),
        "ldaps" => p.ldaps = Some(parse_bool(val, key, ln)?),
        "ldap-insecure" => p.ldap_insecure = Some(parse_bool(val, key, ln)?),
        "fail-on" => p.fail_on = Some(parse_fail_on(val, key, ln)?),
        "rules" => p.rules = Some(PathBuf::from(parse_scalar_string(val, key, ln)?)),
        "output" => p.output = Some(PathBuf::from(parse_scalar_string(val, key, ln)?)),
        "interesting-ext" => p.interesting_ext = Some(parse_list_field(val, key, ln)?),
        "interesting-name" => p.interesting_name = Some(parse_list_field(val, key, ln)?),
        "extra-trustees" => p.extra_trustees = Some(parse_list_field(val, key, ln)?),
        "compat" => p.compat = Some(parse_scalar_string(val, key, ln)?),
        other => anyhow::bail!("line {ln}: unknown key \"{other}\""),
    }
    Ok(())
}

/// Merge a parsed profile into `cli`: for each profile-able field, apply the profile value ONLY
/// when the CLI did not set that field explicitly (per `is_explicit`, keyed by the clap arg id =
/// the snake_case field name). Pure and unit-testable: `is_explicit` is a `&dyn Fn` so tests can
/// pass a closure over a `HashSet` instead of a live `clap::ArgMatches`.
pub fn apply_profile(cli: &mut crate::cli::Cli, p: &Profile, is_explicit: &dyn Fn(&str) -> bool) {
    // Plain fields: `Cli.$field` is `T`, `Profile.$field` is `Option<T>`.
    macro_rules! set {
        ($id:literal, $field:ident) => {
            if !is_explicit($id) {
                if let Some(v) = p.$field.clone() {
                    cli.$field = v;
                }
            }
        };
    }
    // Optional fields: `Cli.$field` is `Option<T>`, so wrap the profile value in `Some`.
    macro_rules! set_opt {
        ($id:literal, $field:ident) => {
            if !is_explicit($id) {
                if let Some(v) = p.$field.clone() {
                    cli.$field = Some(v);
                }
            }
        };
    }

    set!("threads", threads);
    set!("timeout_ms", timeout_ms);
    set!("rate_limit", rate_limit);
    set!("max_depth", max_depth);
    set!("max_files", max_files);
    set!("no_crawl", no_crawl);
    set!("no_secrets", no_secrets);
    set!("no_content_rules", no_content_rules);
    set!("no_port_filter", no_port_filter);
    set!("crawl_admin", crawl_admin);
    set!("pure", pure);
    set!("bloodhound", bloodhound);
    set!("ldaps", ldaps);
    set!("ldap_insecure", ldap_insecure);
    set!("fail_on", fail_on);
    set!("output", output);

    set_opt!("rules", rules);
    set_opt!("interesting_ext", interesting_ext);
    set_opt!("interesting_name", interesting_name);
    set_opt!("extra_trustees", extra_trustees);
    set_opt!("compat", compat);
}

// --- value parsing (mirrors the `toml_lite` idioms in sm-secrets::rules) ---------------------

/// Strip a quote-aware trailing `#` comment: a `#` inside a `"…"` string is preserved, a `#`
/// elsewhere starts a comment. Only `"` toggles string state (the profile grammar's only quote).
fn strip_comment(line: &str) -> &str {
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

/// Return a value stripped of a single pair of surrounding double quotes, else the trimmed value
/// as-is (a bare, unquoted scalar).
fn unquote(v: &str) -> String {
    let v = v.trim();
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        v[1..v.len() - 1].to_string()
    } else {
        v.to_string()
    }
}

fn parse_int<T: std::str::FromStr>(val: &str, key: &str, ln: usize) -> anyhow::Result<T> {
    val.parse::<T>()
        .map_err(|_| anyhow::anyhow!("line {ln}: key \"{key}\" expects an integer, got `{val}`"))
}

fn parse_float(val: &str, key: &str, ln: usize) -> anyhow::Result<f64> {
    val.parse::<f64>()
        .map_err(|_| anyhow::anyhow!("line {ln}: key \"{key}\" expects a number, got `{val}`"))
}

fn parse_bool(val: &str, key: &str, ln: usize) -> anyhow::Result<bool> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => anyhow::bail!("line {ln}: key \"{key}\" expects true or false, got `{val}`"),
    }
}

/// Parse a `fail-on` value through clap's own `ValueEnum` (ASCII-case-insensitive), so the accepted
/// set (`none|read|write|high`) can never drift from the `--fail-on` flag.
fn parse_fail_on(val: &str, key: &str, ln: usize) -> anyhow::Result<FailOn> {
    let s = unquote(val);
    <FailOn as ValueEnum>::from_str(&s, true)
        .map_err(|e| anyhow::anyhow!("line {ln}: key \"{key}\": {e}"))
}

/// A single scalar string value (quoted or bare). A `[list]` here is a type error.
fn parse_scalar_string(val: &str, key: &str, ln: usize) -> anyhow::Result<String> {
    if val.starts_with('[') {
        anyhow::bail!("line {ln}: key \"{key}\" expects a string, got a list");
    }
    Ok(unquote(val))
}

/// A list field (`interesting-ext` / `interesting-name` / `extra-trustees`): accept EITHER a
/// quoted/bare comma-string OR an array of quoted strings, normalising both to the comma-separated
/// `Option<String>` the existing split logic already consumes.
fn parse_list_field(val: &str, key: &str, ln: usize) -> anyhow::Result<String> {
    if val.starts_with('[') {
        Ok(parse_string_array(val, key, ln)?.join(","))
    } else {
        Ok(unquote(val))
    }
}

/// Parse a `["a", "b"]` array into its elements, splitting on commas that are not inside a quoted
/// string (so an element may itself contain a comma).
fn parse_string_array(v: &str, key: &str, ln: usize) -> anyhow::Result<Vec<String>> {
    let inner = v
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| anyhow::anyhow!("line {ln}: key \"{key}\": expected a [list], got `{v}`"))?;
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
                    out.push(unquote(item));
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = inner[start..].trim();
    if !last.is_empty() {
        out.push(unquote(last));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Cli;
    use clap::parser::ValueSource;
    use clap::{CommandFactory, FromArgMatches, Parser};
    use std::collections::HashSet;

    fn default_cli() -> Cli {
        Cli::try_parse_from(["overshared"]).expect("default cli parses")
    }

    // --- parser -------------------------------------------------------------------------------

    #[test]
    fn profile_parses_string_int_bool_float() {
        let p = parse_profile(
            "[scan]\n\
             threads = 10\n\
             timeout-ms = 500\n\
             rate-limit = 2.5\n\
             compat = \"phs\"\n\
             no-crawl = true\n",
        )
        .unwrap();
        assert_eq!(p.threads, Some(10));
        assert_eq!(p.timeout_ms, Some(500));
        assert_eq!(p.rate_limit, Some(2.5));
        assert_eq!(p.compat.as_deref(), Some("phs"));
        assert_eq!(p.no_crawl, Some(true));
    }

    #[test]
    fn profile_with_utf8_bom_parses() {
        // A profile saved with a leading UTF-8 BOM must parse exactly as one without: the BOM is
        // stripped before the `[scan]` header is matched, so it does not corrupt the first line.
        let p = parse_profile("\u{feff}[scan]\nthreads = 10").unwrap();
        assert_eq!(p.threads, Some(10));
    }

    #[test]
    fn profile_parses_string_array_and_joins_to_csv() {
        let p = parse_profile("[scan]\ninteresting-ext = [\"dwg\", \"rvt\"]\n").unwrap();
        assert_eq!(p.interesting_ext.as_deref(), Some("dwg,rvt"));
    }

    #[test]
    fn profile_accepts_comma_string_for_list_fields() {
        let p = parse_profile("[scan]\ninteresting-name = \"projectx,merger\"\n").unwrap();
        assert_eq!(p.interesting_name.as_deref(), Some("projectx,merger"));
    }

    #[test]
    fn profile_parses_fail_on_enum_case_insensitive() {
        // Quoted, mixed case.
        let p = parse_profile("[scan]\nfail-on = \"HIGH\"\n").unwrap();
        assert_eq!(p.fail_on, Some(FailOn::High));
        // Bare, lower case.
        let p = parse_profile("[scan]\nfail-on = write\n").unwrap();
        assert_eq!(p.fail_on, Some(FailOn::Write));
    }

    #[test]
    fn profile_ignores_comments_and_blank_lines() {
        let p = parse_profile(
            "# leading comment\n\
             [scan]\n\
             \n\
             threads = 3   # inline comment\n",
        )
        .unwrap();
        assert_eq!(p.threads, Some(3));
        assert_eq!(p.timeout_ms, None);
    }

    #[test]
    fn profile_preserves_hash_inside_quotes() {
        let p = parse_profile("[scan]\ncompat = \"ph#s\"\n").unwrap();
        assert_eq!(p.compat.as_deref(), Some("ph#s"));
    }

    #[test]
    fn profile_empty_file_is_default() {
        assert_eq!(parse_profile("").unwrap(), Profile::default());
        assert_eq!(
            parse_profile("# only a comment\n\n").unwrap(),
            Profile::default()
        );
    }

    #[test]
    fn profile_rejects_unknown_key() {
        let e = parse_profile("[scan]\nbogus = 1\n").unwrap_err();
        assert!(e.to_string().contains("unknown key"), "message was: {e}");
    }

    #[test]
    fn profile_rejects_excluded_credential_key() {
        let e = parse_profile("[scan]\npassword = \"hunter2\"\n").unwrap_err();
        assert!(
            e.to_string().contains("not allowed in a scan profile"),
            "message was: {e}"
        );
    }

    #[test]
    fn profile_rejects_excluded_target_key() {
        let e = parse_profile("[scan]\ntarget = \"fs01\"\n").unwrap_err();
        assert!(
            e.to_string().contains("not allowed in a scan profile"),
            "message was: {e}"
        );
    }

    #[test]
    fn profile_rejects_llm_endpoint_key() {
        // Opt-in LLM enrichment is a mode-switch / egress decision, not a scan-tuning knob, so a
        // profile may not smuggle it in.
        let e = parse_profile("[scan]\nllm-endpoint = \"http://evil\"\n").unwrap_err();
        assert!(
            e.to_string().contains("not allowed in a scan profile"),
            "message was: {e}"
        );
    }

    #[test]
    fn profile_rejects_non_scan_section() {
        let e = parse_profile("[other]\nx = 1\n").unwrap_err();
        assert!(
            e.to_string().contains("only the [scan] table"),
            "message was: {e}"
        );
    }

    #[test]
    fn profile_rejects_wrong_type() {
        let e = parse_profile("[scan]\nthreads = \"lots\"\n").unwrap_err();
        assert!(e.to_string().contains("threads"), "message was: {e}");
    }

    // --- merge --------------------------------------------------------------------------------

    fn is_explicit_over<'a>(set: &'a HashSet<&'a str>) -> impl Fn(&str) -> bool + 'a {
        move |id: &str| set.contains(id)
    }

    #[test]
    fn merge_applies_profile_when_cli_not_explicit() {
        let mut cli = default_cli();
        let p = Profile {
            threads: Some(10),
            ..Default::default()
        };
        let explicit: HashSet<&str> = HashSet::new();
        apply_profile(&mut cli, &p, &is_explicit_over(&explicit));
        assert_eq!(cli.threads, 10);
    }

    #[test]
    fn merge_cli_explicit_wins_over_profile() {
        let mut cli = default_cli();
        cli.threads = 99; // as if the user passed --threads 99
        let p = Profile {
            threads: Some(10),
            ..Default::default()
        };
        let explicit: HashSet<&str> = ["threads"].into_iter().collect();
        apply_profile(&mut cli, &p, &is_explicit_over(&explicit));
        assert_eq!(cli.threads, 99);
    }

    #[test]
    fn merge_cli_explicit_wins_even_when_equal_to_default() {
        // The CLI value equals the built-in default (50) but was passed explicitly, so the profile
        // must NOT win — proving the merge keys off value_source, not value == default.
        let mut cli = default_cli();
        assert_eq!(cli.threads, 50); // built-in default
        let p = Profile {
            threads: Some(10),
            ..Default::default()
        };
        let explicit: HashSet<&str> = ["threads"].into_iter().collect();
        apply_profile(&mut cli, &p, &is_explicit_over(&explicit));
        assert_eq!(cli.threads, 50);
    }

    #[test]
    fn merge_absent_profile_field_leaves_cli_default() {
        let mut cli = default_cli();
        let p = Profile::default(); // threads: None
        let explicit: HashSet<&str> = HashSet::new();
        apply_profile(&mut cli, &p, &is_explicit_over(&explicit));
        assert_eq!(cli.threads, 50);
    }

    #[test]
    fn merge_bool_toggle_from_profile() {
        let mut cli = default_cli();
        assert!(!cli.no_crawl);
        let p = Profile {
            no_crawl: Some(true),
            ..Default::default()
        };
        let explicit: HashSet<&str> = HashSet::new();
        apply_profile(&mut cli, &p, &is_explicit_over(&explicit));
        assert!(cli.no_crawl);
    }

    #[test]
    fn merge_fail_on_from_profile() {
        let mut cli = default_cli();
        assert_eq!(cli.fail_on, FailOn::None);
        let p = Profile {
            fail_on: Some(FailOn::High),
            ..Default::default()
        };
        let explicit: HashSet<&str> = HashSet::new();
        apply_profile(&mut cli, &p, &is_explicit_over(&explicit));
        assert_eq!(cli.fail_on, FailOn::High);
    }

    // --- load / IO ----------------------------------------------------------------------------

    #[test]
    fn load_profile_missing_file_errors() {
        let e = load_profile(Path::new("does-not-exist-overshared-profile.toml")).unwrap_err();
        let msg = format!("{e:#}");
        assert!(
            msg.contains("--config") && msg.contains("does-not-exist-overshared-profile.toml"),
            "message was: {msg}"
        );
    }

    // --- value-source contract ----------------------------------------------------------------

    #[test]
    fn value_source_ids_match_field_names() {
        // Pin the id/value-source contract apply_profile depends on: an explicitly-passed flag
        // reports CommandLine under its SNAKE_CASE field-name id, while an un-passed profile-able
        // field reports DefaultValue — so is_explicit keyed by the snake field name is correct.
        let matches = Cli::command()
            .try_get_matches_from(["overshared", "--threads", "50"])
            .expect("matches parse");
        assert_eq!(
            matches.value_source("threads"),
            Some(ValueSource::CommandLine)
        );
        assert_eq!(
            matches.value_source("max_files"),
            Some(ValueSource::DefaultValue)
        );
        // A bool SetTrue flag not passed is DefaultValue (absent), not CommandLine.
        assert_eq!(
            matches.value_source("no_crawl"),
            Some(ValueSource::DefaultValue)
        );
        // from_arg_matches round-trips the same matches into a Cli (the two-step form main uses).
        let cli = Cli::from_arg_matches(&matches).expect("from_arg_matches");
        assert_eq!(cli.threads, 50);
    }
}
