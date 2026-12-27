//! Command-line interface.

use crate::analysis::FailOn;
use clap::Parser;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "overshared",
    version,
    about = "Cross-platform SMB share discovery and risk analysis",
    long_about = None
)]
pub struct Cli {
    /// Domain controller host/IP for LDAP-based computer discovery.
    #[arg(long)]
    pub dc: Option<String>,

    /// AD domain (e.g. demo.local); used to derive the LDAP search base.
    #[arg(long)]
    pub domain: Option<String>,

    /// Explicit LDAP base DN (overrides --domain derivation).
    #[arg(long)]
    pub base_dn: Option<String>,

    /// Use LDAPS (TLS on port 636) for discovery. Required against a modern DC, which rejects an
    /// unsigned simple bind on 389 (`strongerAuthRequired`).
    #[arg(long, default_value_t = false)]
    pub ldaps: bool,

    /// Accept an untrusted/self-signed LDAPS server certificate (lab / internal-CA DCs). Only
    /// meaningful with `--ldaps`.
    #[arg(long, default_value_t = false)]
    pub ldap_insecure: bool,

    /// Bind LDAP discovery with a pure-Rust Kerberos GSS-SPNEGO sign+seal over plaintext 389 — no
    /// LDAPS / server certificate needed, where a hardened DC otherwise refuses an unsigned 389
    /// bind. Requires `--username` + `--password` + `--domain` (+ `--dc`); applies to AD computer
    /// discovery and the `--kerberoast` / `--asrep-roast` / `--delegation` enumerations.
    #[arg(long, default_value_t = false)]
    pub ldap_seal: bool,

    /// Username for LDAP/SMB authentication.
    #[arg(long, short = 'u')]
    pub username: Option<String>,

    /// Password for LDAP/SMB authentication.
    #[arg(long, short = 'p')]
    pub password: Option<String>,

    /// Read the SMB password from a file (first line); keeps it off the process args.
    #[arg(long)]
    pub password_file: Option<PathBuf>,

    /// NT hash (or `LM:NT`) for pass-the-hash SMB auth (routes to the pure-Rust backend).
    #[arg(long)]
    pub nt_hash: Option<String>,

    /// Force the pure-Rust SMB backend (cross-platform; required for pass-the-hash / remote auth).
    #[arg(long, default_value_t = false)]
    pub pure: bool,

    /// Authenticate with pure-Rust Kerberos instead of NTLM (no password on the SMB wire). Needs
    /// `--username`/`--password` + `--domain` (the realm); the KDC is `--dc` or the target. Targets
    /// must be reachable by the SPN hostname (e.g. host.domain), not a bare IP.
    #[arg(long, default_value_t = false)]
    pub kerberos: bool,

    /// Pass-the-ticket: use a `.kirbi` TGT (Rubeus/mimikatz `KRB-CRED`, raw or base64) instead of a
    /// password. Implies `--kerberos`; realm/user come from the ticket, so only `--dc`/`--target`
    /// (the KDC) is still needed. No password crosses the wire and no AS-REQ is made.
    #[arg(long, value_name = "FILE")]
    pub ticket: Option<PathBuf>,

    /// Pass-the-key: authenticate with a dumped AES Kerberos key (32 hex = AES128, 64 hex = AES256)
    /// instead of a password. Implies `--kerberos`; needs `--username` + `--domain` (realm) and
    /// `--dc`/`--target` (the KDC). The key does an AS-REQ but never crosses the SMB wire.
    #[arg(long, value_name = "HEX")]
    pub aes_key: Option<String>,

    /// Kerberoast: LDAP-enumerate domain accounts with an SPN, request a service ticket for each,
    /// and write the crackable `$krb5tgs$` hashes (hashcat/john) to `<output>/kerberoast.txt`
    /// instead of running a share scan. Needs `--dc` + `--domain` and Kerberos auth material
    /// (`--password`, `--ticket`, or `--aes-key`); `--username`/`--password` also bind LDAP.
    #[arg(long, default_value_t = false)]
    pub kerberoast: bool,

    /// AS-REP roast: LDAP-enumerate accounts with pre-auth disabled (`DONT_REQ_PREAUTH`) and write
    /// their crackable `$krb5asrep$` hashes (hashcat 18200) to `<output>/asrep_roast.txt` instead of
    /// a share scan. The roast itself needs no credentials; `--dc` + `--domain` + an LDAP bind
    /// (`--username`/`--password`, `--ldaps`) are needed only to enumerate the targets — or supply
    /// `--userlist` to skip LDAP and spray a username file with no credentials at all.
    #[arg(long, default_value_t = false)]
    pub asrep_roast: bool,

    /// Username list (one per line; `#` comments and blanks ignored) to AS-REP roast directly,
    /// instead of LDAP enumeration. With `--asrep-roast` this needs only `--dc` + `--domain` and no
    /// credentials — the classic unauthenticated AS-REP spray.
    #[arg(long, value_name = "FILE")]
    pub userlist: Option<PathBuf>,

    /// Kerberos delegation discovery: LDAP-enumerate accounts configured for unconstrained,
    /// constrained (± protocol transition), or resource-based (RBCD) delegation — a top AD
    /// privilege-escalation surface — and write them to `<output>/delegation.txt` instead of a
    /// share scan. Needs `--dc` + `--domain` and an LDAP bind (`--username`/`--password`, `--ldaps`).
    #[arg(long, default_value_t = false)]
    pub delegation: bool,

    /// Offline mode: crawl a local directory (a mounted/copied share) instead of connecting over
    /// SMB. Runs the full secrets + insights + report pipeline with no network.
    #[arg(long)]
    pub local_path: Option<PathBuf>,

    /// Single target host (skips AD discovery).
    #[arg(long)]
    pub target: Option<String>,

    /// File of target hosts, one per line (skips AD discovery).
    #[arg(long)]
    pub host_file: Option<PathBuf>,

    /// Scan multiple AD domains in one invocation ("domain sharding", M-v2.5). The file lists one
    /// `domain[,dc[,base_dn[,username[,password_file]]]]` per line (`#` comments and blank lines
    /// ignored); each domain is discovered and scanned with the existing per-domain pipeline and
    /// merged into one report. The optional per-domain `username`/`password_file` fields exist only
    /// when the base DN is written QUOTED (`"DC=corp,DC=local"`, or `""` for none) — an unquoted base
    /// DN keeps the legacy whole-remainder meaning. `password_file` is a PATH to a file whose first
    /// line is the password (never an inline password); like `--password-file`, restrict its
    /// permissions, as it is the only plaintext at rest. A domain that omits either field falls back
    /// to the global `--username`/`--password`(`--password-file`). Mutually exclusive with
    /// --target/--host-file/--local-path/--domain/--dc/--base-dn and with the realm-specific Kerberos
    /// flags (--kerberos/--ticket/--aes-key).
    #[arg(long, value_name = "FILE")]
    pub domains_file: Option<PathBuf>,

    /// Output directory for CSV files and the HTML report.
    #[arg(long, short = 'o', default_value = "overshared-output")]
    pub output: PathBuf,

    /// Load non-secret scan-tuning options from a TOML scan profile. Explicit CLI args override
    /// the profile; the profile overrides built-in defaults. EXCEPT: a boolean flag enabled by the
    /// profile cannot be disabled on the command line (the flags have no `--no-<flag>` negation) —
    /// edit the profile to turn it off. Carries NO credentials or targets (those keys are rejected).
    /// See README for the key list.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Number of concurrent workers for port/share checks.
    #[arg(long, default_value_t = 50)]
    pub threads: usize,

    /// TCP connect timeout in milliseconds for the 445 reachability check.
    #[arg(long, default_value_t = 3000)]
    pub timeout_ms: u64,

    /// Additional trustee names to treat as excessive (comma-separated).
    #[arg(long)]
    pub extra_trustees: Option<String>,

    /// Skip the TCP/445 reachability filter (enumerate every discovered host).
    #[arg(long, default_value_t = false)]
    pub no_port_filter: bool,

    /// Do not crawl readable shares for files / interesting files.
    #[arg(long, default_value_t = false)]
    pub no_crawl: bool,

    /// Do not scan crawled files for secrets/credentials.
    #[arg(long, default_value_t = false)]
    pub no_secrets: bool,

    /// Load additional content-hunting rules from this TOML file, merged with the built-in ruleset
    /// (M-v2.2). Each `[[rule]]` has an `id`, `severity` (high/medium/low/info), and any of
    /// `extensions`/`name_any`/`path_any`/`content_any`/`content_all`/`min_entropy`. Matches are
    /// written to `content-matches.csv`.
    #[arg(long, value_name = "FILE")]
    pub rules: Option<PathBuf>,

    /// Disable the content-rule engine (built-in + `--rules`); only the typed secret parsers run.
    #[arg(long, default_value_t = false)]
    pub no_content_rules: bool,

    /// Also crawl the admin/default shares (C$, ADMIN$) — only useful with admin credentials,
    /// and walks the whole OS drive, so it is off by default. IPC$ is still never crawled.
    #[arg(long, default_value_t = false)]
    pub crawl_admin: bool,

    /// Collect per-object NTFS ACLs (owner/group/DACL) for each crawled file and directory
    /// (pure-Rust SMB path only). Adds one QUERY_INFO round-trip per object and a batched LSAT SID
    /// lookup per host, so it is off by default; when set, owner/group columns appear in the file
    /// CSV/HTML and a long-format `file-acls.csv` (plus a "File ACLs" dashboard tab) is produced.
    #[arg(long, default_value_t = false)]
    pub file_acls: bool,

    /// Extra file extensions to treat as interesting (comma-separated, e.g. `dwg,rvt`).
    #[arg(long)]
    pub interesting_ext: Option<String>,

    /// Extra file-name substrings to treat as interesting (comma-separated, e.g. `projectx,merger`).
    #[arg(long)]
    pub interesting_name: Option<String>,

    /// Also emit legacy PowerHuntShares-compatible CSVs (`phs`) alongside the modern output,
    /// so existing workflows keep working.
    #[arg(long, value_name = "MODE")]
    pub compat: Option<String>,

    /// Maximum directory depth when crawling shares.
    #[arg(long, default_value_t = 3)]
    pub max_depth: usize,

    /// Maximum number of files recorded per share while crawling.
    #[arg(long, default_value_t = 10_000)]
    pub max_files: usize,

    /// Exit with a non-zero status (2) if findings at or above this severity exist, for CI gating.
    #[arg(long, value_enum, default_value_t = FailOn::None)]
    pub fail_on: FailOn,

    /// Throttle new SMB connections to at most this many per second across all workers, to avoid
    /// tripping detection or account lockout on large scans (0 = unlimited).
    #[arg(long, default_value_t = 0.0)]
    pub rate_limit: f64,

    /// Checkpoint enumerated hosts to this file and resume from it: a re-run skips the hosts already
    /// enumerated (the connect+auth step is the slow, lockout-sensitive part of a large scan). The
    /// file is newline-delimited JSON, created if absent and appended to as the scan progresses.
    #[arg(long, value_name = "FILE")]
    pub resume: Option<PathBuf>,

    /// Account SID to use when auto-decrypting DPAPI secrets, if a harvested master-key file's path
    /// carries none. DPAPI auto-resolution runs when a password / NT hash is supplied and a DPAPI
    /// master-key file was crawled (needs `--crawl-admin` or a crawled user profile).
    #[arg(long, value_name = "SID")]
    pub dpapi_sid: Option<String>,

    /// Recover DPAPI master keys that no supplied credential can unseal by asking the domain
    /// controller to decrypt their domain-backup key via MS-BKRP (`BackuprKey` RESTORE over a
    /// Kerberos-sealed pipe). Needs `--dc` (the DC's Kerberos SPN host/FQDN, not an IP),
    /// `--username`, `--password`, and `--domain` (the realm). For authorized assessment of a
    /// domain you control.
    #[arg(long, default_value_t = false)]
    pub dpapi_backupkey: bool,

    /// Also emit a BloodHound CE OpenGraph JSON (`bloodhound.json`) of the share edges —
    /// Computer→Share (hosts) and Trustee→Share (CanRead/CanWrite) — for ingest into BloodHound.
    /// Trustees are keyed by SID (pure-Rust backend) so they align with existing AD principal
    /// nodes. Share nodes carry the sensitivity signal (sensitive flag + interesting/secret/content
    /// counts + role) and access edges carry `via` (direct-ace/broad-group) and `sensitive`; counts
    /// only, never secret values. Share-assessment data only; no SharpHound-style AD collection.
    /// Also writes `bloodhound-custom-nodes.json` (Font Awesome icon/color definitions for the
    /// custom node kinds) to be POSTed once to `/api/v2/custom-nodes` to style them in BloodHound CE.
    #[arg(long, default_value_t = false)]
    pub bloodhound: bool,

    /// Diff this scan against a previous run to surface share-exposure drift: new/removed shares,
    /// ACE changes, and newly-exposed or remediated findings/secrets. Give a prior run's
    /// `results.json` or its output directory. Writes `scan-diff.json` + `scan-diff.csv` into the
    /// output directory, adds a Scan Diff tab to the HTML dashboard, and prints a one-line summary.
    /// A missing baseline is skipped (not an error).
    #[arg(long, value_name = "PATH")]
    pub diff: Option<PathBuf>,

    /// Opt-in: enrich finished share profiles via an OpenAI-compatible chat-completions endpoint
    /// (local ollama/llama.cpp, or a BYO remote). OFF by default; the default build makes no network
    /// calls. Only REDACTED share evidence (names/paths/counts — never secret values or content) is
    /// sent. The API key, if any, comes from the OVERSHARED_LLM_API_KEY env var, never a flag.
    #[arg(long, default_value_t = false)]
    pub llm_enrich: bool,

    /// Endpoint base URL for --llm-enrich (e.g. http://127.0.0.1:11434 or https://api.example/v1).
    #[arg(long, value_name = "URL")]
    pub llm_endpoint: Option<String>,

    /// Model name to request with --llm-enrich (must match the served model).
    #[arg(long, value_name = "NAME", default_value = "gpt-4o-mini")]
    pub llm_model: String,

    /// Per-request connect/read/write timeout in seconds for --llm-enrich.
    #[arg(long, default_value_t = 30)]
    pub llm_timeout: u64,

    /// Cap on how many shares to enrich with --llm-enrich (bounds cost), in scan order.
    #[arg(long, default_value_t = 40)]
    pub llm_max_shares: usize,
}

impl Cli {
    /// Validate `--domains-file` mutual-exclusions (multi-domain sharding, M-v2.5). It supplies each
    /// domain/DC/base-DN itself, so it cannot be combined with the single-target/-domain selectors;
    /// and because a Kerberos TGT is realm-specific, the multi-domain path forbids the Kerberos flags
    /// (it authenticates with NTLM/password credentials). Every other global flag
    /// (`--username`/`--password`/`--nt-hash`, LDAP transport, `--threads`, `--rate-limit`,
    /// `--output`, crawl/secret/rule flags, `--resume`, `--diff`, `--bloodhound`, `--fail-on`)
    /// applies across all domains — the global `--username`/`--password` are used for every domain
    /// unless a domain supplies its own credentials in the file. A no-op unless `--domains-file` is
    /// set.
    pub fn validate(&self) -> anyhow::Result<()> {
        // Opt-in LLM enrichment needs an endpoint. Checked BEFORE the --domains-file early return so
        // it always runs, regardless of which scan mode is selected. (The endpoint URL FORMAT is
        // validated later in `enrich_llm::LlmEnricher::new`, whose failure is non-fatal.)
        if self.llm_enrich && self.llm_endpoint.is_none() {
            anyhow::bail!("--llm-enrich requires --llm-endpoint <url>");
        }
        // A zero timeout makes `connect_timeout` / `set_read_timeout` error, silently disabling all
        // enrichment, so reject it outright. Kept above the --domains-file early return so it fires
        // regardless of scan mode.
        if self.llm_enrich && self.llm_timeout == 0 {
            anyhow::bail!("--llm-timeout must be at least 1 second");
        }
        if self.domains_file.is_none() {
            return Ok(());
        }
        let mut selectors = Vec::new();
        if self.target.is_some() {
            selectors.push("--target");
        }
        if self.host_file.is_some() {
            selectors.push("--host-file");
        }
        if self.local_path.is_some() {
            selectors.push("--local-path");
        }
        if self.domain.is_some() {
            selectors.push("--domain");
        }
        if self.dc.is_some() {
            selectors.push("--dc");
        }
        if self.base_dn.is_some() {
            selectors.push("--base-dn");
        }
        if !selectors.is_empty() {
            anyhow::bail!(
                "--domains-file cannot be combined with {} (the domains file supplies each domain, DC and base DN)",
                selectors.join(", ")
            );
        }
        let mut kerb = Vec::new();
        if self.kerberos {
            kerb.push("--kerberos");
        }
        if self.ticket.is_some() {
            kerb.push("--ticket");
        }
        if self.aes_key.is_some() {
            kerb.push("--aes-key");
        }
        if !kerb.is_empty() {
            anyhow::bail!(
                "--domains-file cannot be combined with {} (a Kerberos TGT is realm-specific; v1 multi-domain uses NTLM/password auth for all domains)",
                kerb.join(", ")
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn llm_enrich_requires_endpoint_even_without_domains_file() {
        // The check is hoisted ABOVE the --domains-file early return, so it fires on a plain run.
        let cli = Cli::try_parse_from(["overshared", "--target", "fs01", "--llm-enrich"]).unwrap();
        let err = cli.validate().unwrap_err();
        assert!(
            err.to_string()
                .contains("--llm-enrich requires --llm-endpoint"),
            "message was: {err}"
        );
    }

    #[test]
    fn llm_enrich_with_endpoint_validates() {
        let cli = Cli::try_parse_from([
            "overshared",
            "--target",
            "fs01",
            "--llm-enrich",
            "--llm-endpoint",
            "http://127.0.0.1:11434",
        ])
        .unwrap();
        assert!(cli.validate().is_ok());
    }

    #[test]
    fn llm_disabled_needs_no_endpoint() {
        let cli = Cli::try_parse_from(["overshared", "--target", "fs01"]).unwrap();
        assert!(cli.validate().is_ok());
    }

    #[test]
    fn llm_enrich_rejects_zero_timeout() {
        let cli = Cli::try_parse_from([
            "overshared",
            "--target",
            "fs01",
            "--llm-enrich",
            "--llm-endpoint",
            "http://127.0.0.1:11434",
            "--llm-timeout",
            "0",
        ])
        .unwrap();
        let err = cli.validate().unwrap_err();
        assert!(
            err.to_string()
                .contains("--llm-timeout must be at least 1 second"),
            "message was: {err}"
        );
    }
}
