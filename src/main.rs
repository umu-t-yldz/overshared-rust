//! overShared CLI entry point.

use anyhow::Context;
use clap::{CommandFactory, FromArgMatches};
use log::{info, warn};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use overshared::analysis::{self, AnalysisConfig};
use overshared::cli::Cli;
use overshared::config;
use overshared::content_rules;
use overshared::crawl;
use overshared::diff;
use overshared::discovery;
use overshared::dpapi_online;
use overshared::dpapi_resolve;
use overshared::insights;
use overshared::model::{Computer, FileEntry, RiskLevel, ScanResults, SecretFinding, Share};
use overshared::pipeline;
use overshared::posture;
use overshared::ratelimit::RateLimiter;
use overshared::report;
use overshared::resume;
use overshared::share_profile;
use overshared::smb::{self, SmbCredentials};

fn now() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_default_env()
        .filter_level(log::LevelFilter::Info)
        .format_timestamp(None)
        .init();

    // Parse in two steps so the raw `ArgMatches` survives: `value_source` then tells us which flags
    // the user set explicitly, which drives scan-profile precedence (explicit CLI > profile >
    // default). `get_matches()` keeps the exact help/version/parse-error-exit behavior of `parse()`.
    let matches = Cli::command().get_matches();
    // Preserve `Cli::parse()`'s error behavior: on a clap error, format it and exit with clap's
    // own status (2), not an anyhow Debug dump with exit 1. `clap::Error::exit` returns `!`.
    let mut cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    // Scan profile (`--config`): merge non-secret tuning options UNDER any explicit CLI flag. When
    // `--config` is absent none of this runs and behavior is byte-for-byte unchanged.
    if let Some(path) = cli.config.clone() {
        let profile = config::load_profile(&path)?;
        config::apply_profile(&mut cli, &profile, &|id| {
            matches.value_source(id) == Some(clap::parser::ValueSource::CommandLine)
        });
    }
    // Reject invalid flag combinations (e.g. --domains-file mixed with single-target selectors or
    // the realm-specific Kerberos flags). Every key validate() guards (--target/--host-file/
    // --local-path/--domain/--dc/--base-dn/--kerberos/--ticket/--aes-key/--domains-file) is in
    // EXCLUDED_KEYS, so the profile-able keys are orthogonal to these checks: the merge-then-validate
    // ordering is harmless, not load-bearing. The real guarantee that a profile can never touch a
    // selector or credential is EXCLUDED_KEYS in config.rs, which rejects those keys outright.
    cli.validate()?;

    // Kerberoasting is a distinct mode: enumerate SPN accounts, roast them, write the hashes, done.
    if cli.kerberoast {
        return run_kerberoast(&cli);
    }
    // AS-REP roasting: enumerate pre-auth-disabled accounts and roast them (no creds needed to roast).
    if cli.asrep_roast {
        return run_asrep_roast(&cli);
    }
    // Delegation discovery: enumerate accounts configured for Kerberos delegation.
    if cli.delegation {
        return run_delegation(&cli);
    }

    let started = now();

    // The rayon pool stays the home of CPU-bound secret parsing + content-rule hunting. It is
    // wrapped in an `Arc` so it can be cloned into the async per-host crawl tasks (which run secret
    // extraction on it) without changing the existing `&ThreadPool` call sites — deref coercion
    // from `&Arc<ThreadPool>` still yields one.
    let pool = Arc::new(
        rayon::ThreadPoolBuilder::new()
            .num_threads(cli.threads.max(1))
            .build()
            .context("building thread pool")?,
    );

    // Stages 1â€“3c: gather computers, shares, crawled files, and the secrets extracted from them â€”
    // offline from a local path, or over SMB (discovery â†’ reachability â†’ enumerate â†’ crawl â†’
    // extract). Secret extraction happens inside the gather step so the crawl checkpoint can
    // persist each host's recovered secrets (the in-session file bytes are never serialized).
    let (computers, shares, files, mut secrets) = match cli.local_path.clone() {
        Some(lp) => gather_local(&cli, &pool, &lp),
        None => gather_smb(&cli, &pool)?,
    };
    if !secrets.is_empty() {
        let n_plain = secrets.iter().filter(|s| s.decrypted).count();
        info!(
            "recovered {} secret(s) ({} plaintext) from crawled files",
            secrets.len(),
            n_plain
        );
    }

    // 3d. DPAPI auto-resolution: harvest crawled master-key files + a supplied credential to
    // decrypt DPAPI-encrypted findings (RDP / PSCredential blobs) in place. No-op without a
    // credential or a crawled master-key file.
    if !cli.no_secrets && !secrets.is_empty() {
        let cred = dpapi_resolve::DpapiCred {
            sid_override: cli.dpapi_sid.clone(),
            password: load_password(&cli)?,
            nt_hash: nt_hash_bytes(&cli),
        };
        // Local pass: harvest master-key files and unseal what the supplied credential can. The
        // summary is logged only when a credential was actually supplied (otherwise a bare harvest
        // count reads like a failed decrypt the operator never asked for).
        let (mut resolver, mut stats) = dpapi_resolve::build_resolver(&files, &cred);
        if cred.has_secret() {
            stats.decrypted = dpapi_resolve::apply_resolver(&resolver, &mut secrets);
            if stats.harvested > 0 || stats.decrypted > 0 {
                info!(
                    "DPAPI: harvested {} master-key file(s), unsealed {}, decrypted {} finding(s)",
                    stats.harvested, stats.unsealed, stats.decrypted
                );
            }
        }

        // 3e. Online (domain-wide) recovery (roadmap M-v2.3): for master keys no local credential
        // unsealed, ask the DC to decrypt their domain-backup key via MS-BKRP RESTORE.
        if cli.dpapi_backupkey {
            match online_dpapi_auth(&cli)? {
                Some(auth) => {
                    let pending = dpapi_resolve::pending_domain_keys(&files, &resolver);
                    if pending.is_empty() {
                        info!("DPAPI/BKRP: no unresolved domain-backed master keys to recover");
                    } else {
                        match dpapi_online::recover(&auth, &pending) {
                            Ok(recovered) => {
                                let extra = dpapi_resolve::apply_recovered(
                                    &mut resolver,
                                    &recovered,
                                    &mut secrets,
                                );
                                info!(
                                    "DPAPI/BKRP: DC recovered {} of {} master key(s), decrypted {extra} more finding(s)",
                                    recovered.len(),
                                    pending.len()
                                );
                            }
                            Err(e) => warn!("DPAPI/BKRP online recovery failed: {e:#}"),
                        }
                    }
                }
                None => warn!(
                    "--dpapi-backupkey needs --dc (the DC's Kerberos host/FQDN), --username, --password and --domain"
                ),
            }
        }
    }

    // 4. Analyze.
    let mut acfg = AnalysisConfig::default();
    if let Some(extra) = cli.extra_trustees.as_deref() {
        acfg.extra_trustees = extra
            .split(',')
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
    }
    let mut findings = analysis::analyze(&shares, &acfg);
    let exposure = analysis::analyze_secret_exposure(&shares, &secrets, &acfg);
    if !exposure.is_empty() {
        info!(
            "{} credential-exposure finding(s) (secret in broadly-readable share)",
            exposure.len()
        );
    }
    findings.extend(exposure);
    let tamper = analysis::analyze_writable_exposure(&shares, &files, &acfg);
    if !tamper.is_empty() {
        info!(
            "{} writable-exposure finding(s) (executable/script in a broadly-writable share)",
            tamper.len()
        );
    }
    findings.extend(tamper);
    let data_exp = analysis::analyze_data_exposure(&shares, &files, &acfg);
    if !data_exp.is_empty() {
        info!(
            "{} high-value data-exposure finding(s) (bulk-sensitive share readable by a broad trustee)",
            data_exp.len()
        );
    }
    findings.extend(data_exp);
    info!("{} finding(s)", findings.len());

    // 4b. Content-rule hunting beside the typed parsers (roadmap M-v2.2): built-in rules plus an
    // optional user TOML ruleset (`--rules`), skippable with `--no-content-rules`.
    let content_matches = if cli.no_content_rules {
        Vec::new()
    } else {
        let mut ruleset = sm_secrets::rules::RuleSet::builtin();
        if let Some(path) = cli.rules.as_deref() {
            match std::fs::read_to_string(path) {
                Ok(text) => match sm_secrets::rules::RuleSet::from_toml(&text) {
                    Ok(user) => {
                        let n = user.len();
                        ruleset.merge(user);
                        info!("loaded {n} content rule(s) from {}", path.display());
                    }
                    Err(e) => warn!("ignoring --rules {}: {e}", path.display()),
                },
                Err(e) => warn!("reading --rules {}: {e}", path.display()),
            }
        }
        let matches = pool.install(|| {
            content_rules::scan_files(&files, &ruleset, content_rules::DEFAULT_MAX_RULE_FILE)
        });
        if !matches.is_empty() {
            info!(
                "{} content-rule match(es) from {} rule(s)",
                matches.len(),
                ruleset.len()
            );
        }
        matches
    };

    // 5. Report.
    let mut results = ScanResults {
        domain: cli.domain.clone(),
        computers,
        shares,
        files,
        findings,
        secrets,
        content_matches,
        share_profiles: Vec::new(),
        started,
        finished: now(),
    };

    // Deterministic, offline per-share purpose + sensitivity profiles (share profiler, layer A).
    // Pure post-processing with no I/O; the deterministic base is always on. Runs before the
    // diff-baseline load and `insights::compute` so the profiles are part of `results` everywhere
    // downstream.
    //
    // By default the `NoopEnricher` is used: no evidence digest is built and no `enrichment` is
    // attached, so output stays byte-identical to the deterministic base. With `--llm-enrich` the
    // opt-in LLM backend is used instead. The API key is read ONLY from the OVERSHARED_LLM_API_KEY
    // env var here — never a CLI flag, never logged (we log only presence/absence, not the value).
    // A bad --llm-endpoint is a config error (not scan-time): we warn and fall back to the base.
    if cli.llm_enrich {
        let api_key = std::env::var("OVERSHARED_LLM_API_KEY").ok();
        let key_state = if api_key.is_some() { "present" } else { "none" };
        let cfg = overshared::enrich_llm::LlmConfig {
            endpoint: cli.llm_endpoint.clone().expect("validated present"),
            model: cli.llm_model.clone(),
            api_key,
            timeout: Duration::from_secs(cli.llm_timeout),
            max_shares: cli.llm_max_shares,
            max_tokens: 256,
        };
        match overshared::enrich_llm::LlmEnricher::new(cfg) {
            Ok(enricher) => {
                info!("LLM share enrichment enabled (API key {key_state})");
                results.share_profiles = share_profile::compute(&results, &enricher);
            }
            Err(e) => {
                warn!("LLM enrichment disabled (bad --llm-endpoint: {e}); deterministic base only");
                results.share_profiles =
                    share_profile::compute(&results, &share_profile::NoopEnricher);
            }
        }
    } else {
        results.share_profiles = share_profile::compute(&results, &share_profile::NoopEnricher);
    }
    if !results.share_profiles.is_empty() {
        info!("{} share profile(s)", results.share_profiles.len());
    }

    // Load the diff baseline BEFORE writing output: `--diff` may point at the same directory as
    // `--output`, and `write_all` would otherwise overwrite the baseline results.json with this
    // scan, turning the diff into current-vs-current. A missing/unreadable baseline is downgraded
    // to a skipped-diff warning here (never fatal).
    let diff_baseline = cli
        .diff
        .as_deref()
        .and_then(|p| match diff::load_baseline(p) {
            Ok(base) => Some(base),
            Err(e) => {
                warn!("scan diff skipped: {e:#}");
                None
            }
        });

    // Compute insights once and share it across the report, the CSV rollups, the posture score,
    // and the exec summary (the O(n) insight/fingerprint pass must not run more than once).
    let insights = insights::compute(&results);

    // Compute the share-exposure drift once (when a baseline was loaded) and reuse it for both the
    // HTML dashboard's Scan Diff tab and the scan-diff.{json,csv} artifacts below.
    let scan_diff = diff_baseline
        .as_ref()
        .map(|base| diff::diff(base, &results));

    report::write_all(&cli.output, &results, &insights, scan_diff.as_ref())
        .context("writing report")?;

    // Optional legacy-compatible export.
    match cli.compat.as_deref() {
        None => {}
        Some("phs") => {
            report::compat::write_phs(&cli.output, &results).context("writing PHS-compat CSVs")?;
            info!("wrote legacy PHS-compatible CSVs");
        }
        Some(other) => warn!("unknown --compat mode '{other}' (supported: phs); skipping"),
    }

    // Optional BloodHound CE OpenGraph export of the share edges (roadmap B1).
    if cli.bloodhound {
        match report::write_bloodhound(&cli.output, &results) {
            Ok((n, e)) => {
                info!(
                    "wrote BloodHound OpenGraph ({n} node(s), {e} edge(s)) to {}",
                    cli.output.join("bloodhound.json").display()
                );
                info!(
                    "wrote BloodHound node styling to {} (import once with POST /api/v2/custom-nodes)",
                    cli.output
                        .join(report::bloodhound::CUSTOM_NODES_FILE)
                        .display()
                );
            }
            Err(e) => warn!("writing BloodHound export failed: {e:#}"),
        }
    }

    // Share-exposure posture score + executive summary (roadmap D1). The score trend is the delta
    // against the diff baseline when one was supplied. Both the Markdown and the standalone,
    // print/email-friendly HTML twin are always written (either failing is non-fatal).
    let posture = posture::score(&insights);
    let trend = diff_baseline.as_ref().map(|base| {
        let base_score = posture::score(&insights::compute(base)).score;
        i16::from(posture.score) - i16::from(base_score)
    });
    let exec_md = posture::exec_summary(&posture, &insights, trend);
    let exec_path = cli.output.join("exec-summary.md");
    if let Err(e) = std::fs::write(&exec_path, &exec_md) {
        warn!("writing {}: {e}", exec_path.display());
    }
    let exec_html = posture::exec_summary_html(&posture, &insights, trend);
    let exec_html_path = cli.output.join("exec-summary.html");
    if let Err(e) = std::fs::write(&exec_html_path, &exec_html) {
        warn!("writing {}: {e}", exec_html_path.display());
    }

    // Optional drift diff against the previously-loaded baseline. The baseline was already loaded
    // above (a missing one is reported there) and the diff computed once before `write_all`; an
    // error here is a genuine write failure, not a skip.
    if let Some(d) = &scan_diff {
        if let Err(e) = run_scan_diff(d, &cli.output) {
            warn!("writing scan diff failed: {e:#}");
        }
    }

    println!("{}", posture::console_line(&posture, trend));
    print_risk_summary(&results);
    println!(
        "Done. {} finding(s), {} secret(s). Output written to {}",
        results.findings.len(),
        results.secrets.len(),
        cli.output.display()
    );

    // CI gate: exit non-zero when findings meet the requested severity threshold.
    if cli.fail_on.is_triggered(&results.findings) {
        warn!(
            "--fail-on {:?}: matching finding(s) present; exiting with status 2",
            cli.fail_on
        );
        std::process::exit(2);
    }
    Ok(())
}

/// Print a one-glance risk summary to the terminal so an operator does not have to open the
/// report to triage: severity breakdown, secrets, interesting files, and the most-exposed trustee.
fn print_risk_summary(r: &ScanResults) {
    let (mut high, mut write, mut read) = (0usize, 0usize, 0usize);
    for f in &r.findings {
        match f.risk {
            RiskLevel::HighRisk => high += 1,
            RiskLevel::ExcessiveWrite => write += 1,
            RiskLevel::ExcessiveRead => read += 1,
        }
    }
    let plaintext = r.secrets.iter().filter(|s| s.decrypted).count();
    let interesting = r.files.iter().filter(|f| f.interesting).count();

    // Most-exposed named trustee (by number of findings), ignoring the synthetic "(any)".
    let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for f in &r.findings {
        if f.identity != "(any)" {
            *counts.entry(f.identity.as_str()).or_default() += 1;
        }
    }
    let top = counts.into_iter().max_by_key(|(_, n)| *n);

    println!(
        "Risk: {high} high-risk, {write} excessive-write, {read} excessive-read | \
         {} secret(s) ({plaintext} plaintext) | {interesting} interesting file(s)",
        r.secrets.len(),
    );
    if let Some((ident, n)) = top {
        println!("Most-exposed trustee: '{ident}' ({n} share finding(s))");
    }
}

/// Persist a precomputed share-exposure drift diff of the current scan against the baseline (the
/// diff is computed once in `main`, before `write_all`, so pointing `--diff` at the `--output` dir
/// is safe). Writes `scan-diff.json` + `scan-diff.csv` into `output` and prints a one-line summary.
fn run_scan_diff(d: &diff::ScanDiff, output: &std::path::Path) -> anyhow::Result<()> {
    use std::io::Write;

    let json_path = output.join("scan-diff.json");
    let jf = std::fs::File::create(&json_path)
        .with_context(|| format!("creating {}", json_path.display()))?;
    let mut w = std::io::BufWriter::new(jf);
    serde_json::to_writer_pretty(&mut w, &d)
        .with_context(|| format!("writing {}", json_path.display()))?;
    // Flush explicitly so a late I/O error (e.g. disk full) is surfaced, not swallowed on drop.
    w.flush()
        .with_context(|| format!("flushing {}", json_path.display()))?;

    let csv_path = output.join("scan-diff.csv");
    if let Err(e) = std::fs::write(&csv_path, d.to_csv()) {
        // Keep the two artifacts consistent: if the CSV write fails after the JSON succeeded,
        // remove the now-orphaned JSON so a consumer never reads a stale/half-written diff set.
        let _ = std::fs::remove_file(&json_path);
        return Err(anyhow::Error::new(e).context(format!("writing {}", csv_path.display())));
    }

    println!("{}", d.summary_line());
    if d.is_unchanged() {
        println!("No share-exposure drift since {}.", d.baseline_finished);
    } else {
        info!("wrote scan diff to {}", json_path.display());
    }
    Ok(())
}

/// Build the interesting-file matcher, folding in any operator-supplied `--interesting-ext` /
/// `--interesting-name` patterns (comma-separated).
fn build_matcher(cli: &Cli) -> crawl::InterestingMatcher {
    let split = |o: &Option<String>| -> Vec<String> {
        o.as_deref()
            .map(|s| {
                s.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    };
    let ext = split(&cli.interesting_ext);
    let name = split(&cli.interesting_name);
    if ext.is_empty() && name.is_empty() {
        crawl::InterestingMatcher::default()
    } else {
        crawl::InterestingMatcher::with_custom(&ext, &name)
    }
}

/// Offline gather: crawl a local directory as a single pseudo-share (no network).
fn gather_local(
    cli: &Cli,
    pool: &Arc<rayon::ThreadPool>,
    lp: &std::path::Path,
) -> (
    Vec<Computer>,
    Vec<Share>,
    Vec<FileEntry>,
    Vec<SecretFinding>,
) {
    let share_name = lp
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "LOCAL".to_string());
    let mut computer = Computer::new("localhost");
    computer.reachable_445 = true;
    let share = Share {
        computer: "localhost".to_string(),
        name: share_name.clone(),
        path: Some(lp.to_string_lossy().to_string()),
        remark: Some("local path (offline scan)".to_string()),
        acls: Vec::new(),
    };
    let files = if cli.no_crawl {
        Vec::new()
    } else {
        let ccfg = crawl::CrawlConfig {
            max_depth: cli.max_depth,
            max_files_per_share: cli.max_files,
            ..Default::default()
        };
        let matcher = build_matcher(cli);
        pool.install(|| crawl::crawl_local(lp, "localhost", &share_name, &ccfg, &matcher))
    };
    info!(
        "local scan of {}: {} file(s)/folder(s)",
        lp.display(),
        files.len()
    );
    let secrets = scan_for_secrets(cli, pool, &files);
    (vec![computer], vec![share], files, secrets)
}

/// Extract secrets from a set of crawled files (bounded reads), honoring `--no-secrets`. Runs on
/// the configured rayon pool. The single place secret extraction is invoked, so every gather path
/// (local, OS-UNC crawl, pure-Rust per-host crawl) parses identically.
fn scan_for_secrets(
    cli: &Cli,
    pool: &rayon::ThreadPool,
    files: &[FileEntry],
) -> Vec<SecretFinding> {
    scan_files_on_pool(cli.no_secrets, pool, files)
}

/// Core of [`scan_for_secrets`], parameterised on the `--no-secrets` flag rather than the whole
/// `Cli`, so it can be invoked from an owned-capture async crawl task (which cannot borrow `cli`).
/// Behaviour is identical: honor `--no-secrets`, skip empty inputs, parse on the rayon pool.
fn scan_files_on_pool(
    no_secrets: bool,
    pool: &rayon::ThreadPool,
    files: &[FileEntry],
) -> Vec<SecretFinding> {
    if no_secrets || files.is_empty() {
        Vec::new()
    } else {
        pool.install(|| {
            overshared::secrets::scan_files(files, overshared::secrets::DEFAULT_MAX_SECRET_FILE)
        })
    }
}

/// Build the DC auth for online DPAPI recovery (`--dpapi-backupkey`) from the CLI, or `None` when
/// the required `--dc`/`--domain`/`--username`/`--password` are not all present.
fn online_dpapi_auth(cli: &Cli) -> anyhow::Result<Option<dpapi_online::DcAuth>> {
    let (Some(dc), Some(realm), Some(user)) = (
        cli.dc.as_deref().filter(|s| !s.is_empty()),
        cli.domain.as_deref().filter(|s| !s.is_empty()),
        cli.username.as_deref().filter(|s| !s.is_empty()),
    ) else {
        return Ok(None);
    };
    let Some(password) = load_password(cli)? else {
        return Ok(None);
    };
    // Bare account name (drop a DOMAIN\ prefix or @REALM suffix).
    let user = user.rsplit('\\').next().unwrap_or(user);
    let user = user.split('@').next().unwrap_or(user);
    Ok(Some(dpapi_online::DcAuth {
        dc: dc.to_string(),
        realm: realm.to_string(),
        username: user.to_string(),
        password,
    }))
}

/// SMB gather: AD/host discovery â†’ TCP/445 reachability â†’ share+ACL enumeration â†’ crawl.
/// Resolve the password from `--password` or the first line of `--password-file`.
fn load_password(cli: &Cli) -> anyhow::Result<Option<String>> {
    match (cli.password.clone(), cli.password_file.as_deref()) {
        (Some(p), _) => Ok(Some(p)),
        (None, Some(path)) => Ok(Some(
            std::fs::read_to_string(path)
                .with_context(|| format!("reading password file {}", path.display()))?
                .lines()
                .next()
                .unwrap_or("")
                .to_string(),
        )),
        (None, None) => Ok(None),
    }
}

/// Read the first line of a per-domain password file (mirrors the `--password-file` read in
/// [`load_password`]). The resolved password lives only in the returned local and in the per-shard
/// [`SmbCredentials`]; it is never stored in a [`discovery::DomainSpec`]/[`DomainCred`] nor logged.
/// Read lazily inside the shard so a bad path fails only that one domain.
fn first_line(path: &Path) -> anyhow::Result<String> {
    Ok(std::fs::read_to_string(path)
        .with_context(|| format!("reading password file {}", path.display()))?
        .lines()
        .next()
        .unwrap_or("")
        .to_string())
}

/// Resolve the effective username for one domain shard: the per-domain `--domains-file` username
/// when present, otherwise the global `--username`. Pure (no I/O, no secrets) so the four
/// present/absent combinations can be unit-tested. Passwords are resolved separately.
fn resolve_shard_user<'a>(
    spec_user: Option<&'a str>,
    global_user: Option<&'a str>,
) -> Option<&'a str> {
    spec_user.or(global_user)
}

/// Whether the run-wide (global) `--password`/`--password-file` must actually be read up front.
///
/// * A non-`--domains-file` run (single `--dc`/`--target`/host-list) always uses the global
///   credential, so `specs = None` → `true`.
/// * A `--domains-file` run needs it only when at least one spec lacks its own `password_file` and
///   so falls back to the global password; when EVERY spec overrides the password, the global one is
///   never used and must NOT be read (a missing/typo'd global `--password-file` must not abort an
///   all-override multi-domain run).
///
/// Pure (no I/O, no secrets) so the override/fallback combinations can be unit-tested.
fn needs_global_password(specs: Option<&[discovery::DomainSpec]>) -> bool {
    match specs {
        None => true,
        Some(specs) => specs.iter().any(|s| s.password_file.is_none()),
    }
}

/// Per-domain SMB/LDAP credential override from a `--domains-file` line. Holds only the username and
/// the PATH to a password file — never a resolved password — so it carries no secret even though it
/// is built from (and mirrors) [`discovery::DomainSpec`]. The password file is read lazily inside
/// the shard (see [`first_line`]) so a bad path fails only that one domain.
struct DomainCred {
    username: Option<String>,
    password_file: Option<PathBuf>,
}

/// Acquire a Kerberos TGT for `--kerberos` from `--username`/`--password` against the realm
/// (`--domain`) via the KDC (`--dc`, else `--target`). Returns a reusable [`KerberosAuth`] that
/// mints a `cifs/<host>` ticket per target. The username is reduced to its bare account
/// (`DOMAIN\user` / `user@REALM` both accepted).
fn build_kerberos_auth(
    cli: &Cli,
    password: Option<&str>,
) -> anyhow::Result<smb::pure::KerberosAuth> {
    // The KDC (to mint service tickets) is needed on every Kerberos path.
    let kdc = cli
        .dc
        .as_deref()
        .or(cli.target.as_deref())
        .filter(|k| !k.is_empty())
        .ok_or_else(|| anyhow::anyhow!("--kerberos requires --dc (the KDC) or --target"))?;

    // Pass-the-ticket: a .kirbi supplies the TGT directly (realm/user come from it) — no password,
    // no AS-REQ.
    if let Some(ticket_path) = cli.ticket.as_deref() {
        let raw = std::fs::read(ticket_path)
            .with_context(|| format!("reading ticket file {}", ticket_path.display()))?;
        let tgt = sm_krb::parse_kirbi(&raw)
            .map_err(|e| anyhow::anyhow!("parsing .kirbi {}: {e}", ticket_path.display()))?;
        info!(
            "pass-the-ticket: loaded TGT for {}@{} from {}",
            tgt.client,
            tgt.realm,
            ticket_path.display()
        );
        return Ok(smb::pure::KerberosAuth::from_tgt(tgt, kdc));
    }

    // Both the pass-the-key and password paths need the realm and the (bare) account name.
    let realm = cli
        .domain
        .as_deref()
        .filter(|d| !d.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("--kerberos requires --domain (the Kerberos realm, e.g. lab.local)")
        })?;
    let user_raw = cli
        .username
        .as_deref()
        .filter(|u| !u.is_empty())
        .ok_or_else(|| anyhow::anyhow!("--kerberos requires --username"))?;
    // Bare account name: drop a DOMAIN\ prefix or an @REALM suffix if present.
    let user = user_raw.rsplit('\\').next().unwrap_or(user_raw);
    let user = user.split('@').next().unwrap_or(user);

    // Pass-the-key: a dumped AES key stands in for the password (still one AS-REQ).
    if let Some(aes_hex) = cli.aes_key.as_deref() {
        let key = parse_aes_key(aes_hex)?;
        return smb::pure::KerberosAuth::acquire_with_key(kdc, realm, user, key);
    }

    // Password path: obtain a fresh TGT with an AS-REQ.
    let password =
        password.ok_or_else(|| anyhow::anyhow!("--kerberos requires --password (to get a TGT)"))?;
    smb::pure::KerberosAuth::acquire(kdc, realm, user, password)
}

/// Parse an `--aes-key` hex string (whitespace ignored) into a Kerberos AES key — 16 bytes (32 hex)
/// for AES128, 32 bytes (64 hex) for AES256.
fn parse_aes_key(hex: &str) -> anyhow::Result<sm_krb::Key> {
    let cleaned: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if !cleaned.len().is_multiple_of(2) {
        anyhow::bail!("--aes-key has an odd number of hex digits");
    }
    let bytes = (0..cleaned.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| anyhow::anyhow!("--aes-key is not valid hex"))?;
    let etype = match bytes.len() {
        16 => sm_krb::Etype::Aes128CtsHmacSha1_96,
        32 => sm_krb::Etype::Aes256CtsHmacSha1_96,
        n => anyhow::bail!("--aes-key must be 32 hex (AES128) or 64 hex (AES256), got {n} bytes"),
    };
    sm_krb::Key::new(etype, bytes).map_err(|e| anyhow::anyhow!("invalid AES key: {e}"))
}

/// Kerberoast mode: LDAP-enumerate accounts with an SPN, request a service ticket for each with the
/// Kerberos TGT, extract the crackable `$krb5tgs$` hash, and write them to `<output>/kerberoast.txt`
/// (also echoed to stdout). Runs instead of the share scan.
/// Choose the LDAP discovery transport from the CLI flags: a pure-Rust Kerberos GSS-SPNEGO sealed
/// bind over 389 when `--ldap-seal` is set, else the `ldap3` backend (plaintext 389 or `--ldaps`).
fn discovery_transport(cli: &Cli) -> discovery::ldap::DiscoveryTransport {
    if cli.ldap_seal {
        discovery::ldap::DiscoveryTransport::GssSeal
    } else {
        discovery::ldap::DiscoveryTransport::Ldap3 {
            tls: discovery::ldap::LdapTls {
                ldaps: cli.ldaps,
                insecure: cli.ldap_insecure,
            },
        }
    }
}

fn run_kerberoast(cli: &Cli) -> anyhow::Result<()> {
    let dc = cli
        .dc
        .as_deref()
        .or(cli.target.as_deref())
        .filter(|d| !d.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("--kerberoast requires --dc (the domain controller / KDC)")
        })?;
    let password = load_password(cli)?;

    // The Kerberos TGT that mints each roast ticket (password / --ticket / --aes-key).
    let kerb = build_kerberos_auth(cli, password.as_deref()).context("Kerberos authentication")?;

    // Enumerate SPN-bearing user accounts over LDAP (same bind as computer discovery).
    let accounts = discovery::ldap::discover_spn_accounts(
        dc,
        cli.domain.as_deref(),
        cli.base_dn.as_deref(),
        cli.username.as_deref(),
        password.as_deref(),
        discovery_transport(cli),
    )
    .context("LDAP SPN enumeration")?;
    info!("kerberoast: {} account(s) with an SPN", accounts.len());

    let realm = kerb.realm().to_string();
    let mut hashes = Vec::new();
    for acct in &accounts {
        // One ticket per account suffices to crack its password; use its first SPN.
        let spn = &acct.spns[0];
        match kerb.ticket_for_spn(spn) {
            Ok(st) => match sm_krb::krb5tgs_hash(&st.ticket, &acct.sam_account_name, &realm, spn) {
                Ok(h) => {
                    info!("roasted {} ({spn})", acct.sam_account_name);
                    hashes.push(h);
                }
                Err(e) => warn!("{} ({spn}): hash extract: {e}", acct.sam_account_name),
            },
            Err(e) => warn!("{} ({spn}): {e}", acct.sam_account_name),
        }
    }

    std::fs::create_dir_all(&cli.output)
        .with_context(|| format!("creating {}", cli.output.display()))?;
    let path = cli.output.join("kerberoast.txt");
    let body = if hashes.is_empty() {
        String::new()
    } else {
        format!("{}\n", hashes.join("\n"))
    };
    std::fs::write(&path, body).with_context(|| format!("writing {}", path.display()))?;
    info!(
        "kerberoast: wrote {} hash(es) to {}",
        hashes.len(),
        path.display()
    );
    for h in &hashes {
        println!("{h}");
    }
    Ok(())
}

/// Delegation discovery mode: LDAP-enumerate accounts configured for Kerberos delegation and write
/// them to `<output>/delegation.txt` (also echoed to stdout, one `name<TAB>kind<TAB>targets` row).
fn run_delegation(cli: &Cli) -> anyhow::Result<()> {
    let dc = cli
        .dc
        .as_deref()
        .or(cli.target.as_deref())
        .filter(|d| !d.is_empty())
        .ok_or_else(|| anyhow::anyhow!("--delegation requires --dc (the domain controller)"))?;
    if cli.domain.as_deref().filter(|d| !d.is_empty()).is_none() {
        anyhow::bail!("--delegation requires --domain (the AD domain)");
    }
    let password = load_password(cli)?;

    let accounts = discovery::ldap::discover_delegation(
        dc,
        cli.domain.as_deref(),
        cli.base_dn.as_deref(),
        cli.username.as_deref(),
        password.as_deref(),
        discovery_transport(cli),
    )
    .context("LDAP delegation enumeration")?;
    info!(
        "delegation: {} account(s) configured for delegation",
        accounts.len()
    );

    let mut lines = Vec::new();
    for a in &accounts {
        let targets = a.targets.join(",");
        info!(
            "delegation: {} ({}){}",
            a.sam_account_name,
            a.kind.label(),
            if targets.is_empty() {
                String::new()
            } else {
                format!(" -> {targets}")
            }
        );
        lines.push(format!(
            "{}\t{}\t{}",
            a.sam_account_name,
            a.kind.label(),
            targets
        ));
    }

    std::fs::create_dir_all(&cli.output)
        .with_context(|| format!("creating {}", cli.output.display()))?;
    let path = cli.output.join("delegation.txt");
    let body = if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    };
    std::fs::write(&path, body).with_context(|| format!("writing {}", path.display()))?;
    info!(
        "delegation: wrote {} row(s) to {}",
        lines.len(),
        path.display()
    );
    for l in &lines {
        println!("{l}");
    }
    Ok(())
}

/// AS-REP roast mode: LDAP-enumerate `DONT_REQ_PREAUTH` accounts, send a bare AS-REQ to each, and
/// write the crackable `$krb5asrep$` hashes to `<output>/asrep_roast.txt` (also echoed to stdout).
/// The roast needs no credentials; the LDAP bind (for enumeration) uses `--username`/`--password`.
fn run_asrep_roast(cli: &Cli) -> anyhow::Result<()> {
    let dc = cli
        .dc
        .as_deref()
        .or(cli.target.as_deref())
        .filter(|d| !d.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("--asrep-roast requires --dc (the domain controller / KDC)")
        })?;
    let realm = cli
        .domain
        .as_deref()
        .filter(|d| !d.is_empty())
        .ok_or_else(|| anyhow::anyhow!("--asrep-roast requires --domain (the Kerberos realm)"))?;
    let password = load_password(cli)?;

    // Targets: a supplied username list (no LDAP, no creds), else LDAP-enumerated pre-auth-disabled
    // accounts.
    let accounts = if let Some(list) = cli.userlist.as_deref() {
        let text = std::fs::read_to_string(list)
            .with_context(|| format!("reading userlist {}", list.display()))?;
        // Strip a leading UTF-8 BOM (Windows editors / PowerShell `Set-Content -Encoding utf8`
        // emit one). `\u{feff}` is not whitespace, so `trim()` leaves it and it would otherwise
        // corrupt the first line (a leading comment escapes the `#` filter; a username is mangled).
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let users: Vec<String> = text
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.to_string())
            .collect();
        info!(
            "asrep-roast: {} username(s) from {}",
            users.len(),
            list.display()
        );
        users
    } else {
        let found = discovery::ldap::discover_no_preauth_accounts(
            dc,
            cli.domain.as_deref(),
            cli.base_dn.as_deref(),
            cli.username.as_deref(),
            password.as_deref(),
            discovery_transport(cli),
        )
        .context("LDAP pre-auth-disabled enumeration")?;
        info!(
            "asrep-roast: {} account(s) with pre-auth disabled",
            found.len()
        );
        found
    };

    let mut hashes = Vec::new();
    for sam in &accounts {
        match sm_krb::as_rep_roast(dc, realm, sam) {
            Ok((etype, cipher)) => {
                match sm_krb::krb5asrep_hash(etype, sam, &realm.to_uppercase(), &cipher) {
                    Ok(h) => {
                        info!("asrep-roasted {sam} (etype {etype})");
                        hashes.push(h);
                    }
                    Err(e) => warn!("{sam}: hash extract: {e}"),
                }
            }
            Err(e) => warn!("{sam}: AS-REP roast: {e}"),
        }
    }

    std::fs::create_dir_all(&cli.output)
        .with_context(|| format!("creating {}", cli.output.display()))?;
    let path = cli.output.join("asrep_roast.txt");
    let body = if hashes.is_empty() {
        String::new()
    } else {
        format!("{}\n", hashes.join("\n"))
    };
    std::fs::write(&path, body).with_context(|| format!("writing {}", path.display()))?;
    info!(
        "asrep-roast: wrote {} hash(es) to {}",
        hashes.len(),
        path.display()
    );
    for h in &hashes {
        println!("{h}");
    }
    Ok(())
}

/// Parse the 16-byte NT/MD4 hash from `--nt-hash` (`LM:NT` or a bare 32-hex NT hash) for DPAPI
/// pass-the-hash key derivation. Returns `None` for anything that is not a 16-byte hex value.
fn nt_hash_bytes(cli: &Cli) -> Option<Vec<u8>> {
    let raw = cli.nt_hash.as_deref()?;
    let nt = raw.rsplit(':').next().unwrap_or(raw).trim();
    if nt.len() != 32 {
        return None;
    }
    (0..nt.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(nt.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Run-wide SMB objects built once and shared by reference across every domain shard (M-v2.5). The
/// rate limiter and resume checkpoints are global on purpose: sharing them keeps lockout accounting
/// and resume semantics identical to a single-domain run even when scanning many domains.
struct SmbShared {
    /// `Send + Sync` trait object; behind an `Arc` so each async enumerate task can own a clone.
    enumerator: Arc<dyn smb::ShareEnumerator>,
    /// Kerberos TGT (single-domain only; `--domains-file` forbids the realm-specific Kerberos flags).
    kerb: Option<smb::pure::KerberosAuth>,
    /// Credential for the pure-Rust session crawl, or `None` for the OS-UNC / caller-context path.
    pure_crawl_cred: Option<sm_auth::Credential>,
    /// `Mutex`-backed (`Send + Sync`); an `Arc` handle is cloned into each task. `acquire()` blocks,
    /// so it is only ever called inside `spawn_blocking`.
    limiter: Arc<RateLimiter>,
    /// `Mutex`-backed (`Send + Sync`); shared into the enumerate tasks behind an `Arc`.
    checkpoint: Arc<resume::Checkpoint>,
    /// `Mutex`-backed (`Send + Sync`); shared into the per-host crawl tasks behind an `Arc`.
    crawl_ckpt: Arc<resume::CrawlCheckpoint>,
}

/// Where one shard's target computers come from.
enum ShardSource<'a> {
    /// AD discovery against one DC (single- or multi-domain). `domain` / `base_dn` mirror the
    /// existing [`discovery::ldap::discover_computers`] optionals.
    Ldap {
        dc: &'a str,
        domain: Option<&'a str>,
        base_dn: Option<&'a str>,
    },
    /// An explicit `--target` / `--host-file` host list (no AD discovery).
    List,
}

/// Make a discovered host name domain-unique on a multi-domain (`--domains-file`) run, so two
/// domains that each contain a host with the same bare cn (dNSHostName absent, so `Computer.name`
/// fell back to the cn) do not collapse into one node — and cross-match each other's shares and
/// secrets — in the downstream joins (analysis exposure rules, BloodHound node ids, reachability,
/// insights, graph) that all key on the bare `computer` name.
///
/// Rule: a bare NetBIOS/cn name (no `.`) is qualified to its real FQDN in `domain`
/// (`FS01` + `alpha.local` -> `FS01.alpha.local`), which is both unique across domains and
/// connectable. A name that already contains a `.` is an FQDN — inherently unique, since an FQDN
/// embeds its own domain — and is returned unchanged (so a disjoint-namespace FQDN is never
/// mangled). Only the appended domain is case-folded (ASCII; Turkish-locale safe); the cn keeps its
/// discovered casing.
fn qualify_host(name: &str, domain: &str) -> String {
    if name.contains('.') {
        name.to_string()
    } else {
        format!("{}.{}", name, domain.to_ascii_lowercase())
    }
}

/// Gather one domain shard: discover (via `source`) -> filter reachable -> enumerate -> crawl,
/// reusing the run-wide [`SmbShared`] objects. `domain_tag` (the shard's AD domain, or `None` for a
/// single-domain / host-list run) tags each discovered [`Computer`] and keys the resume checkpoints:
/// `None` keeps the legacy host-only keying so pre-sharding checkpoint files and output match
/// byte-for-byte.
#[allow(clippy::type_complexity)]
fn gather_smb_one_domain(
    cli: &Cli,
    pool: &Arc<rayon::ThreadPool>,
    rt: &tokio::runtime::Runtime,
    source: ShardSource<'_>,
    domain_tag: Option<&str>,
    shard_cred: Option<&DomainCred>,
    shared: &SmbShared,
) -> anyhow::Result<(
    Vec<Computer>,
    Vec<Share>,
    Vec<FileEntry>,
    Vec<SecretFinding>,
)> {
    // Fan-outs below schedule each host's synchronous, runtime-spinning work in `spawn_blocking`
    // via `pipeline::run_bounded`, capped at `concurrency` in flight (matching the old rayon pool
    // size) and returned in input order. `domain_tag` is cloned to an owned `Option<String>` so it
    // can cross into the `'static` tasks; the keyed checkpoint calls take `.as_deref()` of it.
    let concurrency = cli.threads.max(1);
    let domain_tag_owned: Option<String> = domain_tag.map(str::to_string);

    // 0. Resolve this shard's SMB/LDAP identity. With NO per-domain override (`shard_cred` None —
    // single-domain, host-list, or a plain `--domains-file` line) every binding below falls back to
    // the run-wide shared objects, so that path is byte-for-byte unchanged. With an override, build
    // a per-shard credential + enumerator + crawl identity from the domain's own username / password
    // file: `eff_user` prefers the per-domain username over the global `--username`; the password is
    // read HERE (inside the shard) from the domain's password file, or the global credential when it
    // supplied only a username — so a bad password-file path fails only this one domain. The
    // resolved password lives only in the local `SmbCredentials` (and the objects built from it) and
    // is never stored in `DomainSpec`/`DomainCred` nor logged.
    let shard_override = match shard_cred {
        None => None,
        Some(dc) => {
            let eff_user = resolve_shard_user(dc.username.as_deref(), cli.username.as_deref())
                .map(str::to_string);
            let eff_pass = match &dc.password_file {
                Some(p) => Some(first_line(p)?),
                None => load_password(cli)?,
            };
            let creds = SmbCredentials {
                domain: None,
                username: eff_user.clone(),
                password: eff_pass.clone(),
                nt_hash: cli.nt_hash.clone(),
                force_pure: cli.pure,
            };
            let enumerator: Arc<dyn smb::ShareEnumerator> =
                Arc::from(smb::make_enumerator(creds.clone()).context("selecting SMB backend")?);
            let pure_crawl_cred =
                smb::pure_crawl_credential(&creds).context("selecting crawl identity")?;
            Some((eff_user, eff_pass, enumerator, pure_crawl_cred))
        }
    };
    // Effective discovery credentials, enumerator, and pure-crawl credential: the per-shard override
    // when present, else the run-wide shared bindings (the legacy direct reads).
    let (disc_user, disc_pass): (Option<&str>, Option<&str>) = match &shard_override {
        Some((u, p, _, _)) => (u.as_deref(), p.as_deref()),
        None => (cli.username.as_deref(), cli.password.as_deref()),
    };
    let enumerator_arc: &Arc<dyn smb::ShareEnumerator> = match &shard_override {
        Some((_, _, e, _)) => e,
        None => &shared.enumerator,
    };
    let pure_crawl_cred_ref: &Option<sm_auth::Credential> = match &shard_override {
        Some((_, _, _, c)) => c,
        None => &shared.pure_crawl_cred,
    };

    // 1. Build this shard's target computer list.
    let mut computers: Vec<Computer> = match source {
        ShardSource::List => {
            discovery::targets_from_list(cli.target.as_deref(), cli.host_file.as_deref())
                .context("reading target list")?
        }
        ShardSource::Ldap {
            dc,
            domain,
            base_dn,
        } => discovery::ldap::discover_computers(
            dc,
            domain,
            base_dn,
            disc_user,
            disc_pass,
            discovery_transport(cli),
        )
        .with_context(|| match domain_tag {
            Some(d) => format!("AD computer discovery ({d})"),
            None => "AD computer discovery".to_string(),
        })?,
    };
    // On a multi-domain run, tag every computer with its source domain so the merged report can
    // group by domain and the resume checkpoint keys per domain. Single-domain / host-list runs
    // leave `domain = None`, so their results.json / CSV output and checkpoint files are unchanged.
    if let Some(tag) = domain_tag {
        for c in &mut computers {
            // Qualify the host name to be domain-unique BEFORE reachability/enumeration, so the
            // enumerator stamps the now-unique name onto every Share/File/Secret and the downstream
            // joins stay correct with no further changes. See `qualify_host`.
            c.name = qualify_host(&c.name, tag);
            c.domain = Some(tag.to_string());
        }
        info!("[{tag}] discovered {} computer(s)", computers.len());
    } else {
        info!("discovered {} computer(s)", computers.len());
    }

    // 2. Filter to hosts reachable on TCP/445.
    let timeout = Duration::from_millis(cli.timeout_ms);
    if cli.no_port_filter {
        for c in &mut computers {
            c.reachable_445 = true;
        }
    } else {
        computers = rt.block_on(discovery::filter_reachable(concurrency, computers, timeout));
    }
    let reachable: Vec<Computer> = computers
        .iter()
        .filter(|c| c.reachable_445)
        .cloned()
        .collect();
    info!("{} host(s) reachable on 445", reachable.len());

    // 3. Enumerate shares + ACLs over the run-wide enumerator / limiter / checkpoint. Checkpoint
    // calls are keyed by `domain_tag` (None = legacy host-only key).
    // Enumerate each reachable host, at most `concurrency` connections in flight. `run_bounded`
    // preserves input order, so flattening the per-host share lists reproduces the previous
    // `par_iter().flat_map().collect()` ordering exactly. The per-host body (checkpoint
    // short-circuit, `limiter.acquire()`, `enumerator.enumerate`, record/warn) is unchanged; it
    // runs in `spawn_blocking` because it blocks and spins its own current-thread runtime.
    let host_names: Vec<String> = reachable.iter().map(|c| c.name.clone()).collect();
    let per_host_shares: Vec<Vec<Share>> =
        rt.block_on(pipeline::run_bounded(host_names, concurrency, |name| {
            let checkpoint = Arc::clone(&shared.checkpoint);
            let limiter = Arc::clone(&shared.limiter);
            let enumerator = Arc::clone(enumerator_arc);
            let domain_tag = domain_tag_owned.clone();
            async move {
                tokio::task::spawn_blocking(move || {
                    let domain_tag = domain_tag.as_deref();
                    // Already enumerated on a previous run: reuse the checkpointed shares, no connect.
                    if let Some(cached) = checkpoint.cached_shares_keyed(domain_tag, &name) {
                        return cached;
                    }
                    limiter.acquire();
                    match enumerator.enumerate(&name) {
                        Ok(s) => {
                            checkpoint.record_keyed(domain_tag, &name, &s);
                            s
                        }
                        // A failed host is intentionally not recorded, so a resume retries it.
                        Err(e) => {
                            warn!("{}: {}", name, e);
                            Vec::new()
                        }
                    }
                })
                .await
                .expect("enumerate task panicked")
            }
        }));
    let shares: Vec<Share> = per_host_shares.into_iter().flatten().collect();
    info!("enumerated {} share(s)", shares.len());

    // 3b/3c. Crawl readable shares for files / interesting files, then extract secrets. On the
    // pure-Rust path, both happen per host so the crawl checkpoint can persist each host's results.
    let (files, secrets): (Vec<FileEntry>, Vec<SecretFinding>) = if cli.no_crawl {
        (Vec::new(), Vec::new())
    } else {
        let mut ccfg = crawl::CrawlConfig {
            max_depth: cli.max_depth,
            max_files_per_share: cli.max_files,
            want_acls: cli.file_acls,
            ..Default::default()
        };
        if cli.crawl_admin {
            ccfg = ccfg.with_admin_shares();
        }
        let matcher = build_matcher(cli);

        let (files, secrets): (Vec<FileEntry>, Vec<SecretFinding>) = if shared.kerb.is_some()
            || pure_crawl_cred_ref.is_some()
        {
            // Pure-Rust session (Kerberos ticket, or NTLM credential / pass-the-hash): walk and
            // read each host's shares over the authenticated SMB session (as the remote identity),
            // reading secret-candidate files in-session, then extract secrets from that host's bytes
            // immediately so they can be checkpointed.
            use std::collections::BTreeMap;
            let mut by_host: BTreeMap<&str, Vec<String>> = BTreeMap::new();
            for s in &shares {
                by_host
                    .entry(s.computer.as_str())
                    .or_default()
                    .push(s.name.clone());
            }
            let groups: Vec<(String, Vec<String>)> = by_host
                .into_iter()
                .map(|(h, n)| (h.to_string(), n))
                .collect();
            // One task per host, at most `concurrency` in flight; `run_bounded` keeps input order,
            // so concatenating the results matches the previous `par_iter().map().collect()` order.
            // Each host's body (checkpoint short-circuit, `limiter.acquire()`, kerberos-vs-cred
            // crawl, secret extraction on the rayon pool, `crawl_ckpt.record_keyed`) is unchanged; it
            // runs in `spawn_blocking` because the crawl blocks and spins its own current-thread
            // runtime. Owned captures (no `&cli`): `no_secrets`, a cloned rayon pool handle, the
            // `CrawlConfig`/matcher/kerb/cred clones, and `domain_tag` as an owned `Option<String>`.
            let no_secrets = cli.no_secrets;
            let per_host: Vec<(Vec<FileEntry>, Vec<SecretFinding>)> = rt.block_on(
                pipeline::run_bounded(groups, concurrency, |(host, names)| {
                    let crawl_ckpt = Arc::clone(&shared.crawl_ckpt);
                    let limiter = Arc::clone(&shared.limiter);
                    let pool = Arc::clone(pool);
                    let ccfg = ccfg.clone();
                    let matcher = matcher.clone();
                    let kerb = shared.kerb.clone();
                    let pure_crawl_cred = pure_crawl_cred_ref.clone();
                    let domain_tag = domain_tag_owned.clone();
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let domain_tag = domain_tag.as_deref();
                            // Crawled in a previous run: reuse stored files + secrets, no connect.
                            if let Some(cached) = crawl_ckpt.cached_keyed(domain_tag, &host) {
                                return cached;
                            }
                            limiter.acquire();
                            let crawled = if let Some(ka) = kerb.as_ref() {
                                smb::pure::crawl_host_files_kerberos(
                                    &host, ka, &names, &ccfg, &matcher,
                                )
                            } else {
                                let cred = pure_crawl_cred.as_ref().expect("pure crawl credential");
                                smb::pure::crawl_host_files(&host, cred, &names, &ccfg, &matcher)
                            };
                            match crawled {
                                Ok(f) => {
                                    let s = scan_files_on_pool(no_secrets, &pool, &f);
                                    crawl_ckpt.record_keyed(domain_tag, &host, &f, &s);
                                    (f, s)
                                }
                                // A failed host is not recorded, so a resume retries it.
                                Err(e) => {
                                    warn!("{host}: crawl: {e}");
                                    (Vec::new(), Vec::new())
                                }
                            }
                        })
                        .await
                        .expect("crawl task panicked")
                    }
                }),
            );
            let mut files = Vec::new();
            let mut secrets = Vec::new();
            for (f, s) in per_host {
                files.extend(f);
                secrets.extend(s);
            }
            (files, secrets)
        } else {
            // Caller-context backends (Windows-native / libsmbclient): crawl via the OS UNC layer,
            // then extract secrets by reading from the UNC path on demand (no crawl checkpoint —
            // the live filesystem is re-read on resume, unlike the pure path's in-session bytes).
            // One task per share, at most `concurrency` in flight; `run_bounded` keeps input order,
            // so flattening reproduces the previous `par_iter().flat_map().collect()` ordering. No
            // `limiter.acquire()` here — the native path never throttled the OS-UNC crawl. The
            // single trailing `scan_for_secrets` over all files is preserved unchanged.
            let share_targets: Vec<(String, String)> = shares
                .iter()
                .map(|s| (s.computer.clone(), s.name.clone()))
                .collect();
            let per_share: Vec<Vec<FileEntry>> = rt.block_on(pipeline::run_bounded(
                share_targets,
                concurrency,
                |(computer, name)| {
                    let ccfg = ccfg.clone();
                    let matcher = matcher.clone();
                    async move {
                        tokio::task::spawn_blocking(move || {
                            crawl::crawl_share(&computer, &name, &ccfg, &matcher)
                        })
                        .await
                        .expect("crawl_share task panicked")
                    }
                },
            ));
            let files: Vec<FileEntry> = per_share.into_iter().flatten().collect();
            let secrets = scan_for_secrets(cli, pool, &files);
            (files, secrets)
        };
        let n_interesting = files.iter().filter(|f| f.interesting).count();
        info!(
            "crawled {} file(s)/folder(s), {} interesting",
            files.len(),
            n_interesting
        );
        (files, secrets)
    };

    Ok((computers, shares, files, secrets))
}

#[allow(clippy::type_complexity)]
fn gather_smb(
    cli: &Cli,
    pool: &Arc<rayon::ThreadPool>,
) -> anyhow::Result<(
    Vec<Computer>,
    Vec<Share>,
    Vec<FileEntry>,
    Vec<SecretFinding>,
)> {
    // Parse the `--domains-file` specs ONCE, up front, so we can decide whether the global password
    // is even needed before building the shared enumerator, and reuse them in the per-domain loop
    // below (`None` for every non-`--domains-file` run).
    let domain_specs = match cli.domains_file.as_deref() {
        Some(df) => Some(
            discovery::domains_from_file(df)
                .with_context(|| format!("reading --domains-file {}", df.display()))?,
        ),
        None => None,
    };

    // Build the run-wide shared objects ONCE, up front, and reuse them for every domain shard.
    // Only read the global `--password`/`--password-file` when a shard will actually use it (see
    // `needs_global_password`): a non-`--domains-file` run always does, preserving byte-for-byte the
    // old behavior, while a `--domains-file` run in which EVERY spec supplies its own password_file
    // skips the fallible read entirely — so a missing/typo'd global `--password-file` no longer
    // aborts an all-override multi-domain run. The shared enumerator built from a `None` global
    // password is harmless there because every shard overrides it and it is never invoked.
    let password = if needs_global_password(domain_specs.as_deref()) {
        load_password(cli)?
    } else {
        None
    };
    // Kerberos (`--kerberos`): acquire one TGT up front (a single AS-REQ) and reuse it to mint a
    // `cifs/<host>` service ticket per target, so no password crosses the SMB wire. When active it
    // drives both the enumerate and crawl paths via the pure-Rust backend. `--domains-file` forbids
    // the Kerberos flags (a TGT is realm-specific; validated in `Cli::validate`), so a multi-domain
    // run always leaves this `None`.
    let kerb: Option<smb::pure::KerberosAuth> =
        if cli.kerberos || cli.ticket.is_some() || cli.aes_key.is_some() {
            Some(build_kerberos_auth(cli, password.as_deref()).context("Kerberos authentication")?)
        } else {
            None
        };
    // SMB auth identity: the global --username/--password, with --domain as the realm. Under
    // --domains-file, --domain is forbidden (validated), so this is None and the realm is derived
    // from the username itself: SmbCredentials::principal() parses a `DOMAIN\user` / `user@REALM`
    // username and ignores the `domain` field whenever one is present, so no per-domain derivation
    // of the SMB domain is needed (the v1 multi-domain path uses one credential for all domains).
    let creds = SmbCredentials {
        domain: cli.domain.clone(),
        username: cli.username.clone(),
        password: password.clone(),
        nt_hash: cli.nt_hash.clone(),
        force_pure: cli.pure,
    };
    // Decide, from the same routing as the enumerator, whether to crawl over the pure-Rust SMB
    // session (explicit creds / --pure) or fall back to the OS UNC layer (caller-context backends).
    // Kerberos crawls over its own ticket path, so it leaves this `None`.
    let pure_crawl_cred = if kerb.is_some() {
        None
    } else {
        smb::pure_crawl_credential(&creds).context("selecting crawl identity")?
    };
    let enumerator: Box<dyn smb::ShareEnumerator> = if let Some(ka) = &kerb {
        Box::new(smb::pure::PureRustEnumerator::new_kerberos(ka.clone()))
    } else {
        smb::make_enumerator(creds).context("selecting SMB backend")?
    };
    info!("SMB backend: {}", enumerator.backend_name());

    // Optional connection-rate throttle shared across all workers and all domains (0 = unlimited).
    let limiter = RateLimiter::per_second(cli.rate_limit);
    if cli.rate_limit > 0.0 {
        info!(
            "rate limit: {:.3} new SMB connection(s)/sec",
            cli.rate_limit
        );
    }

    // Optional enumeration checkpoint: skip hosts already enumerated in a previous run and append
    // each host's shares as it completes, so an interrupted scan can resume cheaply. Keyed per
    // domain on a multi-domain run (host-only on single-domain, for legacy compatibility).
    let checkpoint = match cli.resume.as_deref() {
        Some(path) => resume::Checkpoint::open(path)
            .with_context(|| format!("opening resume checkpoint {}", path.display()))?,
        None => resume::Checkpoint::disabled(),
    };
    if checkpoint.cached_count() > 0 {
        info!(
            "resume: {} host(s) already enumerated, skipping",
            checkpoint.cached_count()
        );
    }

    // Crawl-phase checkpoint (sibling `<--resume>.crawl` file): per-host crawled files + the
    // secrets extracted from them, so a resumed scan skips re-crawling a completed host while still
    // reporting its secrets. Scoped to the pure-Rust crawl path.
    let crawl_ckpt = match cli.resume.as_deref() {
        Some(path) => {
            let cp = resume::crawl_path(path);
            resume::CrawlCheckpoint::open(&cp)
                .with_context(|| format!("opening crawl resume checkpoint {}", cp.display()))?
        }
        None => resume::CrawlCheckpoint::disabled(),
    };
    if crawl_ckpt.cached_count() > 0 {
        info!(
            "resume: {} host(s) already crawled, skipping crawl + secret extraction",
            crawl_ckpt.cached_count()
        );
    }

    // Auth-ordering note: the shared credential / Kerberos TGT and enumerator above are built ONCE,
    // up front — before any per-domain discovery — and reused for every shard. The pre-sharding
    // single-domain path ran discovery first; building the one shared TGT/credential ahead of all
    // shards is intentional (not lazy per shard) and does not change single-domain behavior.
    let shared = SmbShared {
        enumerator: Arc::from(enumerator),
        kerb,
        pure_crawl_cred,
        limiter: Arc::new(limiter),
        checkpoint: Arc::new(checkpoint),
        crawl_ckpt: Arc::new(crawl_ckpt),
    };

    // One multi-threaded tokio runtime drives the per-host/per-share I/O fan-outs for EVERY domain
    // shard (built once here, reused across shards, dropped when `gather_smb` returns). Scoped to
    // this function on purpose: `main()` must have no active runtime when DPAPI online recovery
    // later builds its own current-thread runtime, so this one is never installed as a global guard.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        // Match the old rayon pool's exact-thread-count behavior at high `--threads`: the fan-out
        // peak is `concurrency` blocking tasks (reachability/enumerate/crawl phases run
        // sequentially), so keep at least that many blocking threads, never below tokio's 512 default.
        .max_blocking_threads(cli.threads.max(1).max(512))
        .build()
        .context("building tokio runtime")?;

    // Run each domain shard SEQUENTIALLY with per-domain error isolation, then concatenate the
    // results into one merged run. Sequential on purpose: the RateLimiter is global/shared so
    // concurrent domains would serialize on it anyway; the inner bounded fan-out already saturates
    // the available concurrency; and sequential keeps lockout accounting identical to a
    // single-domain run — the smallest change that scales to many domains.
    let mut all_computers = Vec::new();
    let mut all_shares = Vec::new();
    let mut all_files = Vec::new();
    let mut all_secrets = Vec::new();

    if let (Some(df), Some(specs)) = (cli.domains_file.as_deref(), domain_specs) {
        // Multi-domain: one shard per `domain[,dc[,base_dn]]` entry, each tagged with its domain.
        // `specs` was parsed up front (see `domain_specs`); `df` / `domain_specs` are always both
        // `Some` or both `None`.
        if specs.is_empty() {
            anyhow::bail!("--domains-file {} contained no domains", df.display());
        }
        info!("multi-domain scan: {} domain(s)", specs.len());
        let mut succeeded = 0usize;
        for spec in &specs {
            let source = ShardSource::Ldap {
                dc: &spec.dc,
                domain: Some(spec.domain.as_str()),
                base_dn: spec.base_dn.as_deref(),
            };
            // A per-domain credential override is built only when the line actually supplies a
            // username and/or password file; a plain domain line leaves this `None` so the shard
            // reuses the run-wide shared enumerator / credential, byte-for-byte identical to before.
            let shard_cred = if spec.username.is_some() || spec.password_file.is_some() {
                Some(DomainCred {
                    username: spec.username.clone(),
                    password_file: spec.password_file.clone(),
                })
            } else {
                None
            };
            match gather_smb_one_domain(
                cli,
                pool,
                &rt,
                source,
                Some(&spec.domain),
                shard_cred.as_ref(),
                &shared,
            ) {
                Ok((c, s, f, sec)) => {
                    succeeded += 1;
                    all_computers.extend(c);
                    all_shares.extend(s);
                    all_files.extend(f);
                    all_secrets.extend(sec);
                }
                // Per-domain isolation: one domain's failure (bad DC, bind error, …) is logged and
                // the scan moves on to the next domain rather than aborting the whole run.
                Err(e) => warn!("domain {}: {e:#}", spec.domain),
            }
        }
        // ...but if EVERY domain errored, don't silently write an empty report with exit 0 — fail
        // the whole run so the tool exits non-zero (a single-domain run's lone error already
        // propagates today; this restores the same contract for the multi-domain path).
        if succeeded == 0 {
            anyhow::bail!("all {} domain(s) failed; see warnings above", specs.len());
        }
    } else if cli.target.is_some() || cli.host_file.is_some() {
        // Host list (no AD discovery). Precedence matches the pre-sharding code: a list wins over
        // --dc. `domain_tag = None` -> computers untagged, checkpoints keyed by host only (legacy).
        let (c, s, f, sec) =
            gather_smb_one_domain(cli, pool, &rt, ShardSource::List, None, None, &shared)?;
        all_computers.extend(c);
        all_shares.extend(s);
        all_files.extend(f);
        all_secrets.extend(sec);
    } else if let Some(dc) = cli.dc.as_deref() {
        // Single AD domain. `domain_tag = None` so legacy checkpoint files match and results.json /
        // CSV output is byte-for-byte unchanged.
        let source = ShardSource::Ldap {
            dc,
            domain: cli.domain.as_deref(),
            base_dn: cli.base_dn.as_deref(),
        };
        let (c, s, f, sec) = gather_smb_one_domain(cli, pool, &rt, source, None, None, &shared)?;
        all_computers.extend(c);
        all_shares.extend(s);
        all_files.extend(f);
        all_secrets.extend(sec);
    } else {
        anyhow::bail!(
            "provide --target / --host-file, --local-path, --dc with --domain, or --domains-file"
        );
    }

    Ok((all_computers, all_shares, all_files, all_secrets))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_aes_key_accepts_aes128_and_aes256() {
        let k128 = parse_aes_key(&"ab".repeat(16)).unwrap();
        assert_eq!(k128.etype, sm_krb::Etype::Aes128CtsHmacSha1_96);
        assert_eq!(k128.bytes.len(), 16);

        // Whitespace (e.g. pasted in groups) is ignored; 64 hex → AES256.
        let k256 = parse_aes_key(
            "00112233 44556677 8899aabb ccddeeff 00112233 44556677 8899aabb ccddeeff",
        )
        .unwrap();
        assert_eq!(k256.etype, sm_krb::Etype::Aes256CtsHmacSha1_96);
        assert_eq!(k256.bytes.len(), 32);
        assert_eq!(k256.bytes[0], 0x00);
        assert_eq!(k256.bytes[31], 0xff);
    }

    #[test]
    fn parse_aes_key_rejects_bad_input() {
        // Wrong length (not 16 or 32 bytes).
        assert!(parse_aes_key(&"aa".repeat(20)).is_err());
        // Odd number of hex digits.
        assert!(parse_aes_key("abc").is_err());
        // Non-hex characters.
        assert!(parse_aes_key(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn resolve_shard_user_prefers_per_domain_then_global() {
        // Per-domain username wins over the global --username.
        assert_eq!(
            resolve_shard_user(Some("CORP\\svc"), Some("GLOBAL\\u")),
            Some("CORP\\svc")
        );
        // Per-domain username, no global.
        assert_eq!(
            resolve_shard_user(Some("CORP\\svc"), None),
            Some("CORP\\svc")
        );
        // No per-domain username → fall back to the global --username.
        assert_eq!(
            resolve_shard_user(None, Some("GLOBAL\\u")),
            Some("GLOBAL\\u")
        );
        // Neither supplied → None (anonymous / caller context).
        assert_eq!(resolve_shard_user(None, None), None);
    }

    #[test]
    fn needs_global_password_only_when_a_shard_falls_back() {
        let spec = |pw: Option<&str>| discovery::DomainSpec {
            domain: "corp.local".into(),
            dc: "dc01".into(),
            base_dn: None,
            username: Some("CORP\\svc".into()),
            password_file: pw.map(PathBuf::from),
        };
        // A non-`--domains-file` run always uses the global credential.
        assert!(needs_global_password(None));
        // Every spec supplies its own password_file → global password never used.
        let all_override = [spec(Some("a.txt")), spec(Some("b.txt"))];
        assert!(!needs_global_password(Some(&all_override)));
        // At least one spec lacks a password_file → it falls back to the global password.
        let mixed = [spec(Some("a.txt")), spec(None)];
        assert!(needs_global_password(Some(&mixed)));
        // An empty spec list has no fallback shard, so the global password is not read.
        let empty: [discovery::DomainSpec; 0] = [];
        assert!(!needs_global_password(Some(&empty)));
    }

    #[test]
    fn qualify_host_makes_bare_names_domain_unique() {
        // Bare cn -> cn.<domain>, with ONLY the domain case-folded (the cn keeps its casing).
        assert_eq!(qualify_host("FS01", "ALPHA.Local"), "FS01.alpha.local");
        assert_eq!(qualify_host("fs01", "beta.local"), "fs01.beta.local");
        // Already an FQDN (contains '.') -> returned unchanged, so a disjoint-namespace FQDN is
        // never mangled (no second domain appended, no case change).
        assert_eq!(
            qualify_host("web.corp.example", "alpha.local"),
            "web.corp.example"
        );
        assert_eq!(
            qualify_host("FS01.alpha.local", "alpha.local"),
            "FS01.alpha.local"
        );
        // The same bare cn in two domains qualifies to two distinct, connectable FQDNs.
        assert_ne!(
            qualify_host("FS01", "alpha.local"),
            qualify_host("FS01", "beta.local"),
        );
    }

    /// Multi-domain merge: two shards that each discover the SAME bare host "FS01" are qualified
    /// per domain (exactly as `gather_smb_one_domain` does) to distinct FQDNs, then concatenated as
    /// `gather_smb` merges them — both hosts are retained with distinct names, their shares key on
    /// those distinct names (no conflation), and insights roll up to 2 domains.
    #[test]
    fn multidomain_shards_merge_without_conflation() {
        type Shard = (
            Vec<Computer>,
            Vec<Share>,
            Vec<FileEntry>,
            Vec<SecretFinding>,
        );
        // Mirror gather_smb_one_domain's per-domain qualification + tagging.
        let computer = |name: &str, domain: &str| {
            let mut c = Computer::new(qualify_host(name, domain));
            c.domain = Some(domain.to_string());
            c.reachable_445 = true;
            c
        };
        // The enumerator stamps the (now-qualified) host name onto each Share.
        let share = |host: &str, domain: &str, name: &str| Share {
            computer: qualify_host(host, domain),
            name: name.into(),
            path: None,
            remark: None,
            acls: vec![],
        };
        // "FS01" appears in both domains — qualification must make them distinct, not collapse them.
        let shard_a: Shard = (
            vec![computer("FS01", "alpha.local")],
            vec![share("FS01", "alpha.local", "data")],
            vec![],
            vec![],
        );
        let shard_b: Shard = (
            vec![computer("FS01", "beta.local")],
            vec![share("FS01", "beta.local", "pub")],
            vec![],
            vec![],
        );

        // Concatenate exactly as gather_smb does across shards.
        let (mut c, mut s, mut f, mut sec) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for (sc, ss, sf, ssec) in [shard_a, shard_b] {
            c.extend(sc);
            s.extend(ss);
            f.extend(sf);
            sec.extend(ssec);
        }
        assert_eq!(c.len(), 2, "both FS01 computers retained");
        // Qualified to distinct FQDNs, so the two hosts do not conflate.
        let names: std::collections::HashSet<_> = c.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(
            names,
            ["FS01.alpha.local", "FS01.beta.local"]
                .into_iter()
                .collect(),
            "bare FS01 qualified to two distinct FQDNs"
        );
        // Each share now keys on its domain-unique host, so shares/secrets cannot cross-match.
        let share_hosts: std::collections::HashSet<_> =
            s.iter().map(|x| x.computer.as_str()).collect();
        assert_eq!(share_hosts.len(), 2, "shares reference distinct hosts");
        let domains: std::collections::HashSet<_> =
            c.iter().filter_map(|x| x.domain.as_deref()).collect();
        assert_eq!(domains.len(), 2, "computers tagged per domain");

        let results = ScanResults {
            computers: c,
            shares: s,
            files: f,
            secrets: sec,
            ..Default::default()
        };
        let ins = insights::compute(&results);
        assert_eq!(ins.domain_rollup.len(), 2, "two domains in the rollup");
    }
}
