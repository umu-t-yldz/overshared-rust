//! Opt-in LLM enrichment backend for the share profiler (layer B/C). OFF by default; the default
//! build makes NO network calls. Plugs into the existing [`ShareEnricher`] seam; the deterministic
//! base ([`crate::share_profile`]) is unaffected.
//!
//! # What is sent
//!
//! When enabled (`--llm-enrich --llm-endpoint <url>`), the ONLY data this backend sends is the
//! REDACTED [`ShareEvidence`] digest plus a handful of [`ShareProfile`] scalar fields (names, path
//! remark, counts, extensions, directory names, sample *relative* paths, interesting-file category
//! counts, secret *kinds* (never values), and content-rule (id, severity, count) summaries). It
//! NEVER sends secret VALUES or file CONTENTS — those are structurally unreachable from here (see
//! [`build_user_content`]). NOTE: the share / host / directory / file NAMES and the sample relative
//! PATHS that ARE sent MAY themselves contain usernames or PII (e.g. a user-profiles / home share,
//! where directory names are account names); the model needs those names to classify the share's
//! purpose.
//!
//! # Safety posture
//!
//! * Best-effort: every network / TLS / HTTP / parse failure returns `None` and emits a single
//!   `warn!`. [`LlmEnricher::enrich`] never returns a `Result`, never panics, and never aborts a
//!   scan.
//! * The API key is read in `main` from the `OVERSHARED_LLM_API_KEY` env var ONLY — never a CLI
//!   flag, never logged. [`LlmConfig`] deliberately does not derive `Debug`, so a `{:?}` can never
//!   leak the key.
//! * Connect / read / write timeouts, a ~1 MiB response cap, a one-time external-egress `warn!`
//!   when the endpoint host is not loopback, and an atomic per-run call cap (`--llm-max-shares`).
//! * TLS uses native-tls DEFAULT certificate validation; there is no insecure-skip in v1.
//!
//! All string / header matching is ASCII/ordinal only (`eq_ignore_ascii_case` /
//! `to_ascii_lowercase`), never culture-sensitive case folding, so it is Turkish-locale safe.

use crate::model::{Enrichment, ShareProfile};
use crate::share_profile::{ShareEnricher, ShareEvidence};
use log::warn;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

/// Configuration for the opt-in LLM enricher. Built in `main` from the CLI flags plus the
/// `OVERSHARED_LLM_API_KEY` env var.
///
/// NOTE: this type intentionally does NOT derive `Debug`. `api_key` is secret material, so a
/// `{:?}` must never be able to print it. If a debug representation is ever needed, add a MANUAL
/// `Debug` impl that redacts `api_key`.
pub struct LlmConfig {
    /// `--llm-endpoint` (scheme://host[:port][/path]).
    pub endpoint: String,
    /// `--llm-model`; must match the model the endpoint actually serves.
    pub model: String,
    /// From the `OVERSHARED_LLM_API_KEY` env var ONLY — never a CLI flag, never logged.
    pub api_key: Option<String>,
    /// `--llm-timeout` as a duration (connect + read + write).
    pub timeout: Duration,
    /// `--llm-max-shares`: per-run cap on how many shares are enriched (bounds cost).
    pub max_shares: usize,
    /// Internal small response-token cap (not a CLI flag).
    pub max_tokens: u32,
}

/// The opt-in LLM [`ShareEnricher`]. Holds the parsed endpoint, the per-run call budget, and a
/// one-shot egress-warning latch.
pub struct LlmEnricher {
    model: String,
    api_key: Option<String>,
    timeout: Duration,
    max_tokens: u32,
    url: http::ParsedUrl,
    /// Remaining per-run call budget; atomically reserved per `enrich` attempt, floors at 0.
    remaining: AtomicUsize,
    /// Set once the external-egress warning has been emitted.
    egress_warned: AtomicBool,
}

impl LlmEnricher {
    /// Build from CLI flags + env key. Validates/parses the endpoint URL and the model name. An
    /// `Err` here is a *config* error (surfaced in `main`, which falls back to the deterministic
    /// base), NOT a scan-time failure.
    pub fn new(cfg: LlmConfig) -> anyhow::Result<Self> {
        if cfg.model.trim().is_empty() {
            anyhow::bail!("--llm-model must not be empty");
        }
        let url = http::parse_url(&cfg.endpoint)?;
        Ok(LlmEnricher {
            model: cfg.model,
            api_key: cfg.api_key,
            timeout: cfg.timeout,
            max_tokens: cfg.max_tokens,
            url,
            remaining: AtomicUsize::new(cfg.max_shares),
            egress_warned: AtomicBool::new(false),
        })
    }

    /// Reserve one unit of the per-run call budget. Returns `false` once the budget is exhausted.
    /// Atomic and floors at 0, so it is safe under the (currently sequential) `compute` loop and
    /// any future parallelism.
    fn try_reserve(&self) -> bool {
        let mut cur = self.remaining.load(Ordering::SeqCst);
        loop {
            if cur == 0 {
                return false;
            }
            match self.remaining.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Emit the external-egress warning exactly once, and only when the endpoint host is not
    /// loopback. Guarded by an atomic compare-exchange so concurrent callers warn at most once.
    fn maybe_warn_egress(&self) {
        if is_loopback_host(&self.url.host) {
            return;
        }
        if self
            .egress_warned
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            warn!(
                "llm enrich: sending REDACTED share metadata (names, paths, extensions, counts — \
                 which may include usernames in directory/path names) to external endpoint host \
                 `{}`; no secret values or file contents are sent",
                self.url.host
            );
        }
    }
}

impl ShareEnricher for LlmEnricher {
    fn name(&self) -> &'static str {
        "llm"
    }

    fn wants_evidence(&self) -> bool {
        true
    }

    /// Best-effort enrichment for one share. KNOWN LIMITATION: the per-run cap applies in
    /// `r.shares` iteration order (the seam hands enrichers one share at a time), so it is a
    /// first-N-by-scan-order cap, NOT a true highest-sensitivity top-N. Empty / zero-sensitivity
    /// shares are early-skipped so they do not consume the budget.
    fn enrich(&self, profile: &ShareProfile, ev: &ShareEvidence<'_>) -> Option<Enrichment> {
        // Nothing to characterize — skip before spending any budget or making any call.
        if profile.sensitivity == 0 || ev.file_count == 0 {
            return None;
        }
        // Reserve one unit of the per-run call budget (atomic; floors at 0).
        if !self.try_reserve() {
            return None;
        }
        // One-time warning when data will leave the local host.
        self.maybe_warn_egress();

        // Build the request body. SAFETY (brief §d/4a): the user content is assembled SOLELY from
        // the already-redacted `ShareEvidence` digest and `ShareProfile` scalar fields — there is
        // no access to `SecretFinding`, usernames, or `FileEntry::content` from here, so a secret
        // value or file content can never be sent.
        let user_content = build_user_content(profile, ev);
        let request = build_request_body(&self.model, self.max_tokens, &user_content);
        let body = match serde_json::to_vec(&request) {
            Ok(b) => b,
            Err(e) => {
                warn!("llm enrich: serializing request: {e}");
                return None;
            }
        };

        let raw = match http::post_json(&self.url, &body, self.api_key.as_deref(), self.timeout) {
            Ok(r) => r,
            Err(e) => {
                warn!("llm enrich: {e}");
                return None;
            }
        };

        let (labels, note) = match parse_completion(&raw) {
            Some(parsed) => parsed,
            None => {
                warn!("llm enrich: could not parse a labels/note object from the response");
                return None;
            }
        };
        if labels.is_empty() && note.is_none() {
            return None;
        }
        Some(Enrichment {
            source: format!("llm:{}", self.model),
            labels,
            note,
        })
    }
}

/// True when `host` is a loopback literal: `localhost`, or any IP in `127.0.0.0/8` or `::1` (via the
/// stdlib [`std::net::IpAddr::is_loopback`], so e.g. `127.0.0.2` is correctly loopback). Used to
/// decide whether the one-time external-egress warning is needed. The `localhost` check is ASCII
/// only (Turkish-locale safe); IP literals are parsed, never case-folded.
fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    // Strip IPv6 brackets if present, then parse and defer to the stdlib loopback check.
    let ip = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    ip.parse::<std::net::IpAddr>()
        .map(|addr| addr.is_loopback())
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Prompts + request/response JSON
// ---------------------------------------------------------------------------

/// Fixed system prompt. Describes the redacted-only data surface and pins the strict-JSON contract.
const SYSTEM_PROMPT: &str = "You are a security analyst labeling a network file share from REDACTED metadata only (names, counts, file extensions, directory names, sample relative paths, and category/secret-kind counts — never file contents). Infer the share's likely business purpose/role and note any notable data-sensitivity concerns. Respond with STRICT JSON only, no prose and no code fences, exactly: {\"labels\":[\"...\"],\"note\":\"...\"}. labels: 1-5 short tokens. note: one concise sentence (<=200 chars). If unsure, return an empty labels array and a brief note.";

/// Build the user-message content: a compact JSON object of REDACTED evidence + profile scalars.
///
/// SAFETY (brief §d/4a): every field below is drawn only from the redacted [`ShareEvidence`] digest
/// or a [`ShareProfile`] scalar. There is deliberately no access to secret values, usernames, or
/// file contents here.
fn build_user_content(profile: &ShareProfile, ev: &ShareEvidence<'_>) -> String {
    let obj = serde_json::json!({
        "share_name": ev.share.name,
        "remark": ev.share.remark,
        "file_count": ev.file_count,
        "total_bytes": ev.total_bytes,
        "top_extensions": ev.top_extensions,
        "top_level_dirs": ev.top_level_dirs,
        "sample_paths": ev.sample_paths,
        "interesting_categories": ev.interesting_categories,
        "secret_kinds": ev.secret_kinds,
        "content_rules": ev.content_rules,
        "deterministic_purpose": profile.purpose,
        "sensitivity": profile.sensitivity,
    });
    obj.to_string()
}

/// Build the OpenAI-compatible chat-completions request body.
fn build_request_body(model: &str, max_tokens: u32, user_content: &str) -> serde_json::Value {
    serde_json::json!({
        "model": model,
        "temperature": 0,
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_content},
        ],
    })
}

/// The `{labels, note}` object the model is asked to return.
#[derive(serde::Deserialize)]
struct LabelNote {
    #[serde(default)]
    labels: Option<Vec<String>>,
    #[serde(default)]
    note: Option<String>,
}

/// Parse an OpenAI-style completion body into `(labels, note)`. Navigates
/// `choices[0].message.content`, then TOLERANTLY extracts the first balanced JSON object from that
/// content (it may be wrapped in prose or ``` fences) and parses it. Labels are trimmed, empties
/// dropped, and clamped to 5; the note is trimmed and clamped to 200 chars. Any failure → `None`.
fn parse_completion(raw: &str) -> Option<(Vec<String>, Option<String>)> {
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    let content = v
        .get("choices")?
        .get(0)?
        .get("message")?
        .get("content")?
        .as_str()?;
    let slice = extract_first_json_object(content)?;
    let parsed: LabelNote = serde_json::from_str(slice).ok()?;

    let labels: Vec<String> = parsed
        .labels
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .take(5)
        .collect();

    let note = parsed
        .note
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .map(|n| {
            if n.chars().count() > 200 {
                n.chars().take(200).collect()
            } else {
                n
            }
        });

    Some((labels, note))
}

/// Return the first balanced `{...}` slice in `s`, scanning with a brace-depth counter that ignores
/// braces inside JSON strings (and escaped quotes). Returns `None` if there is no balanced object.
/// Slice boundaries fall on `{`/`}` (ASCII), so the returned `&str` is always on char boundaries.
fn extract_first_json_object(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    let start = bytes.iter().position(|&b| b == b'{')?;
    let mut depth: i32 = 0;
    let mut in_str = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate().skip(start) {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&s[start..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Hand-rolled blocking HTTP/1.1 JSON client
// ---------------------------------------------------------------------------

/// Minimal blocking HTTP/1.1 JSON client over `std::net` (plain TCP) or native-tls (HTTPS). Scoped
/// to this module. No external HTTP crate (`reqwest`/`ureq`/`hyper`) and no `url` crate — URL
/// parsing is hand-rolled here. The client always sends `Connection: close`.
mod http {
    use native_tls::TlsStream;
    use std::io::{Read, Write};
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::Duration;

    /// A ~1 MiB cap on the whole response (headers + body) to bound memory against a hostile or
    /// runaway endpoint.
    const MAX_RESPONSE: usize = 1024 * 1024;

    /// A parsed endpoint URL.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ParsedUrl {
        pub https: bool,
        pub host: String,
        pub port: u16,
        /// The request-line path (already resolved to a chat-completions path).
        pub path: String,
    }

    /// Parse `scheme://authority[/path][?query][#frag]`. `http` → port 80, `https` → port 443;
    /// any other scheme is an error. IPv6 authorities (`[::1]:8080`) are supported.
    pub fn parse_url(url: &str) -> anyhow::Result<ParsedUrl> {
        let (scheme, rest) = url.split_once("://").ok_or_else(|| {
            anyhow::anyhow!("endpoint URL missing scheme (http:// or https://): {url}")
        })?;
        let https = if scheme.eq_ignore_ascii_case("https") {
            true
        } else if scheme.eq_ignore_ascii_case("http") {
            false
        } else {
            anyhow::bail!("unsupported URL scheme `{scheme}` (only http/https)");
        };

        // Authority runs up to the first '/', '?' or '#'; the remainder is the path.
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let raw_path = &rest[auth_end..];
        if authority.is_empty() {
            anyhow::bail!("endpoint URL missing host: {url}");
        }

        let (host, port) = split_host_port(authority, https)?;
        let path = resolve_path(raw_path);
        Ok(ParsedUrl {
            https,
            host,
            port,
            path,
        })
    }

    /// Split an authority into `(host, port)`, guarding IPv6 literals in brackets. A missing port
    /// defaults to the scheme default (80/443). An invalid port is an error.
    fn split_host_port(authority: &str, https: bool) -> anyhow::Result<(String, u16)> {
        let default_port = if https { 443 } else { 80 };
        if let Some(after_open) = authority.strip_prefix('[') {
            // IPv6: [addr] or [addr]:port.
            let close = after_open
                .find(']')
                .ok_or_else(|| anyhow::anyhow!("malformed IPv6 authority `{authority}`"))?;
            let host = &after_open[..close];
            let tail = &after_open[close + 1..];
            let port = if let Some(p) = tail.strip_prefix(':') {
                p.parse::<u16>()
                    .map_err(|_| anyhow::anyhow!("bad port in `{authority}`"))?
            } else if tail.is_empty() {
                default_port
            } else {
                anyhow::bail!("malformed IPv6 authority `{authority}`");
            };
            if host.is_empty() {
                anyhow::bail!("empty IPv6 host in `{authority}`");
            }
            Ok((host.to_string(), port))
        } else if let Some((host, port_str)) = authority.rsplit_once(':') {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| anyhow::anyhow!("bad port `{port_str}` in `{authority}`"))?;
            if host.is_empty() {
                anyhow::bail!("empty host in `{authority}`");
            }
            Ok((host.to_string(), port))
        } else {
            Ok((authority.to_string(), default_port))
        }
    }

    /// Resolve the final request path. If the given path already contains `chat/completions`, use
    /// it verbatim. Otherwise append the chat-completions suffix to the base (trailing `/` trimmed):
    /// an empty base (`` or `/`) becomes `/v1/chat/completions`; a base that already ends in the
    /// `/v1` version segment (e.g. `http://host/v1`) gets only `/chat/completions` appended so the
    /// version is not doubled; any other base gets `/v1/chat/completions`. A fragment is dropped.
    fn resolve_path(raw: &str) -> String {
        let path = raw.split('#').next().unwrap_or(raw);
        if path.contains("chat/completions") {
            return path.to_string();
        }
        let base = path.trim_end_matches('/');
        if base.is_empty() {
            "/v1/chat/completions".to_string()
        } else if base.ends_with("/v1") {
            format!("{base}/chat/completions")
        } else {
            format!("{base}/v1/chat/completions")
        }
    }

    /// Build the raw HTTP/1.1 request bytes. The `Authorization` header is present IFF `api_key` is
    /// `Some`. NOTE: this buffer contains the API key — it must NEVER be logged.
    pub fn build_request(u: &ParsedUrl, body: &[u8], api_key: Option<&str>) -> Vec<u8> {
        let default_port = if u.https { 443 } else { 80 };
        // An IPv6 literal host is stored without brackets (e.g. `::1`), so it must be re-wrapped in
        // brackets for the Host header; otherwise `::1` + `:8080` emits a malformed `Host: ::1:8080`.
        let host_for_header = if u.host.contains(':') {
            format!("[{}]", u.host)
        } else {
            u.host.clone()
        };
        let host_header = if u.port == default_port {
            host_for_header
        } else {
            format!("{host_for_header}:{}", u.port)
        };
        let mut req = String::new();
        req.push_str(&format!("POST {} HTTP/1.1\r\n", u.path));
        req.push_str(&format!("Host: {host_header}\r\n"));
        req.push_str("Content-Type: application/json\r\n");
        if let Some(key) = api_key {
            req.push_str(&format!("Authorization: Bearer {key}\r\n"));
        }
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        req.push_str("Connection: close\r\n");
        req.push_str("\r\n");
        let mut out = req.into_bytes();
        out.extend_from_slice(body);
        out
    }

    /// A connection that is either plain TCP (http://) or TLS (https://), so one reader/writer path
    /// serves both.
    enum Conn {
        Plain(TcpStream),
        Tls(Box<TlsStream<TcpStream>>),
    }

    impl Read for Conn {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self {
                Conn::Plain(s) => s.read(buf),
                Conn::Tls(s) => s.read(buf),
            }
        }
    }

    impl Write for Conn {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            match self {
                Conn::Plain(s) => s.write(buf),
                Conn::Tls(s) => s.write(buf),
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            match self {
                Conn::Plain(s) => s.flush(),
                Conn::Tls(s) => s.flush(),
            }
        }
    }

    /// POST `body` as JSON and return the full response body as a `String`. Connects with a
    /// timeout, sets read/write timeouts, performs the (optional) TLS handshake with DEFAULT cert
    /// validation, writes the request, and reads/frames the response. On a non-2xx status the body
    /// is NOT logged.
    pub fn post_json(
        u: &ParsedUrl,
        body: &[u8],
        api_key: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<String> {
        let addr = (u.host.as_str(), u.port)
            .to_socket_addrs()
            .map_err(|e| anyhow::anyhow!("resolving {}:{}: {e}", u.host, u.port))?
            .next()
            .ok_or_else(|| anyhow::anyhow!("no address for {}:{}", u.host, u.port))?;
        let tcp = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|e| anyhow::anyhow!("connecting to {addr}: {e}"))?;
        tcp.set_read_timeout(Some(timeout))
            .map_err(|e| anyhow::anyhow!("set read timeout: {e}"))?;
        tcp.set_write_timeout(Some(timeout))
            .map_err(|e| anyhow::anyhow!("set write timeout: {e}"))?;

        let mut conn = if u.https {
            let connector = native_tls::TlsConnector::builder()
                .build()
                .map_err(|e| anyhow::anyhow!("building TLS connector: {e}"))?;
            // DEFAULT certificate validation (no insecure-skip in v1).
            let tls = connector
                .connect(&u.host, tcp)
                .map_err(|e| anyhow::anyhow!("TLS handshake with {}: {e}", u.host))?;
            Conn::Tls(Box::new(tls))
        } else {
            Conn::Plain(tcp)
        };

        let request = build_request(u, body, api_key);
        // NOTE: `request` holds the API key; never log it.
        conn.write_all(&request)
            .map_err(|e| anyhow::anyhow!("sending request: {e}"))?;
        conn.flush().ok();

        read_response(&mut conn)
    }

    /// Read an HTTP/1.1 response from `r` and return its body, reading only as far as the framing
    /// requires. It does NOT drain to EOF when the body length is known, so a keep-alive endpoint
    /// that ignores `Connection: close` cannot stall the call until the read timeout. Steps: read up
    /// to the header/body boundary (`\r\n\r\n`); check the status; then frame the body —
    /// `Content-Length: n` reads EXACTLY `n` body bytes; `Transfer-Encoding: chunked` reads up to
    /// the `0\r\n\r\n` terminator; otherwise fall back to read-to-EOF (the `Connection: close`
    /// case). Every path is capped at [`MAX_RESPONSE`] total bytes. Generic over `Read` so a
    /// slice-yielding mock can exercise it offline.
    pub fn read_response<R: Read>(r: &mut R) -> anyhow::Result<String> {
        let mut buf: Vec<u8> = Vec::new();

        // 1. Read only as far as the header/body boundary (first blank line).
        let split = loop {
            if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                break pos;
            }
            if !fill_more(r, &mut buf)? {
                anyhow::bail!("no header/body delimiter in response");
            }
        };
        let body_start = split + 4;

        // 2. Parse status + framing headers into OWNED values, so the body reads below can grow
        //    `buf` without holding a borrow of it.
        let header_text = std::str::from_utf8(&buf[..split])
            .map_err(|_| anyhow::anyhow!("non-UTF-8 response headers"))?
            .to_string();
        let mut lines = header_text.split("\r\n");
        let status = lines.next().unwrap_or("");
        let code = parse_status_code(status)?;
        if !(200..300).contains(&code) {
            // Do not log the body on a non-2xx status.
            anyhow::bail!("endpoint returned HTTP {code}");
        }

        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                let name = name.trim();
                let value = value.trim();
                if name.eq_ignore_ascii_case("content-length") {
                    content_length = value.parse::<usize>().ok();
                } else if name.eq_ignore_ascii_case("transfer-encoding")
                    && value.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
            }
        }

        // 3. Frame the body, reading only what the framing needs (never to EOF when the length is
        //    known). `fill_more` keeps every path under MAX_RESPONSE.
        let body = if chunked {
            // Read until the zero-size-chunk terminator appears in the BODY region (searching from
            // `body_start` so a header value ending in `0` cannot false-match), then decode.
            while find_subslice(&buf[body_start..], b"0\r\n\r\n").is_none() {
                if !fill_more(r, &mut buf)? {
                    break; // EOF: `dechunk` reports truncation if the body is actually incomplete.
                }
            }
            dechunk(&buf[body_start..])?
        } else if let Some(n) = content_length {
            // Read EXACTLY `n` body bytes; do not wait for EOF.
            while buf.len() - body_start < n {
                if !fill_more(r, &mut buf)? {
                    anyhow::bail!(
                        "truncated body: expected {n} bytes, got {}",
                        buf.len() - body_start
                    );
                }
            }
            buf[body_start..body_start + n].to_vec()
        } else {
            // Neither Content-Length nor chunked: read to EOF (the `Connection: close` case).
            while fill_more(r, &mut buf)? {}
            buf[body_start..].to_vec()
        };

        String::from_utf8(body).map_err(|_| anyhow::anyhow!("non-UTF-8 response body"))
    }

    /// Read one chunk (up to 8 KiB) from `r`, appending it to `buf`. Returns `Ok(false)` at EOF.
    /// Errors if the append would push `buf` past [`MAX_RESPONSE`], bounding memory on every path.
    fn fill_more<R: Read>(r: &mut R, buf: &mut Vec<u8>) -> anyhow::Result<bool> {
        let mut tmp = [0u8; 8192];
        let n = r
            .read(&mut tmp)
            .map_err(|e| anyhow::anyhow!("reading response: {e}"))?;
        if n == 0 {
            return Ok(false);
        }
        if buf.len() + n > MAX_RESPONSE {
            anyhow::bail!("response exceeds {MAX_RESPONSE}-byte cap");
        }
        buf.extend_from_slice(&tmp[..n]);
        Ok(true)
    }

    /// Parse the numeric status code out of an `HTTP/1.1 <code> <reason>` status line.
    fn parse_status_code(status_line: &str) -> anyhow::Result<u16> {
        let mut parts = status_line.split_whitespace();
        let _version = parts.next();
        let code = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("malformed status line `{status_line}`"))?;
        code.parse::<u16>()
            .map_err(|_| anyhow::anyhow!("malformed status code in `{status_line}`"))
    }

    /// Decode a `Transfer-Encoding: chunked` body: `<hexlen>[;ext]\r\n<data>\r\n` … `0\r\n\r\n`.
    /// Chunk extensions (after `;`) and trailers are ignored. Capped at [`MAX_RESPONSE`].
    fn dechunk(mut data: &[u8]) -> anyhow::Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let nl = find_subslice(data, b"\r\n")
                .ok_or_else(|| anyhow::anyhow!("chunked: missing size CRLF"))?;
            let size_line = std::str::from_utf8(&data[..nl])
                .map_err(|_| anyhow::anyhow!("chunked: non-UTF-8 size line"))?;
            // Ignore any chunk extension after ';'.
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_hex, 16)
                .map_err(|_| anyhow::anyhow!("chunked: bad size `{size_hex}`"))?;
            data = &data[nl + 2..];
            if size == 0 {
                break; // last chunk; any trailers are ignored.
            }
            if data.len() < size {
                anyhow::bail!("chunked: truncated chunk data");
            }
            if out.len() + size > MAX_RESPONSE {
                anyhow::bail!("chunked body exceeds {MAX_RESPONSE}-byte cap");
            }
            out.extend_from_slice(&data[..size]);
            data = &data[size..];
            // Each chunk's data is followed by a CRLF.
            if data.len() < 2 || &data[..2] != b"\r\n" {
                anyhow::bail!("chunked: missing data CRLF");
            }
            data = &data[2..];
        }
        Ok(out)
    }

    /// Index of the first occurrence of `needle` in `haystack`, or `None`.
    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() || haystack.len() < needle.len() {
            return None;
        }
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parse_url_http_default_port() {
            let u = parse_url("http://127.0.0.1").unwrap();
            assert!(!u.https);
            assert_eq!(u.host, "127.0.0.1");
            assert_eq!(u.port, 80);
            assert_eq!(u.path, "/v1/chat/completions");
        }

        #[test]
        fn parse_url_https_default_port() {
            let u = parse_url("https://api.example.com").unwrap();
            assert!(u.https);
            assert_eq!(u.host, "api.example.com");
            assert_eq!(u.port, 443);
        }

        #[test]
        fn parse_url_explicit_port() {
            let u = parse_url("http://127.0.0.1:11434").unwrap();
            assert_eq!(u.host, "127.0.0.1");
            assert_eq!(u.port, 11434);
        }

        #[test]
        fn parse_url_ipv6() {
            let u = parse_url("http://[::1]:8080/v1").unwrap();
            assert_eq!(u.host, "::1");
            assert_eq!(u.port, 8080);
            assert_eq!(u.path, "/v1/chat/completions");
            // IPv6 with no explicit port falls back to the scheme default.
            let u2 = parse_url("https://[::1]").unwrap();
            assert_eq!(u2.host, "::1");
            assert_eq!(u2.port, 443);
        }

        #[test]
        fn parse_url_path_rules() {
            // Empty path -> default chat-completions path.
            assert_eq!(parse_url("http://h").unwrap().path, "/v1/chat/completions");
            // Bare "/" -> default.
            assert_eq!(parse_url("http://h/").unwrap().path, "/v1/chat/completions");
            // A base like /v1 -> joined (trailing slash trimmed).
            assert_eq!(
                parse_url("http://h/v1").unwrap().path,
                "/v1/chat/completions"
            );
            assert_eq!(
                parse_url("http://h/v1/").unwrap().path,
                "/v1/chat/completions"
            );
            // Already a chat/completions path -> verbatim.
            assert_eq!(
                parse_url("https://h/openai/v1/chat/completions")
                    .unwrap()
                    .path,
                "/openai/v1/chat/completions"
            );
        }

        #[test]
        fn parse_url_rejects_bad_scheme_and_port() {
            assert!(parse_url("ftp://h/x").is_err());
            assert!(parse_url("no-scheme-here").is_err());
            assert!(parse_url("http://h:notaport").is_err());
            assert!(parse_url("http://[::1:8080").is_err()); // unterminated IPv6
        }

        #[test]
        fn build_request_headers_and_body() {
            let u = parse_url("http://host:8080/v1").unwrap();
            let bytes = build_request(&u, b"{\"a\":1}", Some("sk-TESTKEY"));
            let text = String::from_utf8(bytes).unwrap();
            assert!(text.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"));
            assert!(text.contains("Host: host:8080\r\n"));
            assert!(text.contains("Content-Type: application/json\r\n"));
            assert!(text.contains("Authorization: Bearer sk-TESTKEY\r\n"));
            assert!(text.contains("Content-Length: 7\r\n"));
            assert!(text.contains("Connection: close\r\n"));
            // Body after the blank line.
            let (_, body) = text.split_once("\r\n\r\n").unwrap();
            assert_eq!(body, "{\"a\":1}");
        }

        #[test]
        fn build_request_omits_authorization_without_key() {
            let u = parse_url("http://host").unwrap();
            let text = String::from_utf8(build_request(&u, b"{}", None)).unwrap();
            assert!(!text.contains("Authorization"));
            // Default port is not written into the Host header.
            assert!(text.contains("Host: host\r\n"));
        }

        #[test]
        fn build_request_ipv6_host_header_is_bracketed() {
            // Explicit non-default port: the IPv6 literal must be re-wrapped in brackets.
            let u = parse_url("http://[::1]:8080/v1").unwrap();
            let text = String::from_utf8(build_request(&u, b"{}", None)).unwrap();
            assert!(text.contains("Host: [::1]:8080\r\n"), "got: {text}");
            // Default port: bracketed, with no port suffix.
            let u2 = parse_url("http://[::1]").unwrap();
            let text2 = String::from_utf8(build_request(&u2, b"{}", None)).unwrap();
            assert!(text2.contains("Host: [::1]\r\n"), "got: {text2}");
        }

        /// A `Read` that yields the backing bytes in fixed-size slices, to exercise header/body
        /// splits that straddle read boundaries.
        struct ChunkedReader {
            data: Vec<u8>,
            pos: usize,
            step: usize,
        }
        impl Read for ChunkedReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let end = (self.pos + self.step)
                    .min(self.data.len())
                    .min(self.pos + buf.len());
                let n = end - self.pos;
                buf[..n].copy_from_slice(&self.data[self.pos..end]);
                self.pos += n;
                Ok(n)
            }
        }
        fn reader(resp: &str, step: usize) -> ChunkedReader {
            ChunkedReader {
                data: resp.as_bytes().to_vec(),
                pos: 0,
                step,
            }
        }

        #[test]
        fn read_response_content_length_exact() {
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 5\r\n\r\nhello-trailing-ignored";
            // Content-Length says 5, so only "hello" is returned even if more bytes arrive.
            let body = read_response(&mut reader(resp, 3)).unwrap();
            assert_eq!(body, "hello");
        }

        #[test]
        fn read_response_chunked_multi_chunk() {
            let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
            let body = read_response(&mut reader(resp, 7)).unwrap();
            assert_eq!(body, "Wikipedia");
        }

        #[test]
        fn read_response_chunked_with_extension() {
            // Chunk extensions after ';' are ignored.
            let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;foo=bar\r\nWiki\r\n0\r\n\r\n";
            let body = read_response(&mut reader(resp, 4)).unwrap();
            assert_eq!(body, "Wiki");
        }

        #[test]
        fn read_response_lowercase_headers() {
            let resp = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi";
            let body = read_response(&mut reader(resp, 1)).unwrap();
            assert_eq!(body, "hi");
        }

        #[test]
        fn read_response_eof_framing() {
            // No Content-Length and no chunked -> read to EOF.
            let resp = "HTTP/1.1 200 OK\r\n\r\nbody-to-eof";
            let body = read_response(&mut reader(resp, 5)).unwrap();
            assert_eq!(body, "body-to-eof");
        }

        #[test]
        fn read_response_non_2xx_errors() {
            let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\n\r\nerr";
            assert!(read_response(&mut reader(resp, 4)).is_err());
        }

        #[test]
        fn read_response_over_cap_errors() {
            // A body larger than the cap must error rather than buffer unboundedly.
            let big = "x".repeat(MAX_RESPONSE + 10);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{big}",
                big.len()
            );
            assert!(read_response(&mut reader(&resp, 65536)).is_err());
        }

        /// A `Read` that yields its bytes exactly once, then ERRORS on any further read — so a test
        /// can prove the parser stopped at the framed body instead of draining toward EOF.
        struct OnceThenError {
            data: Vec<u8>,
            yielded: bool,
        }
        impl Read for OnceThenError {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.yielded {
                    return Err(std::io::Error::other("parser read past the framed body"));
                }
                assert!(
                    buf.len() >= self.data.len(),
                    "test response must fit in a single read"
                );
                buf[..self.data.len()].copy_from_slice(&self.data);
                self.yielded = true;
                Ok(self.data.len())
            }
        }

        #[test]
        fn read_response_content_length_stops_at_body_without_reading_to_eof() {
            // A complete Content-Length response delivered in ONE read; a second read would error.
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
            let mut r = OnceThenError {
                data: resp.as_bytes().to_vec(),
                yielded: false,
            };
            // Must return the body WITHOUT triggering the error-on-second-read.
            let body = read_response(&mut r).unwrap();
            assert_eq!(body, "hello");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Share;
    use crate::share_profile::ShareEvidence;

    fn share(name: &str) -> Share {
        Share {
            computer: "FS01".into(),
            name: name.into(),
            path: None,
            remark: Some("finance team share".into()),
            acls: Vec::new(),
        }
    }

    fn evidence(share: &Share) -> ShareEvidence<'_> {
        ShareEvidence {
            share,
            file_count: 3,
            total_bytes: 4096,
            top_extensions: vec![("xlsx".into(), 2), ("pdf".into(), 1)],
            top_level_dirs: vec!["budgets"],
            sample_paths: vec!["\\budgets\\q1.xlsx"],
            interesting_categories: vec![("Certificate / key".into(), 1)],
            secret_kinds: vec![("gpp-cpassword".into(), 1)],
            content_rules: vec![("password-assignment".into(), "high".into(), 2)],
        }
    }

    fn profile() -> ShareProfile {
        ShareProfile {
            computer: "FS01".into(),
            share_name: "Finance".into(),
            purpose: "finance".into(),
            purpose_label: "Finance".into(),
            confidence: 60,
            sensitivity: 65,
            band: "high".into(),
            ..Default::default()
        }
    }

    // ---- prompts / redaction ----

    #[test]
    fn user_content_is_redacted_evidence_only() {
        let sh = share("Finance");
        let ev = evidence(&sh);
        let p = profile();
        let content = build_user_content(&p, &ev);
        // Carries redacted metadata...
        assert!(content.contains("Finance"));
        assert!(content.contains("gpp-cpassword")); // secret KIND is allowed
        assert!(content.contains("finance")); // deterministic purpose
                                              // ...but there is no field through which a secret value or username could appear.
        let v: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert!(v.get("secret_kinds").is_some());
        assert!(v.get("username").is_none());
        assert!(v.get("secret").is_none());
    }

    #[test]
    fn request_body_shape() {
        let body = build_request_body("gpt-4o-mini", 256, "{\"x\":1}");
        assert_eq!(body["model"], "gpt-4o-mini");
        assert_eq!(body["temperature"], 0);
        assert_eq!(body["max_tokens"], 256);
        assert_eq!(body["messages"][0]["role"], "system");
        assert_eq!(body["messages"][1]["role"], "user");
        assert_eq!(body["messages"][1]["content"], "{\"x\":1}");
    }

    // ---- tolerant JSON extraction ----

    #[test]
    fn extract_clean_object() {
        assert_eq!(
            extract_first_json_object("{\"labels\":[\"a\"],\"note\":\"n\"}"),
            Some("{\"labels\":[\"a\"],\"note\":\"n\"}")
        );
    }

    #[test]
    fn extract_fenced_object() {
        let s = "```json\n{\"labels\":[\"a\"]}\n```";
        assert_eq!(extract_first_json_object(s), Some("{\"labels\":[\"a\"]}"));
    }

    #[test]
    fn extract_prose_wrapped_object_with_nested_braces() {
        let s =
            "Sure! Here it is: {\"labels\":[\"a\"],\"note\":\"has { brace } in string\"} — done";
        assert_eq!(
            extract_first_json_object(s),
            Some("{\"labels\":[\"a\"],\"note\":\"has { brace } in string\"}")
        );
    }

    #[test]
    fn extract_none_when_unbalanced_or_absent() {
        assert_eq!(extract_first_json_object("no object here"), None);
        assert_eq!(extract_first_json_object("{unterminated"), None);
    }

    // ---- completion parsing ----

    fn completion(content: &str) -> String {
        serde_json::json!({
            "choices": [{"message": {"content": content}}]
        })
        .to_string()
    }

    #[test]
    fn parse_completion_clean() {
        let raw = completion("{\"labels\":[\"finance\",\"pii\"],\"note\":\"Finance data.\"}");
        let (labels, note) = parse_completion(&raw).unwrap();
        assert_eq!(labels, vec!["finance", "pii"]);
        assert_eq!(note.as_deref(), Some("Finance data."));
    }

    #[test]
    fn parse_completion_fenced_and_prose() {
        let raw = completion(
            "Here you go:\n```json\n{\"labels\":[\"hr\"],\"note\":\"HR records.\"}\n```",
        );
        let (labels, note) = parse_completion(&raw).unwrap();
        assert_eq!(labels, vec!["hr"]);
        assert_eq!(note.as_deref(), Some("HR records."));
    }

    #[test]
    fn parse_completion_labels_only_and_note_only() {
        let (labels, note) = parse_completion(&completion("{\"labels\":[\"a\",\"b\"]}")).unwrap();
        assert_eq!(labels, vec!["a", "b"]);
        assert_eq!(note, None);

        let (labels, note) = parse_completion(&completion("{\"note\":\"just a note\"}")).unwrap();
        assert!(labels.is_empty());
        assert_eq!(note.as_deref(), Some("just a note"));
    }

    #[test]
    fn parse_completion_clamps_labels_and_note() {
        let raw = completion(
            "{\"labels\":[\"a\",\"\",\"b\",\"c\",\"d\",\"e\",\"f\",\"g\"],\"note\":\"NOTE\"}",
        );
        let (labels, _note) = parse_completion(&raw).unwrap();
        // Empties dropped, clamped to 5.
        assert_eq!(labels.len(), 5);
        assert!(!labels.iter().any(|s| s.is_empty()));

        let long = "x".repeat(500);
        let raw = completion(&format!("{{\"labels\":[],\"note\":\"{long}\"}}"));
        let (_labels, note) = parse_completion(&raw).unwrap();
        assert_eq!(note.unwrap().chars().count(), 200);
    }

    #[test]
    fn parse_completion_malformed_and_missing_choices() {
        assert!(parse_completion("not json").is_none());
        assert!(parse_completion("{\"choices\":[]}").is_none());
        assert!(parse_completion(&completion("the model refused, no json here")).is_none());
    }

    // ---- loopback detection ----

    #[test]
    fn loopback_hosts_detected() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST"));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("127.0.0.2")); // all of 127.0.0.0/8 is loopback
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("[::1]")); // bracketed IPv6 literal
        assert!(!is_loopback_host("api.example.com"));
        assert!(!is_loopback_host("10.0.0.5"));
    }

    // ---- call cap ----

    #[test]
    fn call_cap_reserves_exactly_max_shares() {
        let enricher = LlmEnricher::new(LlmConfig {
            endpoint: "http://127.0.0.1:11434".into(),
            model: "m".into(),
            api_key: None,
            timeout: Duration::from_secs(1),
            max_shares: 3,
            max_tokens: 256,
        })
        .unwrap();
        // The per-run budget admits exactly `max_shares` reservations, then refuses.
        assert!(enricher.try_reserve());
        assert!(enricher.try_reserve());
        assert!(enricher.try_reserve());
        assert!(!enricher.try_reserve());
        assert!(!enricher.try_reserve());
    }

    #[test]
    fn new_rejects_empty_model_and_bad_url() {
        assert!(LlmEnricher::new(LlmConfig {
            endpoint: "http://127.0.0.1".into(),
            model: "   ".into(),
            api_key: None,
            timeout: Duration::from_secs(1),
            max_shares: 1,
            max_tokens: 256,
        })
        .is_err());
        assert!(LlmEnricher::new(LlmConfig {
            endpoint: "ftp://nope".into(),
            model: "m".into(),
            api_key: None,
            timeout: Duration::from_secs(1),
            max_shares: 1,
            max_tokens: 256,
        })
        .is_err());
    }
}
