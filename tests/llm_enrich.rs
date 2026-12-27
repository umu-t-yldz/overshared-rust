//! Offline integration test for the opt-in LLM enrichment backend (`enrich_llm::LlmEnricher`).
//!
//! A local `TcpListener` on `127.0.0.1:0` stands in for an OpenAI-compatible endpoint: it accepts
//! one connection, captures the request, and replies with a canned chat-completions body. No real
//! network, no credentials, no secret material. The test asserts that:
//!   * the request is a well-formed `POST /v1/chat/completions` with a JSON body carrying the share
//!     NAME but NEVER a secret value or username (redaction), and no `Authorization` header when no
//!     key is configured;
//!   * a `Content-Length`-framed OpenAI-style reply attaches an [`Enrichment`] (source `llm:<model>`,
//!     the returned labels/note);
//!   * a `Transfer-Encoding: chunked` reply yields the same result; and
//!   * an HTTP 500 leaves `enrichment == None` while the deterministic profile is still produced.

use overshared::enrich_llm::{LlmConfig, LlmEnricher};
use overshared::model::{
    AccessType, Computer, FileEntry, ScanResults, SecretFinding, Share, ShareAcl, ShareProfile,
};
use overshared::share_profile;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

/// A `Finance` share with a broadly-readable ACL and one file, so the deterministic profile has a
/// non-zero sensitivity and file count (otherwise the enricher early-skips it). A secret finding is
/// included purely as a redaction tripwire: its value/username must never reach the request.
fn sample_results() -> ScanResults {
    let mut comp = Computer::new("FS01");
    comp.reachable_445 = true;

    let share = Share {
        computer: "FS01".into(),
        name: "Finance".into(),
        path: Some("C:\\Finance".into()),
        remark: Some("Finance team share".into()),
        acls: vec![ShareAcl {
            computer: "FS01".into(),
            share_name: "Finance".into(),
            share_path: Some("C:\\Finance".into()),
            share_remark: None,
            identity: "Everyone".into(),
            permissions: "Read".into(),
            access_type: AccessType::Allow,
            sid: None,
            access_mask: None,
        }],
    };

    let file = FileEntry {
        computer: "FS01".into(),
        share_name: "Finance".into(),
        unc_path: "\\\\FS01\\Finance\\budget.xlsx".into(),
        relative_path: "\\budgets\\budget.xlsx".into(),
        is_dir: false,
        size: 2048,
        created: None,
        modified: None,
        accessed: None,
        interesting: false,
        interest_reason: None,
        owner: None,
        group: None,
        ntfs_acls: Vec::new(),
        content: None,
    };

    // Redaction tripwire: neither the value nor the username may appear in the outbound request.
    let secret = SecretFinding {
        computer: "FS01".into(),
        share_name: "Finance".into(),
        relative_path: "\\creds.txt".into(),
        unc_path: "\\\\FS01\\Finance\\creds.txt".into(),
        kind: "gpp-cpassword".into(),
        username: Some("SENTINEL_USERNAME".into()),
        secret: Some("SENTINEL_SECRET_VALUE".into()),
        note: None,
        decrypted: true,
    };

    ScanResults {
        computers: vec![comp],
        shares: vec![share],
        files: vec![file],
        secrets: vec![secret],
        ..Default::default()
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn header_content_length(headers: &str) -> usize {
    for line in headers.split("\r\n") {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                return value.trim().parse().unwrap_or(0);
            }
        }
    }
    0
}

/// Read a full HTTP request (headers + Content-Length body) from `stream`.
fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(hdr_end) = find(&buf, b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&buf[..hdr_end]);
            let cl = header_content_length(&headers);
            if buf.len() - (hdr_end + 4) >= cl {
                break;
            }
        }
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    buf
}

/// Bind a loopback listener, serve exactly one request with `response`, and return the port plus a
/// handle that yields the captured raw request bytes.
fn serve_once(response: Vec<u8>) -> (u16, thread::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let req = read_request(&mut stream);
        stream.write_all(&response).expect("write response");
        stream.flush().ok();
        // Dropping the stream closes the connection so the client's read-to-EOF completes.
        drop(stream);
        req
    });
    (port, handle)
}

/// Run `compute` against a mock endpoint serving `response`, returning the captured request bytes
/// and the resulting profiles.
fn enrich_against(response: Vec<u8>, max_shares: usize) -> (Vec<u8>, Vec<ShareProfile>) {
    let (port, handle) = serve_once(response);
    let results = sample_results();
    let enricher = LlmEnricher::new(LlmConfig {
        endpoint: format!("http://127.0.0.1:{port}"),
        model: "test-model".into(),
        api_key: None,
        timeout: Duration::from_secs(5),
        max_shares,
        max_tokens: 256,
    })
    .expect("enricher builds");
    let profiles = share_profile::compute(&results, &enricher);
    let req = handle.join().expect("server thread");
    (req, profiles)
}

fn finance(profiles: &[ShareProfile]) -> &ShareProfile {
    profiles
        .iter()
        .find(|p| p.share_name == "Finance")
        .expect("finance profile")
}

/// A Content-Length-framed OpenAI-style 200 reply attaches enrichment, and the request is a
/// redacted `POST /v1/chat/completions`.
#[test]
fn content_length_reply_attaches_enrichment_and_request_is_redacted() {
    let body = r#"{"choices":[{"message":{"content":"{\"labels\":[\"finance\"],\"note\":\"Finance share.\"}"}}]}"#;
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes();

    let (req, profiles) = enrich_against(response, 40);

    // --- request shape ---
    let req_text = String::from_utf8_lossy(&req);
    assert!(
        req_text.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"),
        "request line: {req_text}"
    );
    assert!(
        req_text
            .to_ascii_lowercase()
            .contains("content-type: application/json"),
        "missing content-type"
    );
    // No API key configured -> no Authorization header.
    assert!(
        !req_text.to_ascii_lowercase().contains("authorization:"),
        "unexpected Authorization header"
    );

    // --- request body is JSON, carries the share name, and leaks no secret material ---
    let (_, req_body) = req_text.split_once("\r\n\r\n").expect("blank line");
    let v: serde_json::Value = serde_json::from_str(req_body).expect("request body is JSON");
    let user = v["messages"][1]["content"].as_str().expect("user content");
    assert!(user.contains("Finance"), "share name absent from payload");
    assert!(
        user.contains("gpp-cpassword"),
        "secret KIND should be present"
    );
    assert!(
        !req_text.contains("SENTINEL_SECRET_VALUE"),
        "secret VALUE leaked into request"
    );
    assert!(
        !req_text.contains("SENTINEL_USERNAME"),
        "username leaked into request"
    );

    // --- enrichment attached to the profile ---
    let p = finance(&profiles);
    let enr = p.enrichment.as_ref().expect("enrichment present");
    assert_eq!(enr.source, "llm:test-model");
    assert_eq!(enr.labels, vec!["finance".to_string()]);
    assert_eq!(enr.note.as_deref(), Some("Finance share."));
    // The deterministic base is untouched.
    assert_eq!(p.purpose, "finance");
}

/// The same body delivered with `Transfer-Encoding: chunked` yields the same enrichment.
#[test]
fn chunked_reply_attaches_enrichment() {
    let body =
        r#"{"choices":[{"message":{"content":"{\"labels\":[\"finance\"],\"note\":\"n\"}"}}]}"#;
    let (a, b) = body.split_at(body.len() / 2);
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
        a.len(),
        b.len()
    )
    .into_bytes();

    let (_req, profiles) = enrich_against(response, 40);
    let enr = finance(&profiles)
        .enrichment
        .as_ref()
        .expect("enrichment present");
    assert_eq!(enr.source, "llm:test-model");
    assert_eq!(enr.labels, vec!["finance".to_string()]);
}

/// An HTTP 500 is best-effort: no enrichment, but the deterministic profile is still produced.
#[test]
fn error_reply_leaves_enrichment_none_but_keeps_profile() {
    let response =
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\nConnection: close\r\n\r\nerr"
            .to_vec();
    let (_req, profiles) = enrich_against(response, 40);
    let p = finance(&profiles);
    assert!(p.enrichment.is_none(), "500 must not attach enrichment");
    assert_eq!(p.purpose, "finance", "deterministic profile still produced");
}
