# ShareMapper (Rust) — Build Plan to Full Parity and Beyond

Goal: a cross-platform Rust tool that does everything the PowerShell ShareMapper does —
inventory SMB shares across an AD domain, collect ACLs, crawl readable shares, extract
secrets, analyze risk, and produce the rich interactive HTML report — then exceed it on
speed, portability, and maintainability.

This plan is the working roadmap. Phases are ordered by dependency and value; each lists
scope, approach, how it gets tested, rough size, and risks. Check items off as they land.

---

## 1. Current status — Phase 0 (DONE, verified)

- CLI (clap), typed data model, structured logging.
- AD computer discovery via LDAP/389.
- TCP-445 reachability filtering (parallel, rayon).
- SMB **share + ACL** enumeration behind a `ShareEnumerator` trait:
  - `windows-native` backend (`NetShareEnum` 502 + DACL parse + SID resolution) — **verified
    end-to-end** against a live share (read `Everyone=Full` / `Authenticated Users=Change`,
    flagged both Excessive Write).
  - `libsmbclient` backend scaffold (`--features smb`, Linux).
- Excessive-privilege / high-risk analysis (ported rules, unit-tested).
- CSV outputs (`computers`, `share-acls`, `findings`) + branded HTML summary.
- Build/test infra: `build.ps1`, `.cargo/config.toml`, 6/6 unit tests.

---

## 2. Target architecture (end state)

```
src/
  main.rs                 pipeline orchestration
  cli.rs                  args + config file
  config.rs               runtime config, rule tuning, output layout
  model.rs                Computer, Share, ShareAcl, FileEntry, Secret, Finding, Insights...
  auth/                   credential handling, SMB session setup
  discovery/
    ldap.rs               AD discovery (ports/OS filter, LDAPS, Kerberos, paging)
    ports.rs              445 + ICMP liveness
  smb/
    mod.rs                ShareEnumerator + FileLister traits, backend selection
    windows_native.rs     NetShareEnum + DACL + WNetAddConnection2 + UNC traversal
    libsmb.rs             libsmbclient backend (shares, ACLs, dir listing)
  crawl/                  directory walking, interesting-file matching, metadata
  secrets/
    mod.rs                SecretParser trait + registry (by filename/ext)
    parsers/*.rs          ~40 parsers (web.config, unattend.xml, .netrc, ...)
    crypto.rs             GPP cpassword, Cisco Type7, base64/helpers
  analysis/
    privileges.rs         excessive / high-risk (done)
    insights.rs           stats, folder groups, timelines, peer/risk/data exposure
  fingerprint/            heuristic + optional LLM asset fingerprinting
  report/
    csvout.rs             all CSV artifacts
    html/                 multi-section dashboard, ShareGraph + charts data, assets
  util.rs
```

Principles: trait-based backends (Windows/Linux), pure-logic cores unit-tested off real I/O,
feature-gated optional deps (TLS, LLM, libsmbclient), deterministic output layout.

---

## 3. Parity matrix (PowerShell → Rust)

| PowerShell capability | Rust status | Phase |
|---|---|---|
| AD computer discovery (LDAP) | done (389; filters/LDAPS pending) | 0 / 1 |
| Ping + TCP445 liveness | 445 done; ping pending | 0 / 1 |
| Alternate credentials (-Credential / user+pass) | pending | 1 |
| Share enumeration | done (native) | 0 |
| Share ACL collection | done (native) | 0 |
| Excessive-priv / high-risk analysis | done | 0 |
| Directory/file listing in shares | pending | 2 |
| Interesting-file identification | pending | 2 |
| Secret parsers (~40 formats) | pending | 3 |
| GPP cpassword / Cisco Type7 decrypt | pending | 3 |
| Stats & summaries (computer/share/ACL) | partial (counts in report) | 4 |
| Folder groups (dir-listing hashes) | pending | 4 |
| Timelines (create/modify/access) | pending | 4 |
| Peer comparison / risk / data exposure | pending | 4 |
| ShareGraph (cytoscape) | pending | 5 |
| Charts / dashboard pages | pending (basic summary done) | 5 |
| Asset fingerprinting (heuristic) | done (`fingerprint::classify_share`, 9 tests) | 6 |
| LLM fingerprinting (Azure OpenAI) | pending (optional) | 6 |
| CSV artifacts | partial | 0 / 4 |
| Cross-platform (Linux) backend | scaffold | 7 |

---

## 4. Phases

### Phase 1 — Authentication & reach (make it usable in real engagements)
Goal: authenticate to remote hosts and target a real domain the way the PS tool does.
- [ ] Alternate credentials — native: `WNetAddConnection2` to `\\host\IPC$` with `-u/-p`
      before enumeration; tear down after. libsmb: pass creds to `pavao`.
- [ ] `auth` module: credential struct, domain\user parsing, optional NTLM hash (future).
- [ ] LDAP hardening: paged searches (large domains), `objectCategory=computer` +
      `operatingSystem`/`userAccountControl` filters, LDAPS (feature `ldaps`, rustls),
      bind modes (simple / current-context / anonymous).
- [ ] ICMP ping liveness (feature `ping`, `surge-ping`) as an optional pre-445 filter.
- Testable here: creds path against `127.0.0.1\IPC$`; LDAP needs a domain (defer live test).
- Size: M. Risks: remote-cred path not fully testable on this WORKGROUP box.

### Phase 2 — Content enumeration (what's actually exposed)
Goal: crawl readable shares and surface interesting files — a headline PHS feature.
- [ ] `FileLister` trait; native impl via UNC traversal (`\\host\share`, `std::fs` +
      `WIN32_FIND_DATA`), libsmb impl via `smbc_opendir/readdir`.
- [ ] Configurable depth, per-host/share concurrency, timeouts, size caps, skip-reparse.
- [ ] Capture metadata: size, created/modified/accessed (feeds Phase 4 timelines).
- [ ] Interesting-file matcher: port the filename/extension pattern set; configurable list.
- [ ] New outputs: `share-files.csv`, `interesting-files.csv`.
- Testable here: crawl local shares/UNC on this box.
- Size: M. Risks: traversal performance, access-denied handling, symlink/reparse loops.

### Phase 3 — Secret extraction
Goal: pull credentials from files found in shares (the `ConfigParsers` suite).
- [ ] `SecretParser` trait + registry keyed by filename/extension/content sniff.
- [ ] Port ~40 parsers (web.config, machine.config, unattend/sysprep, tomcat-users,
      .netrc, .pgpass, my.cnf, php.ini, winscp.ini, putty.reg, vnc.ini, krb5.conf,
      smb.conf, wp-config.php, GPP groups.xml, cisco configs, ...).
- [ ] `crypto` helpers: GPP cpassword AES decrypt, Cisco Type7, base64; DPAPI (future).
- [ ] Output: `extracted-secrets.csv`; feed the report's Extracted Secrets page.
- Approach: each parser is pure (string in → records out) → heavy unit tests with fixtures
  from `../Scripts/SampleConfigs`.
- Size: L (mechanical). Risks: format edge cases; keep the PS false-positive fixes.

### Phase 4 — Analytics & insights
Goal: the statistics and groupings that drive the dashboard.
- [x] Summary stats: computer/share/ACL counts and percentages (scan + report summary).
- [x] Folder groups: FNV-1a of each share's sorted file listing → cluster identical shares (`insights::compute_folder_groups`; `folder-group` rollup).
- [x] Timelines: last-modified + created age histograms (`insights::age_histogram`, `modified-age`/`created-age` rollups). Accessed omitted (Windows last-access tracking off by default).
- [x] Data/risk exposure: files + bytes reachable through flagged shares, ranked per share (`insights::compute` `data_exposure` + `Summary.files_exposed/bytes_exposed`; `data-exposure` rollup + "Data Exposed" dashboard card).
- [ ] Peer comparison aggregation (compare a host's posture against the fleet to flag outliers).
- [x] Top-N owners / names / groups (`top_identities`, `common_share_names`, `replicated_exposed_shares`).
- Testable here: pure functions over synthetic + local-scan data; unit-tested.
- Size: M. Risks: matching PS's exact definitions (document any deliberate deviations).

### Phase 5 — Rich interactive report
Goal: the multi-page HTML dashboard, reusing the existing JS assets.
- [x] Section coverage (as sections of the single-page dashboard, not separate pages): Dashboard,
      Interesting Files, Extracted Secrets, ShareGraph, **Remediation** (`report::remediation`),
      Timeline (age histograms), Peer Comparison (host-exposure), Folder Groups, Asset
      Fingerprinting, Data/Risk Exposure — all rendered. Share-Names is the common-share-names
      rollup.
- [ ] ShareGraph: build cytoscape elements JSON from the share/host graph; reuse
      `../Scripts/JavaScript` (cytoscape, dagre/klay, apexcharts/apexsankey).
- [ ] Charts: emit apexcharts data series from Phase 4 insights.
- [ ] Templating: embed/reference assets, inject data as JSON; keep report self-contained.
- Testable here: generate from scan data, open in a browser, visual diff vs the PS sample.
- Size: L. Risks: large asset wiring; keep report generation data-driven, not hand-HTML.

### Phase 6 — Fingerprinting (optional/advanced)
- [x] Heuristic asset fingerprinting (share/file signatures → app/role) — `src/fingerprint.rs`
      `classify_share(name, files)`, point-scored over name/filename/extension signals across 9
      roles; `share_fingerprints` insights rollup + dashboard column + CSV. Unit-tested (9).
- [ ] LLM fingerprinting: optional `llm` feature, Azure OpenAI client, prompt templates,
      rate limiting, `-ApiKey/-Endpoint` equivalents; off by default.
- Size: M. Risks: external API, cost/secrets handling — strictly opt-in.

### Phase 7 — Cross-platform hardening & release
- [ ] libsmbclient backend to full parity (ACLs via `nt_sec_desc` xattrs, dir listing).
- [ ] Integration tests against a containerized Samba server (shares + ACL fixtures).
- [ ] CI: build+test Windows (gnu) and Linux; release binaries; `--features smb` on Linux.
- [ ] Packaging, versioning, parity matrix kept current.
- Size: L. Risks: cross-platform ACL fidelity is the known weak spot.

---

## 5. Cross-cutting concerns
- Output layout parity: timestamped run dir + the same CSV filenames the PS tool emits.
- Concurrency model: bounded rayon pools per stage; global rate/connection limits.
- Resilience: per-host/share error isolation (one failure never aborts the scan), retries.
- Config: CLI + optional config file; tunable rule lists (trustees, exclusions, high-risk,
  interesting-file patterns) without recompiling.
- Observability: progress counters, structured logs, `--verbose`, summary to stdout.
- Safety: this is offensive-security tooling — authenticated use only; no behavior changes
  that would aid evasion; keep AV/defensive expectations documented.

## 6. Testing strategy
- Pure cores (analysis, parsers, insights, mask/SID mapping) → unit tests with fixtures.
- Windows integration → local shares/UNC on a dev box (as done for Phase 0).
- Linux integration → Samba container with seeded shares, ACLs, and planted config files.
- Report → snapshot/visual check against the PS sample report.
- What can't be tested on this box: live AD (WORKGROUP) and remote-cred SMB — validate on a
  domain-joined host / lab before calling those "done".

## 7. Suggested milestones
- **M1 (usable):** Phase 1 + Phase 2 → authenticate to remote hosts, inventory shares+ACLs,
  crawl readable shares, flag interesting files. This is "works in a real engagement".
- **M2 (feature-complete core):** + Phase 3 + Phase 4 → secrets + insights.
- **M3 (parity):** + Phase 5 → the full dashboard. Declares PS parity.
- **M4 (beyond):** + Phase 6 + Phase 7 → fingerprinting, Linux parity, CI/releases.

## 8. Open questions
- Scanning host: primarily Windows domain-joined, Linux attack host, or both equally?
  (Drives how much native vs libsmb effort is front-loaded.)
- LLM fingerprinting: in scope, and which provider/endpoint?
- Report: match the PS dashboard exactly, or restyle under the ShareMapper brand?
- Output CSV schema: mirror PS filenames/columns exactly, or a cleaner schema?

---

## Definition of done (parity)
A domain operator can run one command against a domain (with creds), and get: a share
inventory with ACLs, excessive-privilege and high-risk findings, a crawl of readable shares
with interesting files and extracted secrets, risk/exposure analytics, and the interactive
HTML dashboard + CSVs — matching what PowerShell ShareMapper produced, on Windows and Linux.
