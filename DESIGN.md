# ShareMapper (Rust) — Technical Design

Companion to `PLAN.md`. This is the engineering design: architecture, module/trait APIs,
the SMB protocol stack, the auth subsystem, concurrency for very-large scans, the secret +
DPAPI pipeline, output schemas, and testing. Decisions below reflect the locked choices:

| Decision | Choice |
|---|---|
| Primary platform | Windows-native first; new stack is cross-platform |
| SMB stack | **Hybrid**: Win32 fast-path + **pure-Rust SMB2/3 + DCERPC** client |
| Auth | Password, SSO/current-context, **pass-the-hash**, **Kerberos**, + edge cases |
| Secrets | Full parsers + known-key crypto + **DPAPI deep decryption** |
| Output | Clean modern schema **+ legacy PHS-compatible export** |
| Scale | **10k+ hosts, multi-domain**: async core, bounded concurrency, rate-limit, resumable |

---

## 1. Workspace layout

The pure-Rust SMB/auth stack is large and independently reusable, so the project becomes a
Cargo **workspace**:

```
shareMapper/rust/
  Cargo.toml                      # [workspace]
  crates/
    sm-model/      core types (Computer, Share, Acl, FileEntry, Secret, Finding, Insights)
    sm-auth/       credential model + sspi-rs integration (NTLM/Kerberos/SPNEGO, PtH)
    sm-smb/        pure-Rust SMB2/3 client, DCERPC, MS-SRVS; + Win32 fast-path backend
    sm-ldap/       AD discovery (binds matrix, LDAPS, paging, multi-domain)
    sm-crawl/      directory walking + interesting-file matching (over any SMB backend)
    sm-secrets/    parser framework (~40), known-key crypto, DPAPI
    sm-analysis/   privileges (done) + insights (stats, groups, timelines, exposure)
    sm-report/     clean schema writers + legacy PHS export + HTML dashboard
    sm-pipeline/   orchestration, scheduling, rate limiting, checkpoint/resume
  app/
    sharemapper/   thin CLI binary (clap) wiring sm-pipeline
```

Rationale: clear ownership, parallel compilation, `sm-smb`/`sm-auth` reusable outside this
tool, and test isolation. The current single-crate code migrates in (model→sm-model,
analysis→sm-analysis, crawl→sm-crawl, discovery→sm-ldap, smb→sm-smb, report→sm-report).

### Key external crates
- **Runtime:** `tokio` (multi-thread), `tokio-util`, `futures`.
- **Auth:** `sspi` (pure-Rust NTLM/Kerberos/Negotiate, supports **pass-the-hash** and ccache
  Kerberos) — the linchpin that makes cross-platform PtH/Kerberos possible without C deps.
- **LDAP:** `ldap3` (async) + `rustls` (`tls-rustls`); Kerberos SASL via `sspi`.
- **Crypto:** `aes`, `cbc`, `rc4`, `md-5`/`md4`, `sha1`, `hmac`, `pbkdf2`, `des`/`3des`,
  `cmac`; `dpapi` (Devolutions’ cross-platform DPAPI, incl. MS-RPC backupkey) for DPAPI.
- **DCERPC/SMB:** hand-rolled in `sm-smb` (no mature pure-Rust SMB2 client exists); binary
  parsing via `zerocopy`/`binrw` or manual `bytes`.
- **State/resume:** `rusqlite` (bundled) for the checkpoint DB.
- **Report:** `askama` (compile-time typed HTML templates), `csv`+`serde`.
- **Windows fast-path:** `windows-sys` (already integrated).

---

## 2. Concurrency & scale architecture (10k+ hosts, multi-domain)

The core moves from the current sync+rayon model to an **async (tokio) pipeline** for
network stages, with CPU/blocking work offloaded to `spawn_blocking`/`rayon`.

### Pipeline as bounded streams
```
domains ─▶ discover(LDAP) ─▶ hosts ─▶ liveness(445/ICMP) ─▶ live ─▶ smb_session
        ─▶ share_enum ─▶ acl_fetch ─▶ crawl ─▶ secret_parse ─▶ sink(stream to disk + DB)
analysis + report run after sinks drain (or incrementally).
```
Each arrow is a `tokio` stream with a **per-stage `Semaphore`** (concurrency cap) and a
**global rate limiter** (`governor`) to bound packets/sec per subnet/DC. Back-pressure
flows naturally via bounded `mpsc` channels.

### Controls (all configurable)
- `--max-hosts-inflight`, `--max-shares-inflight`, `--max-files-inflight`.
- `--rate <pkts/s>` global + optional per-/24 cap; jitter to avoid lockstep.
- Per-operation timeouts (connect, negotiate, RPC, read) + bounded retries with backoff.
- **Account-lockout guard** (see §4): halts auth after N failures against distinct hosts.

### Streaming output & memory
Never hold the full dataset in RAM. Each stage writes records to:
1. **CSV sinks** (append, buffered) — final artifacts.
2. **SQLite checkpoint DB** — durable state for resume + the source for post-hoc analysis.
Analysis/insights run as SQL aggregates over the DB, so a 10k-host scan isn’t memory-bound.

### Resume & sharding
- Checkpoint DB records per-(host,stage) status (`pending/done/failed/skipped`). `--resume
  <db>` re-enters only incomplete work.
- Multi-domain: a `Domain` is a shard with its own DC set, creds, and base DN; shards run
  concurrently under the same global limits. Output partitions by domain
  (`out/<domain>/...`) plus a merged top-level roll-up.

---

## 3. Core data model (`sm-model`)

Types carry a `domain` tag for multi-domain. Timestamps are `chrono::DateTime<Utc>`
internally (formatted at output). Sketch (additions beyond current model in **bold**):

```rust
struct Target     { domain, name, dns, os, flags: TargetFlags }   // flags: alive, p445, p139
struct Share      { domain, host, name, stype: ShareType, remark, path, **tags** }
struct ShareAcl   { host, share, trustee: Trustee, rights: RightsMask, kind: Allow|Deny, **inherited** }
struct Trustee    { sid: Sid, name: Option<String>, kind: SidNameUse }      // **SID-first**
struct FileEntry  { host, share, rel_path, is_dir, size, times: FileTimes, interest }
struct Secret     { host, share, source_path, parser, kind, username, secret, **decrypted: bool**, note }
struct Finding    { host, share, trustee, rights, risk: RiskLevel, reason }
struct Insights   { summaries, folder_groups, timelines, peer, exposure }  // §9
```
`RightsMask` is a typed bitflags over the Windows access mask with `.to_canonical()` →
Read/Change/Full and `.is_write()`. `Sid` is parsed/structured (not just a string) so
analysis can reason about well-known SIDs (S-1-1-0 Everyone, S-1-5-11 Auth Users, …)
independent of localized names — this also sidesteps the host locale (cf. the Turkish-I
issue noted in project memory; Rust casing is locale-independent, but SID-first is still
more robust).

---

## 4. Auth subsystem (`sm-auth`)

A single credential abstraction drives both SMB session-setup and LDAP binds, across
backends, via `sspi-rs`.

```rust
enum Credential {
    CurrentContext,                                   // caller token / default ccache
    Anonymous,                                        // null session
    Password   { domain, user, password: Secret },
    NtlmHash   { domain, user, nt: [u8;16] },         // pass-the-hash (lm optional)
    Kerberos   { ccache: Option<Path>, keytab: Option<Path>, realm, kdc: Option<Host> },
}
struct AuthContext { cred: Credential, prefer: AuthProto, signing: Signing }  // Negotiate|Ntlm|Kerberos
```

### Mechanism mapping
| Credential | Pure-Rust SMB (`sm-smb`) | Win32 fast-path | LDAP (`sm-ldap`) |
|---|---|---|---|
| CurrentContext | SSPI current (Win) / ccache (Lin) | native token | GSSAPI/SSO |
| Anonymous | null session setup | `WNetAddConnection2` guest | anonymous bind |
| Password | NTLMSSP/SPNEGO via sspi | `WNetAddConnection2` | simple bind (LDAPS) |
| **NtlmHash (PtH)** | **sspi NTLM seeded with NT hash** | *not supported* → routed to pure-Rust | n/a (hash→no simple bind) |
| **Kerberos** | **sspi Kerberos (ccache/keytab)** | SSO ticket only | SASL/GSSAPI bind |

Because Win32 can’t do PtH/Kerberos-with-explicit-material, the backend selector
(§5.3) **auto-routes** those credentials to the pure-Rust client even on Windows.

### Edge cases planned
- **Null/anonymous** IPC$ session (legacy enumeration) and **guest** fallback (opt-in).
- **Local vs domain** accounts: `.\user` / `HOST\user` → workstation auth; empty domain →
  derive from target.
- **Alternate/trusted domain**: creds’ domain ≠ target domain (cross-trust); Kerberos realm
  referral handling.
- **Credential input hygiene**: `-p` is discouraged (leaks via process list); support
  `--password-file`, `--password-stdin`, `--nt-hash`, `--hash-file`, `KRB5CCNAME`, and env
  vars. Secrets stored in a `zeroize`-wrapped `Secret` type.
- **Hash formats**: accept `LM:NT` or bare NT (32 hex); validate length.
- **Kerberos specifics**: realm/KDC discovery (SRV records / `--kdc`), clock-skew tolerance,
  SPN build `cifs/host` and `ldap/dc`.
- **SMB signing / downgrade**: honor server-required signing; `--no-signing` only as override;
  never silently downgrade below SMB2.
- **Account-lockout guard** (opsec-critical): optional pre-flight single-host cred validation;
  global counter halts further auth after `--lockout-threshold` failures across distinct
  hosts; respects domain lockout policy if readable from LDAP.

---

## 5. SMB stack (`sm-smb`)

### 5.1 Pure-Rust SMB2/3 client (the big build)
Async client over TCP/445 (optional NetBIOS/139). Scope needed for parity:

```
transport:     framed SMB2 over TCP (4-byte length), optional NBSS
negotiate:     SMB2 NEGOTIATE (2.1–3.1.1), dialect select, preauth integrity (3.1.1),
               encryption caps (AES-128-CCM/GCM) — signing/sealing via sm-auth session key
session setup: SPNEGO/NTLMSSP/Kerberos via sspi (multi-leg), derive signing/encryption keys
tree connect:  TREE_CONNECT \\host\IPC$ (RPC) and \\host\<share> (files)
file ops:      CREATE / QUERY_DIRECTORY (FileIdBothDirectoryInformation) / READ / QUERY_INFO
               / CLOSE  — powers crawl + reading files for secret parsing
security:      QUERY_INFO (SMB2 0x03 security-info) → share/file SECURITY_DESCRIPTOR → DACL
```

### 5.2 DCERPC + MS-SRVS (share enumeration & ACLs)
Share **enumeration** uses MS-SRVS over `\PIPE\srvsvc`:
```
DCERPC bind (srvsvc UUID), NetrShareEnum (level 1/502), NetrShareGetInfo (502 → SD)
```
This mirrors what the Windows API returned, but under our chosen credential. Share-level
DACLs come from the 502 security descriptor; file/dir DACLs (optional, deeper) via SMB2
QUERY_INFO on the object.

### 5.3 Backend trait & selection
```rust
#[async_trait] trait SmbBackend: Send + Sync {
    async fn connect(&self, host: &str, auth: &AuthContext) -> Result<Session>;
}
#[async_trait] trait Session: Send + Sync {
    async fn list_shares(&self) -> Result<Vec<Share>>;
    async fn share_acls(&self, share: &str) -> Result<Vec<ShareAcl>>;
    async fn list_dir(&self, share: &str, path: &str) -> Result<Vec<FileEntry>>;
    async fn read_file(&self, share: &str, path: &str, cap: u64) -> Result<Vec<u8>>;
}
```
Selection order per (host, credential):
1. Credential needs PtH/Kerberos-material, or non-Windows target/host → **pure-Rust**.
2. Windows host + SSO/password + `--prefer-native` → **Win32 fast-path** (lowest overhead).
3. Fallbacks on protocol error (e.g., native→pure-Rust) are logged, not silent.

The existing Win32 backend implements `Session` by wrapping `WNetAddConnection2` (for
password) + `NetShareEnum`/UNC + `std::fs` (via `spawn_blocking`).

### 5.4 Risks
Writing SMB2/3 + DCERPC is the single largest effort and the main schedule risk. Mitigation:
build incrementally against a known-good server (Samba + Windows), test with captured
packets and MS-SMB2/MS-SRVS spec vectors, and keep the Win32 path as the Windows oracle to
diff against.

---

## 6. Discovery (`sm-ldap`)

- **Binds**: anonymous, simple (over LDAPS/`StartTLS`, rustls), SASL/GSSAPI (Kerberos via
  sspi), current-context SSO. PtH is not usable for LDAP simple bind; Kerberos is the hash-
  free path for LDAP.
- **Queries**: paged (`1.2.840.113556.1.4.319`, page 1000) `(objectCategory=computer)`;
  pull `dNSHostName, operatingSystem, lastLogonTimestamp, userAccountControl`; filter
  disabled accounts; optional OU scoping.
- **Multi-domain / forest**: enumerate domains from `--domains`, a file, or forest discovery
  (`configurationNamingContext` → partitions); per-domain DC selection via SRV
  (`_ldap._tcp.dc._msdcs.<domain>`); trust-aware.
- **Enrichment** (feeds insights): SPNs, computer descriptions, OS, last-logon.
- Output: `Target`s tagged by domain, deduped by FQDN/SID.

---

## 7. Crawl & file listing (`sm-crawl`)

Refactored to operate over the `Session` trait (not just UNC), so it works identically on
native and pure-Rust backends, Windows and Linux.
- `FileLister` = `Session::list_dir`; recursion with depth/count caps, symlink/reparse skip
  (already implemented for UNC — generalized).
- Interesting-file matcher (done) stays; pattern lists become config-tunable.
- Captures `FileTimes` (create/modify/access) for timelines (§9).
- **Secret hand-off**: when a file name matches a parser trigger (§8) and is ≤ size cap, its
  bytes are fetched (`Session::read_file`) and queued for parsing — inline to avoid a second
  pass, bounded by the files-inflight semaphore.

---

## 8. Secrets (`sm-secrets`)

### 8.1 Parser framework
```rust
trait SecretParser: Send + Sync {
    fn triggers(&self) -> &[Trigger];       // by exact name, glob, extension, or content sniff
    fn parse(&self, ctx: &FileCtx) -> Vec<Secret>;   // pure: bytes/text in → records out
}
```
A registry indexes parsers by trigger for O(1) dispatch during crawl. Each parser is pure
and unit-tested against fixtures from `../../Scripts/SampleConfigs`. Port the ~40 PHS
parsers (web.config, machine.config, unattend/sysprep, tomcat-users, .netrc, .pgpass,
my.cnf, php.ini, winscp.ini, putty.reg, vnc.ini, krb5.conf, smb.conf, wp-config.php, GPP
groups/services/scheduledtasks/datasources.xml, cisco configs, SiteManager.xml, dbvis,
jboss, grub, shadow, fetchmailrc, git-credentials, …).

### 8.2 Known-key crypto
- **GPP cpassword**: AES-256-CBC with Microsoft’s published key → plaintext.
- **Cisco Type 7**: XOR with the known constant.
- Base64/hex helpers; WinSCP/PuTTY/VNC obfuscation; dbvis; etc. (match PHS behavior,
  including its documented false-positive fixes).

### 8.3 DPAPI (deep decryption)
`dpapi` module (leveraging the `dpapi` crate where possible):
- **Blob detection**: recognize `DPAPI_BLOB` magic in parsed values/files.
- **Key sources** (tried in order, as available):
  1. **User masterkeys** harvested from crawl
     (`\Users\*\AppData\Roaming\Microsoft\Protect\<SID>\*`) + the user’s password/NT hash
     (`--dpapi-password` / derived from supplied creds) → decrypt masterkey → blob.
  2. **Domain backup key** (`--dpapi-pvk` or fetched live via MS-BKRP `BackuprKey` when we
     have a DC session) → decrypt any domain-user masterkey offline. This is the high-value
     path and the reason “deep” was chosen.
  3. **Machine DPAPI** (LSA secrets) — only if SYSTEM/SECURITY hives are found in shares;
     otherwise flagged `decrypted=false` with the reason.
- Output `Secret{ decrypted, note }`; never fail the scan on a blob we can’t open.
- **Safety/opsec**: DPAPI material and the domain backup key are highly sensitive — gated
  behind explicit flags, `zeroize`d, never logged, and excluded from the HTML report unless
  `--include-secrets-in-report`.

---

## 9. Analysis & insights (`sm-analysis`)

`privileges` (done) + `insights` computed as SQL aggregates over the checkpoint DB:
- **Summaries**: computer/share/ACL counts + percentages (per domain and overall).
- **Folder groups**: hash each share’s directory listing (normalized) → cluster look-alike
  shares; count members.
- **Timelines**: create/modify/access histograms (e.g., last-90-day buckets) for spotting
  bulk share creation.
- **Peer comparison / risk exposure / data exposure**: aggregate shares/ACLs/interesting
  files by host/owner/group; top-N owners, names, groups.
- Definitions mirror PHS; any deliberate deviation is documented in code + report footnote.

---

## 10. Output (`sm-report`)

Two schemas from one in-memory/DB model:

### 10.1 Clean modern schema (default)
- Normalized, typed CSVs: `computers`, `shares`, `share_acls`, `files`, `interesting_files`,
  `secrets`, `findings`, `insights_*`. Stable snake_case columns, SID + resolved name, domain
  column, ISO-8601 UTC times.
- Modern HTML dashboard (askama templates), ShareMapper-branded, reusing
  `../../Scripts/JavaScript` (cytoscape ShareGraph, apexcharts) — restyled, responsive,
  dark/light.

### 10.2 Legacy PHS-compatible export (`--compat phs`)
- Emits the original PowerHuntShares CSV **filenames and column order**, plus (optionally)
  its dashboard page structure, so existing downstream workflows keep working. Implemented as
  a thin **adapter** over the clean model (a mapping table PHS-column → model-field), not a
  parallel code path. Lives in `sm-report::compat`. Verified by diffing against the PHS
  sample outputs.
- `--compat both` writes clean + legacy side by side.

The “extra attribute”: the clean schema is primary; legacy is a selectable export view. New
fields (e.g., SID, domain, `decrypted`) appear only in the clean schema so legacy stays
byte-compatible.

---

## 11. Config & CLI (`app/sharemapper`)

- CLI (clap) for common flags; a **config file** (TOML) for tunable rule sets: excessive
  trustees, excluded/high-risk share names, interesting-file patterns, parser toggles, rate
  limits. CLI overrides config overrides defaults.
- Credential flags per §4 (file/stdin/env, never require plaintext on argv).
- `--resume <db>`, `--shard`, `--compat`, `--prefer-native`, concurrency/rate flags.

## 12. Errors, logging, observability
- `thiserror` per-crate error enums; `anyhow` at the binary edge; **per-(host,share,file)
  isolation** — one failure never aborts the scan (recorded in the DB with a reason).
- `tracing` structured logs + a live progress line (hosts/shares/files done, found, errors);
  `--verbose`, `--log-file`, optional JSON logs.

## 13. Testing strategy
- **Unit**: analysis, parsers (fixtures), crypto (RFC/MS test vectors for NTLM/Kerberos/
  DPAPI), mask/SID mapping, rights canonicalization.
- **Protocol**: SMB2/DCERPC encoders/decoders against captured frames + spec vectors.
- **Integration (Windows)**: local shares/UNC on a dev box (as in Phase 0/2); diff pure-Rust
  vs Win32 backend on the same host as an oracle.
- **Integration (Linux)**: a Samba container seeded with shares, ACLs, and planted config
  files; CI matrix (Windows-gnu + Linux).
- **Lab**: a small AD for LDAP/Kerberos/PtH/DPAPI-domain-key paths (can’t be tested on this
  WORKGROUP box — gated behind a lab profile before those are called “done”).

## 14. Security & safety
Offensive tooling: authenticated/authorized use only. Design-level guards: account-lockout
protection, rate limiting, no evasion features, `zeroize` for all secrets/keys, sensitive
material excluded from reports by default, and clear docs on opsec (signing, null sessions,
DPAPI key handling).

---

## 15. Delivery mapping (how this design lands over the phases)
- **M1**: async core + `sm-pipeline` + `sm-auth` (password/SSO/PtH/Kerberos via sspi) +
  `sm-smb` pure-Rust (negotiate/session/tree/srvsvc enum + ACLs + dir/read) + crawl over the
  trait. → authenticate anywhere, inventory shares+ACLs, crawl. **This is the heavy lift.**
- **M2**: `sm-secrets` (parsers + known-key crypto + DPAPI) + `sm-analysis::insights`.
- **M3**: `sm-report` clean dashboard + `--compat phs`. Declares parity.
- **M4**: Linux/Samba hardening, multi-domain/forest at scale, CI/releases, perf.

## 16. Open decisions (deferred, with current defaults)
1. **NetBIOS/139 + SMB1**: default **off** (SMB2+ only). Add SMB1/139 only if legacy targets
   demand it (opt-in, flagged). — *confirm if legacy SMB1 hosts are in scope.*
2. **File-level DACLs** (beyond share-level): default **off** (expensive at 10k scale);
   enable per-share with `--file-acls`. — *confirm need.*
3. **Live DPAPI domain backup-key fetch** (MS-BKRP) vs `--dpapi-pvk` only: default support
   both; live fetch requires DA-equivalent rights. — *confirm appetite for live BKRP.*
4. **Report JS**: reuse PHS’s cytoscape/apexcharts assets vs a modern chart lib. Default
   **reuse** (faster to parity). — *confirm if a redesign is wanted.*
5. **SQLite dependency** for state vs JSONL: default **SQLite** (resume + SQL insights).
```
