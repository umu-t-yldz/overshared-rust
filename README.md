# overShared (Rust)

A cross-platform Rust rewrite of overShared: discover Active Directory computers, enumerate
SMB shares and their ACLs, crawl readable shares, recover credentials from the files found,
flag excessive-privilege / high-risk exposures, and produce a self-contained interactive report.

> **Status: 1.0 — production-ready core, live-verified against a real Windows Server 2025 domain
> controller.** Discovery, SMB share + ACL enumeration (two backends), recursive crawling, a
> 57-parser secret-extraction engine with known-key crypto and offline DPAPI decryption, post-scan
> insights, an interactive HTML dashboard (with an optional pan/zoom/drag ShareGraph), modern CSV +
> JSON output, and a legacy PowerHuntShares-compatible export — all implemented and verified. The
> pure-Rust backend authenticates (NTLMv2 + **pass-the-hash**), negotiates **SMB 3.1.1**, signs
> against a **signing-required** host, and **AES-128-GCM encrypts** (auto-engaging on
> encrypt-required shares); against the `lab.local` DC it discovers domain computers, enumerates
> the DC's shares with mandatory signing, and resolves **every** ACL SID to a name (well-known RIDs
> statically, custom domain principals via live MS-LSAT `LsarLookupSids` over `\lsarpc`).
>
> The **pure-Rust Kerberos stack (`sm-krb`)** is complete and live-verified end-to-end: AES
> etype 17/18 crypto, AS-REQ/TGS-REQ, SPNEGO AP-REQ, `--kerberos` SMB auth, **pass-the-ticket**
> (`.kirbi`), **pass-the-key** (`--aes-key`), **Kerberoasting**, **AS-REP roasting**, a **ccache**
> (`KRB5CCNAME`) parser, **delegation discovery**, **GSS-SPNEGO sealed LDAP over 389**
> (`--ldap-seal`, no LDAPS needed), **DCERPC packet privacy** (Kerberos sign+seal over named
> pipes), and **MS-BKRP** domain backup public-key retrieval — all against the live DC. See
> `PROGRESS.md` for the full chunk log and `PLAN.md` for the roadmap beyond 1.0.

## Pipeline

```
discover (AD LDAP / host list / --local-path)
  -> filter TCP/445 -> enumerate shares + ACLs -> crawl readable shares
  -> extract secrets -> analyze (excessive/high-risk) -> insights
  -> CSV + results.json + interactive HTML  (+ optional --compat phs legacy CSVs)
```

## SMB backends

Share enumeration sits behind a `ShareEnumerator` trait; `smb::make_enumerator` picks a backend
from the credentials given:

| Selected when | Backend | Notes |
|---|---|---|
| explicit creds (`-p`/`--nt-hash`) or `--pure` | `pure-rust` | In-house async SMB2/3 (MS-SMB2): NEGOTIATE up to **SMB 3.1.1** (large-MTU + preauth-integrity negotiate context) → NTLMv2 / **pass-the-hash** session-setup → TREE_CONNECT → DCERPC `srvsvc` `NetrShareEnum` + level-502 share DACLs → CREATE/QUERY_DIRECTORY/READ. **SMB2/3 signing** (HMAC-SHA256 / AES-128-CMAC, SP800-108 KDF) is auto-enabled on authenticated sessions and **server responses are verified**, so it works against **signing-*required*** hosts (3.1.1 preauth-integrity hash) as well as the Server 2025 enabled-not-required default. **SMB3 encryption** (AES-128-GCM over the TRANSFORM_HEADER) is supported too and auto-engages when a share is flagged encrypt-required. No C deps. **Verified vs real Server 2025 (dialect 0x0311, NTLMv2 + pass-the-hash, signed + encrypted enum).** |
| Windows, caller's context | `windows-native` | `NetShareEnum` (502) + DACL/SID resolution using the current security context. **Verified.** |
| `--features smb` (Linux) | `libsmbclient` | via `pavao`; names today, ACLs a follow-up |

## Secret extraction

Crawled files are run through `sm-secrets` (a `SecretParser` + `Registry` framework). **57 parsers**:
GPP `cpassword`, `web.config`, unattend/sysprep, `.netrc`, RDP, PowerShell history, KeePass, SNMP,
SSH private keys, PuTTY `.ppk`, git-credentials, `.npmrc`, `.pypirc`, AWS/s3cmd credentials, `.env`,
kubeconfig, Docker config, Azure tokens, `my.cnf`, `.pgpass`, `wp-config.php`, Tomcat users,
Jenkins credentials, FileZilla, WinSCP, VNC, `.htpasswd`, Maven `settings.xml`, `.properties`,
Terraform `.tfvars`, `redis.conf`, Sublime `sftp-config.json`, Ansible (vault + inventory vars),
Tomcat `context.xml`/`server.xml`, Cisco IOS configs (**Type 7 decode**), .NET Core
`appsettings.json`, `NuGet.config` (ClearText vs DPAPI), `docker-compose.yml` env,
Unix `/etc/shadow` hashes, gcloud ADC / GCP service-account keys, OpenVPN `.ovpn`
(inline auth-user-pass), Java JDBC (`persistence.xml` / `hibernate`), Terraform state
(`.tfstate`), PowerShell `Export-Clixml` PSCredential (`.clixml`), Chrome/Edge `Local State`
(`os_crypt.encrypted_key` — the DPAPI-sealed browser master key), HashiCorp `.vault-token`,
`rclone.conf` (reversible "obscure" passwords + S3 / OAuth credentials), `.boto` (GCS/AWS keys),
`wpa_supplicant.conf` (Wi-Fi PSK), **PKCS#12/PFX bundles** (`.pfx`/`.p12` — certificate + private
key, DER-validated), **Java keystores** (`.jks`/`.jceks`/`cacerts` — magic-identified, `changeit`
default hint), **OLE DB Data Link** (`.udl`) connection strings, **Firefox/Thunderbird**
(`logins.json` — NSS-encrypted saved logins, per-site), **Terraform/OpenTofu**
(`credentials.tfrc.json` — plaintext Terraform Cloud/Enterprise API token), **MSAL token cache**
(`msal_token_cache.json` — Azure AD access/refresh/id bearer tokens, used by Azure CLI / Azure
PowerShell), **GitHub CLI** (`hosts.yml` — `oauth_token` repo/org access tokens), and **AWS SSO /
CLI token caches** (sha-named `*.json` under `.aws/sso/cache` and `.aws/cli/cache`, matched by a
path-aware trigger — SSO access token + client secret, and temporary STS credentials).

Known-key / reversible crypto is decoded in place (verified against published or per-spec vectors):

| Scheme | Result |
|---|---|
| GPP `cpassword` (AES-256-CBC, MS14-025 key) | plaintext |
| Cisco Type 7 | plaintext |
| WinSCP obfuscation | plaintext |
| VNC fixed-key DES | plaintext (≤8 chars) |
| rclone `obscure` (AES-256-CTR, hardcoded key) | plaintext |
| Docker `auth` / FileZilla / base64 blobs | decoded to plaintext |

Each finding is marked `decrypted` (plaintext) or not (one-way hash / still-encrypted), both in
`secrets.csv` and in the report.

### Offline DPAPI decryption

`sm-secrets::dpapi` implements the full Windows DPAPI chain so the many DPAPI-protected blobs the
parsers flag (saved RDP/credential-manager passwords, NuGet, PowerShell `SecureString`s, browser
creds, …) can be turned into plaintext offline:

1. derive the user key from the account password **or NT hash** (pass-the-hash) + SID,
2. decrypt the user's master-key file (`%APPDATA%\Microsoft\Protect\<SID>\<GUID>`) to its 64-byte
   master key,
3. decrypt the protected blob with that master key (AES-256/3DES, SHA-512/SHA-1, optional entropy),
   verifying the DPAPI integrity signature.

The algorithm is validated in-tree against the public cross-implementation test vectors (a real
Windows master-key file and two protected blobs). A CLI example drives all of it:

```sh
# decrypt a master-key file, then a protected blob, from a password
cargo run -p sm-secrets --example dpapi -- \
  --masterkey <mkfile> --sid S-1-5-21-... --password 'Passw0rd!' --blob <blob> [--entropy <str>]

# pass-the-hash, or decrypt a blob directly from an already-recovered 64-byte master key
cargo run -p sm-secrets --example dpapi -- --masterkey <mkfile> --sid S-1-5-21-... --nthash <hex> --blob <blob>
cargo run -p sm-secrets --example dpapi -- --blob <blob> --key <128-hex>
```

## Build

Core builds everywhere with no C/system dependencies (the pure-Rust SMB stack is included):

```sh
cargo build --release
```

The optional `libsmbclient` backend (Linux) is behind a feature:

```sh
sudo apt install libsmbclient-dev     # Debian/Ubuntu/Kali
cargo build --release --features smb
```

### Building on Windows (this dev box)

Core builds on Windows with the GNU toolchain (no Visual Studio Build Tools required):

* Rust via `rustup`, default host `x86_64-pc-windows-gnu`.
* A UCRT MinGW (WinLibs) at `C:\Users\Administrator\opt\mingw64` — its `bin\` on `PATH`.
* `.cargo/config.toml` forces `-C link-self-contained=yes` for `windows-gnu` (bundled MinGW
  CRT/import-libs; avoids a UCRT ABI mismatch). Target-scoped; does not affect Linux.

```powershell
.\build.ps1          # debug build (sets PATH + RUSTFLAGS)
.\build.ps1 test     # unit tests
.\build.ps1 release  # optimized build
```

The `smb` feature (libsmbclient) is not buildable on Windows — build it on Linux.

## Usage

```sh
# AD discovery over LDAP/389 (anonymous/current context)
overshared --dc 10.0.0.1 --domain demo.local -o out/

# AD discovery over LDAPS against a modern DC (needs TLS; it rejects unsigned 389 binds)
overshared --dc 10.0.0.1 --domain demo.local --ldaps -u 'DEMO\svc' -p 'Passw0rd!' -o out/
#   add --ldap-insecure if the DC's LDAPS cert is self-signed / from an internal CA

# Remote auth with the pure-Rust backend: password or pass-the-hash
overshared --target fileserver01 -u 'DEMO\svc' -p 'Passw0rd!' -o out/
overshared --target fileserver01 -u 'DEMO\svc' --nt-hash <NTHASH> -o out/

# Explicit target / host list (skips AD discovery)
overshared --target fs01 -o out/
overshared --host-file hosts.txt -o out/

# Offline: triage a mounted/copied share with the full pipeline, no network
overshared --local-path /mnt/evidence/share -o out/

# Also emit legacy PowerHuntShares-compatible CSVs alongside the modern output
overshared --target fs01 -u user -p pass --compat phs -o out/
```

### Flags

Discovery: `--dc`, `--domain`, `--base-dn`, `--target`, `--host-file`, `--local-path`,
`--ldaps` (LDAPS/636 — required against a modern DC that refuses unsigned 389 binds),
`--ldap-insecure` (accept a self-signed/internal-CA LDAPS cert).
Auth: `-u/--username`, `-p/--password`, `--password-file`, `--nt-hash`, `--pure`,
`--dpapi-sid` (account SID for auto-decrypting DPAPI secrets when a master-key file is crawled).
Crawl: `--no-crawl`, `--max-depth`, `--max-files`, `--no-secrets`, `--crawl-admin`,
`--interesting-ext`, `--interesting-name`.
Analysis/output: `--extra-trustees`, `--no-port-filter`, `--threads`, `--timeout-ms`,
`--rate-limit <conn/sec>` (throttle new SMB connections; 0 = unlimited),
`--resume <file>` (checkpoint progress to NDJSON so a re-run resumes an interrupted large scan: the
enumeration phase is cached in `<file>` and, on the pure-Rust crawl path, the crawl + recovered
secrets are cached in a sibling `<file>.crawl` — a fully-cached host is replayed with no
re-authentication, and its secrets survive even though file content is never serialized),
`--compat phs`, `--fail-on <none|read|write|high>` (exit 2 for CI gating), `-o/--output`,
`--config <file>` (load a TOML scan profile — see below).
See `overshared --help`.

### Scan profiles (`--config`)

`--config <file>` loads a TOML **scan profile**: non-secret tuning options kept out of the command
line. Precedence is **explicit CLI arg > profile value > built-in default**, so a flag you pass
always wins over the profile (even when it equals the default), and the profile wins over the
built-in defaults. When `--config` is absent, behavior is byte-for-byte unchanged.

One exception: a **boolean flag enabled by the profile cannot be disabled on the command line** —
the boolean flags have no `--no-<flag>` negation, so once the profile sets one `true` there is no
CLI switch to turn it back off for a single run. Edit the profile (or remove the key) to disable it.

A profile is a single `[scan]` table whose kebab-case keys mirror the long flags:

```toml
[scan]
threads = 100
timeout-ms = 1500
rate-limit = 20.0            # new SMB connections/sec (0 = unlimited)
max-depth = 4
max-files = 50000
no-port-filter = false
crawl-admin = true
bloodhound = true
fail-on = "high"             # none | read | write | high
interesting-ext = ["dwg", "rvt"]          # array…
interesting-name = "projectx,merger"      # …or a comma-string
extra-trustees = ["Contractors", "Interns"]
rules = "hunt-rules.toml"
output = "scan-out"
compat = "phs"
```

Profile-able keys: `threads`, `timeout-ms`, `rate-limit`, `max-depth`, `max-files`, `no-crawl`,
`no-secrets`, `no-content-rules`, `no-port-filter`, `crawl-admin`, `pure`, `bloodhound`, `ldaps`,
`ldap-insecure`, `fail-on`, `rules`, `output`, `interesting-ext`, `interesting-name`,
`extra-trustees`, `compat`.

A profile carries **no secrets or targets**: credential, target, and mode-switch keys (e.g.
`username`, `password`, `nt-hash`, `dc`, `domain`, `target`, `local-path`, `kerberos`, `resume`,
`config`) are rejected with a hard error, as are unknown keys and wrong value types.

### Outputs (in `--output`)

`computers.csv`, `share-acls.csv`, `share-files.csv`, `interesting-files.csv`, `findings.csv`,
`secrets.csv`, `share-profiles.csv` (deterministic per-share **purpose + sensitivity** profiles;
empty / 0-byte file when there are no profiles), `insights-summary.csv`, `insights-rollups.csv`, `results.json` (full
structured dump), and `OverSharedReport.html` (interactive dashboard: summary cards, insight
bar-rollups, a **ShareGraph** force-directed `computer → share → trustee` relationship graph
(dep-free SVG), an exposure-by-trustee view, a **prioritised remediation-guidance** section, and
searchable/sortable Findings / Shares&ACLs / Interesting-Files / Secrets / **Share Profiles** /
Computers tabs). Generate a sample dashboard
from synthetic data with
`cargo run -p overshared --example sample_report`. With
`--compat phs`: `<domain>-Shares-Inventory-All-ACL.csv`, `-Shares-Extracted-Secrets.csv`,
`-Shares-Interesting-Files.csv`, and the `-Shares-Inventory-Excessive-Privileges[-Read|-Write|-HighRisk].csv` set.

## Analysis rules

* **Excessive** = an `Allow` ACE for a broad trustee — by name (Everyone, Authenticated Users,
  BUILTIN\Users, Domain Users, Domain Guests, Domain Computers, plus `--extra-trustees`) **or by
  well-known SID** (`S-1-1-0`, `S-1-5-11`, `S-1-5-7`, `S-1-5-32-545`, domain RID 513/514/515).
  Domain-relative SIDs with well-known RIDs (500–527: Administrator, Domain Admins/Users/Guests/
  Computers, Enterprise Admins, …) are resolved to their names statically; **custom principals
  (RID ≥ 1000) are resolved to `DOMAIN\name` via a live MS-LSAT `LsarLookupSids` lookup over
  `\lsarpc`** (one batched call per host, reusing the DCERPC stack).
* **Excluded** from excessive analysis: `print$`, `prnproc$`, `printer`, `netlogon`, `sysvol`.
* **High risk** share names: `wwwroot`, `inetpub`, `c$`, `admin$`.
* Write/modify implied by permissions containing full / change / write / modify.
* **Credential exposure** (high risk): a recovered secret sitting in a share a broad trustee can read.
* **Writable exposure** (high risk): a share a broad trustee can *write* that contains an
  executable or script (`.exe`/`.dll`/`.ps1`/`.bat`/`.msi`/`.jar`/…) — a binary-planting /
  share-poisoning privesc (one finding per share, naming the file).

## Workspace layout

| Crate / module | Responsibility |
|---|---|
| `overshared` (root) | CLI, pipeline, model, analysis, crawl, insights, fingerprint, report (CSV/HTML/JSON/compat) |
| `crates/sm-auth` | Credential model (password / NT-hash / Kerberos), zeroizing secrets, lockout guard |
| `crates/sm-smb` | Pure-Rust SMB2/3 client: wire, transport, NTLM, session, **signing** (`sign`), DCERPC, srvsvc, SD/ACL parsing, ops, `client::{enumerate_host, crawl_host}` |
| `crates/sm-secrets` | Secret-parser framework, 57 parsers, known-key crypto, offline DPAPI (`dpapi`) |

## Roadmap to parity (and beyond)

- [x] Pure-Rust SMB2/3 backend: auth (password + pass-the-hash), share enum, DACLs, dir listing, READ, large-MTU
- [x] Windows-native backend (oracle / fast path)
- [x] Recursive crawl + interesting-file detection; **offline `--local-path`**
- [x] Secret engine (57 parsers) + GPP/Cisco/WinSCP/VNC/rclone/base64 decode
- [x] Insights (13 rollups incl. heuristic share fingerprints [role: web/db/backup/source/…] + data-exposure [files+bytes on flagged shares] + host-exposure peer-comparison [worst hosts] + replicated-exposed-shares across hosts + folder-groups [cluster shares by identical file-listing fingerprint] + file-age histograms [modified/created]) + interactive dashboard (exposure-by-trustee + data-exposed card + 5 tabs); CSV + `results.json`; `--compat phs` legacy export — **Phase-4 analytics complete**
- [x] Exposure cross-reference findings: credential-exposure, writable-executable (binary-planting), and high-value-data (broad-readable backup/db/source/mail/VM share) — all HighRisk
- [x] Heuristic asset fingerprinting (`fingerprint::classify_share` — share role from name + file listing; 9 roles, explainable point score)
- [x] Multi-fragment DCERPC reassembly (large share lists)
- [x] Wire `client::crawl_host` into the binary's `--pure` path — crawl/read over the SMB session as the remote identity; in-session bytes feed the secret engine with no OS `fs::read` (pass-the-hash secret recovery). Routing/mapping/content unit-tested + `--pure` routing smoke-verified; live remote crawl e2e still needs test creds
- [x] >64 KiB DCERPC pipe-READ continuation (drain `STATUS_BUFFER_OVERFLOW` so large share lists aren't truncated)
- [x] SMB2/3 message signing (HMAC-SHA256 / AES-CMAC + SP800-108 key KDF; AES-CMAC verified vs RFC 4493), auto-enabled in the live path + **server-response signature verification**
- [x] Offline DPAPI decryption (master-key files + protected blobs, password / pass-the-hash; cross-impl verified) + `Resolver` that harvests master-key files and auto-unseals blobs by GUID (`dpapi --protect-dir`, live-verified)
- [x] ShareGraph force-directed relationship graph (deterministic layout, dep-free static SVG)
- [x] Prioritised remediation-guidance section (recommended action per risk category, severity-ordered)
- [x] Connection-rate throttle (`--rate-limit`, dep-free token bucket) + **enumeration- and crawl-phase resume** (`--resume`, NDJSON; a re-run skips already-enumerated hosts and, on the pure-Rust path, already-crawled hosts — replaying their files + recovered secrets without re-auth; live-verified)
- [~] Async tokio pipeline (bounded `Semaphore` concurrency) — the scheduling primitive `pipeline::run_bounded` is **built & unit-tested** (order-preserving, concurrency-capped) and **crawl-phase resume is done** (extracted-secrets-per-host checkpoint); only the live-path rayon→tokio migration remains, deferred as optional polish
- [x] SMB 3.1.1 negotiate contexts (preauth-integrity hash) → signing against signing-*required* servers (DC prerequisite); live-verified vs Server 2025 (SecurityMode=0x3)
- [x] SMB3 encryption (AES-128-GCM over the TRANSFORM_HEADER; 3.1.1 cipher-key KDF; server-cipher negotiate context) — auto-engages on shares flagged `SMB2_SHAREFLAG_ENCRYPT_DATA`; live-verified vs Server 2025 (full encrypted DCERPC share/ACL enum + transparent encrypt-required-share crawl)
- [x] **Stage B: pure-Rust backend verified against a real `lab.local` DC** — NTLMv2 + mandatory signing enumerates the DC's 11 shares, crawls, and recovers 8 secrets / 16 findings against a Windows2025-mode domain controller
- [x] Well-known domain SID→name resolution (`S-1-5-21-…-RID`, RIDs 500–527 → Administrator/Domain Admins/Users/Guests/Computers/Enterprise Admins/…); live-verified vs the DC
- [x] LSAT SID→name resolution over `\lsarpc` (`LsarOpenPolicy2` + `LsarLookupSids`) — custom domain principals (RID ≥ 1000) resolve to `DOMAIN\name` via one batched lookup per host; hand-rolled NDR, no new deps; live-verified vs the DC (`LAB\smlab_dom_users`, zero raw SIDs)
- [x] LDAP hardened bind — `--ldaps` (LDAPS/636, native-tls) + `--ldap-insecure` for self-signed/internal-CA certs; a plain 389 simple bind is rejected by a modern DC (`strongerAuthRequired`). Live-verified end-to-end (discover → enumerate) vs the `lab.local` DC. (Kerberos/GSSAPI sign+seal over 389 still future work.)
- [ ] SPNEGO/Kerberos (KDC now available on the `lab.local` DC to verify against)
- [x] DPAPI auto-wiring *into the scan* (`--dpapi-sid`): harvest master-key files during crawl, parse SID from their `Protect\<SID>` path, post-process encrypted RDP/PSCredential (hex) + NuGet (base64) findings through the `Resolver` → plaintext inline (runs automatically when a credential is supplied; live-smoke-verified)
- [ ] DPAPI domain backup key (MS-BKRP) for master keys no user credential can unseal; libsmbclient ACLs
- [ ] CI matrix + release binaries (Windows-gnu + Linux)
```
