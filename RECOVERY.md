# RECOVERY — read this first

**Purpose:** if you are a fresh Claude Code session (after a VMware snapshot restore, a reboot
from DC promotion, or a lost session), read this file top to bottom before doing anything. It is
the single source of truth for *where the project is right now* and *what to do next*. Update it
whenever state changes materially.

## LATEST (2026-12-25) — read this first

- **Project renamed `ShareMapper` → `overShared`.** Rust code, the binary (`overshared.exe`), the
  GitHub repo (`umu-t-yldz/overshared-rust`), the `v1.0.0` release, this repo's docs, the memory
  files, AND the sibling PowerShell `Scripts/` (`overShared.psm1`, `Invoke-overShared`,
  `Analyze-overShared.ps1`) are all rebranded. **Preserved (real lab infra — do NOT rename):** the
  DC hostname `ShareMapperWindows(.lab.local)`, `C:\ShareMapperLab\...`, and `SHAREMAPPERWIND$`.
- **1.0 shipped** (`v1.0.0`, out of alpha) — GitHub release with the binary; 7/7 live acceptance.
- **Open PRs (I don't self-merge):** #2 async tokio pipeline (rayon→`run_bounded`, Fable-approved,
  live-identical), #3 MS-BKRP RESTORE RPC (dispatch-verified; end-to-end decrypt deferred). Merge
  on GitHub when ready.
- **v2 roadmap:** `ROADMAP-v2-competitive.md` — **scope is SMB & shares ONLY, not AD assessment**
  (AD attack-paths/ADCS/domain-hygiene/multi-protocol are explicit non-goals). Lanes: content-rule
  engine + document parsing + close MS-BKRP mass-DPAPI (for share-found blobs); BloodHound export of
  *share* edges + share-reachability view; scan diffing + multi-domain share scale; share-exposure
  posture score. Quick wins first (M-v2.1).

### ⚠ FOLDER RENAME STILL PENDING (the one unfinished rebrand step)
The local folder is still `C:\Users\Administrator\Documents\shareMapper` (this file and other docs
already say `...\overShared\...` in anticipation — a deliberate, documented inconsistency). Renaming
it is session-breaking, so finish it from a FRESH session (not one whose cwd is inside the folder):
1. Close any shell/Claude with a cwd inside the folder.
2. Migrate Claude's project memory: copy
   `C:\Users\Administrator\.claude\projects\C--Users-Administrator-Documents-shareMapper`
   → `...\C--Users-Administrator-Documents-overShared` (project key = the path with `:`/`\` → `-`).
3. `Rename-Item C:\Users\Administrator\Documents\shareMapper overShared`.
4. Reopen Claude Code in `C:\Users\Administrator\Documents\overShared\rust`.
5. Verify: `git remote -v` (origin stays `overshared-rust`), then `.\build.ps1 test`.

---

**As of:** 2026-12-23 — **STAGE B DONE: the box is now the `lab.local` DC** (`DomainRole 5`, DC
`ShareMapperWindows.lab.local`, forest/domain mode Windows2025). Domain lab built; pure-Rust backend
live-verified against the DC; domain SID→name resolution (chunks 31–32) + LDAPS discovery (chunk 33)
shipped. **Pure-Rust Kerberos (`crates/sm-krb`) — the "maximalising" track — is DONE through the real
tool: chunks 34–44 done, `--kerberos` + pass-the-ticket + pass-the-key + Kerberoasting + AS-REP roasting LIVE-VERIFIED END-TO-END against the DC**
(AS→TGS→AP-REQ→SPNEGO→SESSION_SETUP; the actual `overshared` binary runs the full discovery→enumerate→
crawl→secrets→report pipeline over a ticket, no password on the SMB wire — `smlab_dom` recovers 8
secrets, `smlab_da` gets full level-502 DACL risk analysis; chunk 41 adds `--ticket <.kirbi>`
pass-the-ticket from a Rubeus/mimikatz `KRB-CRED`, raw or base64, with NO username/password/AS-REQ;
chunk 42 adds `--aes-key <hex>` pass-the-key from a dumped AES128/256 key, no password; chunk 43 adds
`--kerberoast` → LDAP SPN enum → TGS per account → `$krb5tgs$` hashes; chunk 44 adds `--asrep-roast`
→ pre-auth-disabled enum → bare AS-REQ → `$krb5asrep$` hashes). No
snapshot gating; GitHub is the backup. **Chunks 46–52 are now DONE** (delegation discovery;
the full pure-Rust GSS-SPNEGO sealed-LDAP-over-389 stack, live-verified; MIT ccache parser) **and
so is chunk 51:** the sealed-LDAP (`connect_gss`) path is wired into all of `discovery::ldap`
behind the new `--ldap-seal` flag (a `DiscoveryTransport` abstraction), LIVE-VERIFIED vs the DC.
**Current frontier = MS-BKRP domain backup-key DPAPI** (then optional async-pipeline migration /
ShareGraph polish / ccache `KRB5CCNAME` short-circuit). See PROGRESS.md chunk log + "Next".
**⚠ LAB IP CHANGED: the box is now `192.168.30.145` (was `192.168.30.141`).** Use `.145` for all
live tests (`--dc 192.168.30.145`); the KDC/LDAP/LDAPS services listen there now. Historical chunk
notes below still cite `.141` — that is a record of past runs, not the current address.
**Working dir:** `C:\Users\Administrator\Documents\overShared\rust` (the Rust tool; the parent
`overShared\` also holds the original PowerShell `Scripts/` — **not** part of the Rust project).

---

## What this is

overShared (Rust) — a cross-platform Rust rewrite of NetSPI's PowerHuntShares: discover SMB
shares across a domain, collect ACLs, crawl readable shares, extract secrets, analyze risk, and
emit CSVs + an interactive HTML dashboard. Authorized internal security tooling. It does **not**
shell out to PowerShell at runtime — a pure-Rust SMB2/3 client (`crates/sm-smb`) and a Win32-FFI
native backend (`src/smb/windows_native.rs`) do the scanning.

Roadmap/status detail lives in `PROGRESS.md`; the build plan in `PLAN.md`. This file is the
fast-orientation + recovery layer on top of those.

## Current status (code)

- **325 tests green** (root 108, sm-secrets 100, sm-krb 56, sm-smb 49, sm-auth 8, integration 2+2; +1 doctest ignored).
- **Chunk 53 DONE (2026-12-24): DCERPC packet privacy (Kerberos sign+seal over a named pipe), live-verified.** `sm_krb::gss::{wrap_dce,unwrap_dce}` (DCE in-place CFX wrap), `dcerpc::{build_bind_auth,build_request_sealed,parse_response_sealed}`, and `rpcauth::SealedRpc`. Live: sealed BIND to `\lsarpc` + sealed `LsarOpenPolicy2` → status 0 (`examples/rpc_seal`). Interop gotcha handled: Windows over-reports RPC `auth_length` by 16 trailing zero bytes, so `unwrap_dce` slices exactly `rrc+ec+16` crypto bytes after the token header. This unblocked chunk 54.
- **Chunk 54 DONE (2026-12-24): MS-BKRP domain backup public key over the sealed pipe, live-verified.** New `sm-smb::bkrp` (`\protected_storage`, iface `3dde7c30-...` v1.0, `BackuprKey` opnum 0). `bkrp::retrieve_backup_pubkey` returns the DC's 744-byte domain backup public key as a DER X.509 cert (`examples/bkrp_pubkey`). The LSA `G$BCKUPKEY_*` path (`LsarRetrievePrivateData`) is remote-hardened on this 2025 DC (returns `OBJECT_NAME_NOT_FOUND` even for a DA), so we used MS-BKRP. Interop notes: `pGuidActionAgent` is a `[ref]` GUID inline (no referent id, else `RPC_X_BAD_STUB_DATA`); the retrieve action GUID is `{018FF48A-EABA-40C6-8F6D-72370240E967}` (not `{7F752B10-...}` = the wrap action). The private key / offline domain-wide DPAPI decryption is NOT exposed by this action (future: server-side `BACKUPKEY_RESTORE_GUID`). Current frontier: optional async-pipeline migration / ShareGraph polish / MS-BKRP RESTORE.
- Chunk 45 `--userlist` AS-REP spray is now **LIVE-VERIFIED** (3-name list, no creds, smlab_dom temp-flagged + reverted) and a leading-UTF-8-BOM strip was added to the userlist parser. Chunks 46–52 + 51 since then (delegation, sealed-LDAP-over-389 stack + its discovery wiring `--ldap-seal`, ccache parser) are all done. Next roadmap items: MS-BKRP; then optional async pipeline / ShareGraph polish / ccache `KRB5CCNAME` short-circuit.
- All three gates green: `fmt`, `clippy -D warnings`, `test --workspace`.
- **UPDATE 2026-12-23 — the detailed chunk line below predates chunks 46–52.** Since chunk 45:
  **(46)** `--delegation` Kerberos delegation discovery (unconstrained / constrained ± protocol
  transition / RBCD, with RBCD SD→SID parsing), live-verified; **(47–50)** the pure-Rust
  **GSS-SPNEGO sealed-LDAP-over-389** stack — LDAP BER codec (47), sync LDAP TCP transport +
  rootDSE (48, live), RFC 4121 CFX wrap/unwrap+MIC (49), and the sealed bind+search live-verified
  vs the DC (50); **(52)** MIT **ccache** (`KRB5CCNAME`) FILE parser. HEAD is **chunk 51a** (the
  backend-independent LDAP Filter descriptor). **315 workspace tests; fmt+clippy clean.**
  **Chunk 51 is now DONE (2026-12-23):** `ldaptcp::connect_gss` is wired into all four
  `discovery::ldap` functions via a `DiscoveryTransport` enum (`Ldap3 { tls }` | `GssSeal`) + a
  `Conn`/`Entry` abstraction; the new `--ldap-seal` flag makes credentialed discovery / `--kerberoast`
  / `--asrep-roast` / `--delegation` bind over GSS-sealed plaintext 389 (no `--ldaps`/cert).
  **LIVE-VERIFIED:** `--delegation --ldap-seal --dc 192.168.30.145 --domain lab.local -u smlab_da`
  → `SHAREMAPPERWIND$ (unconstrained)`, same as the `--ldaps` path. Frontier is now MS-BKRP.
- 57 secret parsers; 13-column insights dashboard; remediation section; heuristic fingerprinting.
- Last completed chunk: **(45)** **roast usability — auto-UPN LDAP bind + `--userlist` AS-REP spray, LIVE-VERIFIED** (288 tests, fmt+clippy clean). `discovery::ldap::connect_and_bind` builds `user@domain` from a bare `--username` (fixes the `invalidCredentials` gotcha); `--userlist <FILE>` roasts a username file with no LDAP/creds (leading UTF-8 BOM stripped). Before it: **(44)** **AS-REP roasting (`--asrep-roast`), LIVE-VERIFIED** — `client::as_rep_roast` sends a bare pre-auth-less AS-REQ (new `messages::build_asrep_roast_req` + `kdc_req_body_ids` advertise raw etype ids `[23,18,17]` — RC4 preferred, never decrypted) → AS-REP enc-part `(etype,cipher)`; `roast::krb5asrep_hash` → `$krb5asrep$` (RC4 lead-16 checksum / AES trailing-12 HMAC). New `discovery::ldap::discover_no_preauth_accounts` (UAC bit `0x400000`). `--asrep-roast` mode: enum → roast (no creds needed to roast; LDAP bind only for enum) → `<output>/asrep_roast.txt`. **Live: temporarily set `DONT_REQ_PREAUTH` on smlab_dom → `$krb5asrep$18$smlab_dom@LAB.LOCAL:…` → reverted the flag (lab restored).** DC returned etype 18 (RC4 disabled on this Server 2025 DC). Before it: **(43)** **Kerberoasting (`--kerberoast`), LIVE-VERIFIED** — new `sm-krb::roast::krb5tgs_hash` parses a `Ticket` (`[APP 1]`)→enc-part `[3]` and formats the impacket/hashcat `$krb5tgs$` (RC4: lead 16-byte checksum; AES: trailing 12-byte HMAC). New `discovery::ldap::discover_spn_accounts` (filter `(&(samAccountType=805306368)(servicePrincipalName=*))`; shares `connect_and_bind`/`resolve_base` with computer discovery). `--kerberoast` mode: TGT (pw/`--ticket`/`--aes-key`) → LDAP SPN enum → `KerberosAuth::ticket_for_spn` per account → hash → `<output>/kerberoast.txt`. `get_tgt` example also prints the roast hash. **Live: `--kerberoast --dc 192.168.30.141 --domain lab.local --username smlab_da@lab.local --password <pw> --ldaps --ldap-insecure` → roasted krbtgt (`kadmin/changepw`) → `$krb5tgs$18$krbtgt$LAB.LOCAL$…`.** NOTE: LDAP simple bind needs UPN/`DOMAIN\user` in `--username` (Kerberos strips to bare). Before it: **(42)** **pass-the-key via `--aes-key`, LIVE-VERIFIED** — `client.rs` refactored: password flow = `derive_user_key` (salt probe + string-to-key) + new `get_tgt_with_key` (single-leg AS-REQ using a supplied `Key` directly, no salt probe). New `--aes-key <hex>` (implies `--kerberos`; 32 hex=AES128, 64 hex=AES256) → `KerberosAuth::acquire_with_key`. Uses AES etype (DC accepts it) so NO RC4. `derive_key` example prints a user's long-term key. **Live: `cargo run -p sm-krb --example derive_key -- 192.168.30.141 lab.local smlab_dom <pw>` → etype-18 key, then `overshared --aes-key <key> --username smlab_dom --domain lab.local --dc 192.168.30.141 --target ShareMapperWindows.lab.local` (no pw) → 11 shares, 24 files, 8 secrets.** 282 tests (root gained its first 2 unit tests, for `parse_aes_key`). Before it: **(41)** **pass-the-ticket via `.kirbi`, LIVE-VERIFIED** — new `sm-krb::kirbi` (`parse_kirbi`/`build_kirbi`) parses a Rubeus/mimikatz **`KRB-CRED` (`[APPLICATION 22]`)** into a `Tgt`: first `tickets[2]` ticket (full `[APP 1]` TLV) + cleartext (etype 0) `EncKrbCredPart [APP 29]`→first `KrbCredInfo` for the session key `[0]` + client realm/name `[1]`/`[2]`. Raw DER **or** base64 (auto-detected; built-in base64 decoder, no new dep); reuses the `asn1` codec. New `--ticket <FILE>` (implies `--kerberos`; realm/user from the ticket, only `--dc`/`--target` needed; no password/AS-REQ) → `smb::pure::KerberosAuth::from_tgt`. `save_kirbi` example exports a live TGT. **Live: `cargo run -p sm-krb --example save_kirbi -- 192.168.30.141 lab.local smlab_dom <pw> t.kirbi` → `overshared --ticket t.kirbi --dc 192.168.30.141 --target ShareMapperWindows.lab.local` (no user/pw) → `pass-the-ticket: loaded TGT for smlab_dom@LAB.LOCAL`, 11 shares, 24 files, 8 secrets** (raw + base64 both verified). 280 tests. Before it: **(40)** `--kerberos` **wired into the binary, LIVE-VERIFIED END-TO-END** — root crate deps `sm-krb`; new `--kerberos` flag + `smb::pure::{KerberosAuth, PureRustEnumerator::new_kerberos, crawl_host_files_kerberos}` + `sm-smb::client::{enumerate_host_kerberos, crawl_host_kerberos}` (client refactored: `enum_after_auth`/`crawl_after_auth`/`connect_negotiate` shared by the NTLM + Kerberos paths). `main` gets **one TGT up front** (bare account from `DOMAIN\user`/`user@REALM`; KDC = `--dc` or `--target`; realm = `--domain`) into a clone-cheap `KerberosAuth` (TGT behind `Arc`); enumerate + crawl each mint a `cifs/<host>` ticket per target → `kerberos_login`. Backend prints `pure-rust (kerberos)`. **Live-verified (the real binary): `cargo run -- --kerberos --dc 192.168.30.141 --domain lab.local --username smlab_dom --password <pw> --target ShareMapperWindows.lab.local`** → 11 shares, 24 files crawled, 8 secrets, 3 findings, no password on the SMB wire; `smlab_da` → 16 ACL rows, 12 findings. Before it: **(39)** pure-Rust **Kerberos SMB auth, FULLY LIVE-VERIFIED** — `sm-smb` deps `sm-krb`; `session::kerberos_login(conn, &Tgt, &ServiceTicket)` + `authenticate_kerberos` run the single-leg SPNEGO SESSION_SETUP, set the 16-byte session key, enable signing. **Gotcha fixed:** omit MUTUAL from both ap-options AND the GSS checksum flags (now 0x3C) → one-shot SUCCESS with the ticket session key (MUTUAL triggers an acceptor-subkey/2-leg dance → SignatureInvalid or MORE_PROCESSING). Example `cargo run -p sm-smb --example kerb_smb -- 192.168.30.141 LAB.LOCAL smlab_da ShareMapperWindows.lab.local` (SMB_PASS in env) → AUTH OK (SIGNED), 11 DC shares enumerated, no password on the SMB wire (both smlab_da and smlab_dom). Before it: **(38)** GSS-API/SPNEGO framing of the AP-REQ for SMB — `sm-krb::spnego`. `build_spnego_ap_req` (GSS `0x8003` checksum, AP-REQ enc usage 11, krb5 GSS token, SPNEGO NegTokenInit) → the SESSION_SETUP security buffer; `parse_neg_token_resp`; `smb_session_key` (first 16 bytes of the service key). Offline-tested; live SMB proof is chunk 39. Before it: **(37)** TGS-REQ → service ticket, **LIVE-VERIFIED vs the real AD KDC** — `sm-krb::tgs` + `client::get_service_ticket`. Authenticator (`[APPLICATION 2]`, keyed body-checksum usage 6) + AP-REQ (`[APPLICATION 14]`, authenticator encrypted usage 7) in PA-TGS-REQ padata → TGS-REQ → TGS-REP enc-part decrypted usage 8 → service session key + ticket. Example: `get_tgt ... cifs/ShareMapperWindows.lab.local` → 1219-byte service ticket, etype-18 key. Before it: **(36)** AS-REQ → TGT, **LIVE-VERIFIED vs the real AD KDC** — `sm-krb::{messages,client,time}`. Two-leg pre-auth over TCP/88 (bare AS-REQ → PREAUTH_REQUIRED+salt → PA-ENC-TIMESTAMP → AS-REP → decrypt enc-part → TGT session key). Example: `cargo run -p sm-krb --example get_tgt -- 192.168.30.141 LAB.LOCAL smlab_da <pw>` → TGT, etype-18 32-byte session key, ~1170-byte ticket. Wrong pw → PREAUTH_FAILED(24), unknown user → PRINCIPAL_UNKNOWN(6). **This interop-proves the chunk-34 crypto both directions against a live KDC.** Before it: **(35)** pure-Rust ASN.1 DER codec — `sm-krb/src/asn1.rs`: hand-rolled TLV encoder (composable free fns) + `Der` cursor decoder for the Kerberos/SPNEGO subset (INTEGER/OCTET STRING/BIT STRING/GeneralString/GeneralizedTime/OID/SEQUENCE + `[n]`/`[APPLICATION n]` tags), KAT-validated incl. the krb5 GSS mech OID `1.2.840.113554.1.2.2` (9 tests). Before it: **(34)** Kerberos crypto core — `crates/sm-krb/crypto.rs`: etype 17/18 (`aes128/256-cts-hmac-sha1-96`), n-fold + PBKDF2 string-to-key + DR/DK + AES-CBC-CTS + HMAC-SHA1-96, RFC 3961/3962 KAT-validated (7 tests). Encrypt path matches impacket/MIT wire format (interop proof comes at the AS-REQ chunk). Before it: **(33)** LDAP hardened bind — `--ldaps`/`--ldap-insecure` (LDAPS/636 via `ldap3`'s `tls` feature = native-tls/schannel; builds on windows-gnu, no C dep). Credentialed `--dc`/`--domain` discovery against a modern DC now works over TLS (plaintext 389 is refused `strongerAuthRequired`). Live-verified end-to-end (discover→enumerate) vs the DC. Before it: **(32)** LSAT SID→name over `\lsarpc` (`sm-smb::lsarpc`: `LsarOpenPolicy2`+`LsarLookupSids`+`LsarClose`, hand-rolled NDR, no new deps) — resolves custom domain principals (RID ≥1000) to `DOMAIN\name` in share ACLs via one batched per-host lookup (`client::resolve_acl_names` → `Ace::name` → `map_share`). **Live-verified vs the DC: `S-1-5-21-…-1126` → `LAB\smlab_dom_users`, zero raw SIDs, risk output unchanged.** Before it: **(31)** well-known domain RID→name resolution — `sm-smb::sd::well_known_name` now resolves `S-1-5-21-<domain>-<RID>` for RIDs 500–527 (Administrator/Domain Admins/Users/Guests/Computers/Enterprise Admins/…); custom RIDs ≥1000 left raw pending LSAT; `domain guests` added to `EXCESSIVE_TRUSTEES` so 514 stays flagged after resolving to a name (detection parity verified byte-identical). **Live-verified vs the DC.** Earlier this session: **Stage B promotion** (box → `lab.local` DC; pure-Rust backend enumerates the DC's 11 shares live), (30) path-aware parser trigger + AWS SSO/CLI token caches → 57 parsers, (29) MSAL + GitHub CLI token-cache parsers, (28) crawl-phase resume (`resume::CrawlCheckpoint`), (27) Firefox/Terraform Cloud parsers, (26) SMB3 AES-128-GCM encryption, (23) SMB 3.1.1 preauth-integrity signing vs a signing-REQUIRED host, (24) server-response signature verification, (25) PKCS#12/Java-keystore/`.udl` parsers. See PROGRESS.md "Done" list.
- **Release binary builds clean** → `target\release\overshared.exe` (~3.8 MB).

## How to build & verify (exact environment — THIS MATTERS, read the gotcha)

Use the repo's **`build.ps1`** — it sets the MinGW linker on PATH and `RUSTFLAGS` in the
environment (needed so build scripts / proc-macros also get self-contained linking):

```powershell
Set-Location C:\Users\Administrator\Documents\overShared\rust
.\build.ps1 test       # cargo test  (gates)
.\build.ps1 release    # cargo build --release  -> target\release\overshared.exe
.\build.ps1            # debug build
```

If invoking cargo by hand, replicate build.ps1 EXACTLY and note two traps:
- **Do NOT pass `--target x86_64-pc-windows-gnu`.** The host toolchain already *is* that triple;
  adding `--target` switches cargo into cross-compile mode and the **build-script** link fails with
  `cannot find -lws2_32 / -lkernel32 / …`. Build with no `--target`; output lands in `target\release\`
  (not `target\x86_64-pc-windows-gnu\release\`). The external MinGW at `opt\mingw64` provides the
  Windows import libs; Rust's `link-self-contained=yes` provides the CRT.
- **Never pipe a native exe through `2>&1`** in PowerShell 5.1 — cargo writes progress to stderr, and
  merging streams turns the first line into a terminating error (trips `ErrorActionPreference=Stop`
  and aborts the build mid-way). Run cargo unredirected and trust `$LASTEXITCODE`.

Manual recipe (if build.ps1 is unavailable):
```powershell
$ErrorActionPreference = "Continue"
$env:Path = "C:\Users\Administrator\opt\mingw64\bin;$env:USERPROFILE\.cargo\bin;" + $env:Path
$env:RUSTFLAGS = "-C link-self-contained=yes"
cargo build --release --manifest-path C:\Users\Administrator\Documents\overShared\rust\Cargo.toml
```

## Invariants / gotchas (don't rediscover these)

- **No runnable doctests** on this target — rustdoc can't link the MinGW runtime (`crt2.o`/`-lbcrypt`).
  Keep doc examples ```` ```ignore ````; `no_run` is not enough. (memory: `env-windows-gnu-doctest-link`)
- **Turkish locale** — use ASCII/ordinal case ops only (`to_ascii_lowercase`, `eq_ignore_ascii_case`);
  culture-sensitive case folding breaks on I/i. (memory: `env-turkish-locale`)
- After any `Edit`, re-run `cargo fmt --all` before the fmt gate (formatting reflow is expected).
- Build artifacts: `target/` is multi-GB and is gitignored — never commit it.

## Toolchain installed on this box (2026-12-08)

- **Chocolatey 2.7.5** at `C:\ProgramData\chocolatey`.
- **GitHub CLI `gh` 2.106.1** at `C:\Program Files\GitHub CLI\gh.exe` (no choco shim; call full path).
- **git 2.56.1** at `C:\Program Files\Git\cmd\git.exe` (full install; prefer over the old portable
  MinGit at `opt\mingit`).
- **Privilege block is LIFTED** — the user added a PowerShell allow rule / changed mode, so registry
  writes, local-user creation, choco bootstrap, etc. now succeed (previously classifier-denied).

## Lab environment

**Goal:** stand up a real test environment on this box so the infra-blocked items (remote crawl
e2e, pass-the-hash, signing-required, Kerberos, LDAP discovery, MS-BKRP) can be *hard-tested*.

**Box facts:** VMware guest; Server 2025; hostname `ShareMapperWindows`; **IP `192.168.30.145`**
(moved from `192.168.30.141` by 2026-12-23 — confirm with `Get-NetIPAddress -AddressFamily IPv4`).
**Now a domain controller** (`lab.local`, NetBIOS `LAB`) as of 2026-12-11 — the Claude session runs
as `LAB\Administrator`. (Was a WORKGROUP standalone server through Stage A.)

**LAB STATE: STAGE A BUILT (2026-12-08).** Root `C:\ShareMapperLab`. Builder (durable copy):
`C:\ShareMapperLab\_build\stageA.ps1` (re-runnable/idempotent).
- **3 local users + group** `smlab_users`: `smlab_user1`, `smlab_svc`, `smlab_pth` (the last for
  pass-the-hash tests). Password is in `C:\ShareMapperLab\LAB-CREDENTIALS.txt` (**on-box only, never
  committed**). Password-policy gotcha: the password must share **no 3+ char token** with any
  account name or display name, or `New-LocalUser` throws `InvalidPasswordException`.
- **6 shares** with varied ACLs + planted synthetic secrets:
  `Public` (Everyone Change), `Finance$` (Everyone Read, web.config creds), `Backups` (Auth Users
  Read, .bak/.vhdx → Backup role), `SourceCode` (Everyone Read, rclone.conf/.boto/wpa/id_rsa →
  Source role), `SQLData$` (Auth Users Read, .mdf/.ldf → Database role), `wwwroot` (Everyone Read,
  unattend.xml → Web role).
- **First hard test PASSED (loopback, native backend):** 9 shares enumerated, 8 secrets recovered
  (incl. rclone `pass` decrypted to `potato` end-to-end), 15 findings — 3 credential-exposure,
  3 high-value-data (Backup/Source/Database roles correctly fingerprinted), excessive-write on
  `Public`, high-risk names on `ADMIN$`/`C$`/`wwwroot`. All correct vs. lab design.
- **Pure-Rust backend + pass-the-hash + SMB3 signing live-verified (2026-12-08):** `--pure -u
  SHAREMAPPERWIND\smlab_admin -p <pw>` and `--nt-hash <hash> -u SHAREMAPPERWIND\smlab_admin` both
  produce findings **identical to the native backend**. This required a code fix (commit after
  580bd6e): signing is now auto-enabled after session setup, because Server 2025 enforces SMB
  signing on an authenticated session even with `RequireSecuritySignature=False` (an unsigned
  TREE_CONNECT → STATUS_ACCESS_DENIED). Lab prep for this: `smlab_admin` added to local
  Administrators + `LocalAccountTokenFilterPolicy=1` (HKLM\…\Policies\System) so a local-admin
  remote token can enumerate. The pw and its NT hash are in `C:\ShareMapperLab\LAB-CREDENTIALS.txt`
  (on-box only); recompute the NT hash any time via `certutil -hashfile <utf16le-pw> MD4`.
- **Many-share enumeration fixed + live-verified (2026-12-08):** a 500-share stress test exposed a
  DCERPC multi-PDU truncation bug (share list silently returned 0 shares on hosts with more than
  ~one fragment of shares); fixed by draining the pipe until a `PFC_LAST` fragment
  (`dcerpc::message_complete`). Re-verified: all 509 shares enumerate.

**Stage B: DONE (2026-12-11) — the box is the `lab.local` DC.** `stageB.ps1` ran `Install-ADDSForest`
and the box rebooted into a Windows2025-mode forest-root DC. Verified live: `DomainRole 5`,
`Get-ADDomain` DNSRoot `lab.local` / NetBIOS `LAB`, DC `ShareMapperWindows.lab.local`, DomainSID
`S-1-5-21-702416465-2486622974-2972522756`, DNS self-resolves `lab.local`→192.168.30.141, and
NTDS/ADWS/KDC/Netlogon/DNS all Running. (This Claude session **survived** the reboot.)
- **What promotion actually did** (differs from the earlier prediction): first-DC promotion
  **migrated the Stage A local users INTO AD** — `smlab_user1/svc/pth/admin` are now *domain*
  accounts (visible in `Get-ADUser`), not removed. The former local `Administrator` is now
  `LAB\Administrator` (the Claude session runs as it). The 6 share *folders + their SMB share
  definitions survived* (`Get-SmbShare` shows all 6); Everyone/Authenticated-Users ACEs are
  well-known SIDs so they still resolve.
- **Domain lab built:** `C:\ShareMapperLab\_build\stageB_lab.ps1` (idempotent) adds `smlab_dom`
  (regular domain user, `smlab_dom_users` group) + `smlab_da` (Domain Admin), both on the existing
  lab password, and grants domain-group ACLs: `LAB\smlab_dom_users` Read on `Finance$`,
  `LAB\Domain Users` Change on `Public` (so there are domain SIDs to enumerate/resolve). It **also
  provisions the LDAPS cert** (see next bullet).
- **LDAPS cert (lab infra — a snapshot restore to before 2026-12-11 loses it):** a fresh AD install
  has no AD CS, so the DC can't do LDAPS until given a Server-Auth cert. `stageB_lab.ps1` creates a
  self-signed cert (FriendlyName `overShared Lab LDAPS`, CN = the DC FQDN) in `LocalMachine\My` and
  restarts NTDS. **Critical detail:** it MUST use the legacy `Microsoft RSA SChannel Cryptographic
  Provider` (KeySpec=KeyExchange) — a default CNG key is NOT selected by Schannel (event 36886 "No
  suitable default server credential", DS event 1220). If `--ldaps` ever fails the TLS handshake,
  re-run `stageB_lab.ps1` (it re-creates the cert if missing) or check the cert is present + NTDS
  was restarted.
- **Existing code live-verified vs the DC (2026-12-11):**
  - **Pure-Rust NTLMv2 + mandatory signing WORKS against the DC:** `--pure --target 192.168.30.141
    -u LAB\smlab_da -p <pw>` → 11 shares (6 lab + SYSVOL/NETLOGON + ADMIN$/C$/IPC$), 38 crawled /
    14 interesting, 8 secrets, 16 findings. The whole pure stack (NTLMv2, SMB signing, DCERPC
    level-502 ACLs, crawl, secret extraction) runs unchanged against a hardened DC. ✓
  - **Every ACL SID now resolves to a name** (chunks 31 + 32): well-known RIDs statically
    (`Domain Users`), custom principals via live LSAT (`LAB\smlab_dom_users`) — zero raw SIDs.
  - **LDAP discovery over LDAPS works** (chunk 33): plaintext `--dc 192.168.30.141 --domain
    lab.local` is refused (`strongerAuthRequired`), but `--dc 192.168.30.141 --domain lab.local
    --ldaps --ldap-insecure -u LAB\smlab_da -p <pw>` discovers the DC → enumerates it end-to-end.
    **LDAPS requires the lab's self-signed cert on the DC** (see the LDAPS-cert note below).
- **Remaining domain features to BUILD** (Stage B is the env to build + verify them):
  **Kerberos/SPNEGO** (KDC available) and **MS-BKRP** domain backup-key DPAPI. (DONE: LSAT SID
  resolution — chunk 32; LDAPS hardened discovery bind — chunk 33.) See PROGRESS.md "Next".

## Git / GitHub

- **git:** `C:\Program Files\Git\cmd\git.exe`. Local repo INITIALIZED in `rust/`, branch `main`.
  Identity is neutral (`overShared Dev <overshared-dev@localhost>`) to avoid committing the user's
  private email. `core.autocrlf=false`.
  - Commits: `c2e6da7` (initial, 203 tests) → … → `2a51976` (chunk 26) → `2a3a10b` (28, crawl resume)
    → `2394286` (29, MSAL/gh) → `c69a30d` (30, path-trigger/AWS) → **this update** (Stage B armed).
- **GitHub remote: WIRED & PUSHED (2026-12-09).** Private repo **`umu-t-yldz/overshared-rust`**
  (`origin`, root = `rust/` only; the parent `Scripts/` / NetSPI PowerShell is NOT in it). `main`
  tracks `origin/main`. `gh` is already authenticated (classic PAT, `repo` scope, account
  `umu-t-yldz`) — verify with `gh auth status`; the token is never printed here.
  - **Routine push:** `git push` (just works). Before any new push, run a secret scan: `git grep`
    the tracked tree for the lab password and NT hash (read them from
    `C:\ShareMapperLab\LAB-CREDENTIALS.txt`) and for the user's email domain — each match count must
    be zero. Do NOT paste those literal values into this or any tracked file; keep the scan patterns
    out of the repo. (Synthetic `smlab_*` usernames are fine.) Lab secrets live only in
    `LAB-CREDENTIALS.txt` (outside the repo, gitignored).
- The VMware snapshot still captures the full working tree + local git history as a second safety net
  (see `SNAPSHOT-DEFENDER.md`); GitHub is the off-box one.

## RESUME HERE (next actions, in order)

1. Confirm gates still green: `.\build.ps1 test`.
2. **GitHub safety net: DONE.** Private repo `umu-t-yldz/overshared-rust` created and `main` pushed
   (12 commits, in sync). Future work: just `git push` after committing (run the pre-push secret
   scan above first).
3. **Hard-testing against Stage A is DONE/verified** (no reboot needed): pure-Rust backend,
   pass-the-hash, SMB3 signing (enabled-not-required), a 509-share multi-PDU enumeration, and —
   as of chunk 23 — **SMB 3.1.1 negotiate contexts + preauth-integrity signing against a
   signing-REQUIRED host** (SecurityMode=0x3). Live finding: a *signed* session-setup leg is
   rejected with STATUS_INVALID_PARAMETER even on a required server, but an *unsigned* final leg is
   accepted; so we send it unsigned, fold it into the preauth hash, and sign from TREE_CONNECT on
   with the 3.1.1 key. Also handles interim STATUS_PENDING async responses (`recv_final`).
4. **Stage B: DONE** (box promoted to the `lab.local` DC; see the Stage B section above). The domain
   lab is built (`smlab_dom`/`smlab_da`, both on the lab password) and the pure-Rust backend is
   live-verified against the DC.
5. **BUILD next — Kerberos (`crates/sm-krb`), the user-chosen "maximalising" track** (no snapshot
   gating; full build autonomy; GitHub is the backup, restore a snapshot only if the box breaks):
   - **DONE (34):** etype 17/18 crypto core — `crypto.rs` (n-fold, PBKDF2 string-to-key, DR/DK,
     AES-CBC-CTS, HMAC-SHA1-96), RFC 3961/3962 KAT-validated. Pure-Rust, **not `sspi`**.
   - **DONE (35):** ASN.1 DER codec — `asn1.rs` (hand-rolled, no `der`/`rasn` dep). Encoder = composable
     free fns returning complete TLVs (`sequence(&[explicit(1, &int(5)), ...])`); decoder = `Der` cursor
     with `enter()` + typed readers (`read_u32`/`read_octet_string`/`read_general_string`/`read_oid`/…).
     Single-byte tags only (all Kerberos/SPNEGO tags < 31). KAT incl. krb5 GSS mech OID. Message structs
     (AS-REQ/REP, PA-DATA, PrincipalName, EncryptedData, Ticket) build on this next.
   - **DONE (36): AS-REQ → TGT, LIVE-VERIFIED** vs `192.168.30.141` realm `LAB.LOCAL`. `messages.rs`
     (AS-REQ/REP, KRB-ERROR, PA-ETYPE-INFO2, EncKDCRepPart), `time.rs` (KerberosTime, no chrono),
     `client.rs` (`get_tgt`, two-leg TCP/88 flow). Example `get_tgt` proves it end-to-end incl. the
     negative paths. The crypto is now interop-confirmed both directions.
   - **DONE (37): TGS-REQ → service ticket, LIVE-VERIFIED.** `tgs.rs` + `get_service_ticket`. Got a
     real `cifs/ShareMapperWindows.lab.local` service ticket (1219 bytes, etype-18 key). Usages 6/7/8
     all wire-correct.
   - **DONE (38): GSS-API/SPNEGO AP-REQ framing** — `sm-krb::spnego::build_spnego_ap_req`.
   - **DONE (39): Kerberos SMB auth, LIVE-VERIFIED** — `sm-smb::session::kerberos_login`. 11 DC shares
     enumerated with a ticket, no password on the SMB wire. (Confirmed: SMB2 session key = first 16
     bytes of the AES256 ticket session key; target reached by SPN FQDN; omit MUTUAL for one-shot.)
   - **DONE (40): `--kerberos` wired into the binary, LIVE-VERIFIED END-TO-END.** `--kerberos` + `--dc`
     (KDC) / `--domain` (realm) / `--username` / `--password` → one TGT up front → `smb::pure::KerberosAuth`
     (TGT behind `Arc`) → `PureRustEnumerator::new_kerberos` + `crawl_host_files_kerberos` mint a
     `cifs/<host>` ticket per target → `session::kerberos_login`. `sm-smb::client` refactored so NTLM +
     Kerberos share `enum_after_auth`/`crawl_after_auth`/`connect_negotiate`. Backend = `pure-rust
     (kerberos)`. Real binary verified vs the DC (regular user: 11 shares/24 files/8 secrets; DA: 16 ACL
     rows/12 findings), no password on the SMB wire. **Target must be the SPN hostname (FQDN), not an IP.**
   - **DONE (41): pass-the-ticket via `.kirbi`, LIVE-VERIFIED.** `sm-krb::kirbi::parse_kirbi` (raw DER or
     Rubeus base64) → `Tgt`; `--ticket <FILE>` implies `--kerberos`, realm/user from the ticket, only the
     KDC (`--dc`/`--target`) still needed, no password/AS-REQ → `KerberosAuth::from_tgt`. `save_kirbi`
     example exports a live TGT. Verified: `smlab_dom` `.kirbi` (raw + base64) → 11 shares/8 secrets, no
     user/pw. `build_kirbi` is the inverse (cleartext etype-0 KRB-CRED). ccache (`KRB5CCNAME`) still TODO.
   - **DONE (42): pass-the-key via `--aes-key`, LIVE-VERIFIED.** `sm-krb::get_tgt_with_key` (single-leg
     AS-REQ with a supplied `Key`) + `derive_user_key` (factored salt-probe/string-to-key). `--aes-key
     <hex>` implies `--kerberos` (32 hex=AES128, 64=AES256) → `KerberosAuth::acquire_with_key`. AES etype,
     no RC4. `derive_key` example emits a user's key. Verified with `smlab_dom`'s etype-18 key, no pw.
   - **DONE (43): Kerberoasting (`--kerberoast`), LIVE-VERIFIED.** `sm-krb::roast::krb5tgs_hash` (Ticket
     enc-part → impacket `$krb5tgs$` RC4/AES) + `discovery::ldap::discover_spn_accounts` + a `--kerberoast`
     mode (TGT → SPN enum → TGS per account → `<output>/kerberoast.txt`). Verified vs the DC on krbtgt's
     `kadmin/changepw` SPN. `KerberosAuth::ticket_for_spn` requests an arbitrary-SPN TGS.
   - **DONE (44): AS-REP roasting (`--asrep-roast`), LIVE-VERIFIED.** `client::as_rep_roast` (bare AS-REQ,
     raw etype ids) + `roast::krb5asrep_hash` + `discovery::ldap::discover_no_preauth_accounts` (UAC
     `0x400000`) + `--asrep-roast` mode. Verified by temporarily toggling `DONT_REQ_PREAUTH` on smlab_dom
     (reverted after). No creds needed for the roast; LDAP bind only enumerates targets. **This box IS the
     DC** (ShareMapperWindows, 192.168.30.141, lab.local, role 5) — AD module + setspn available locally.
   - **DONE (47–51): GSSAPI sign/seal for LDAP over 389, LIVE-VERIFIED.** Pure-Rust SASL GSS-SPNEGO
     bind carrying the `sm-krb` AP-REQ + per-message RFC 4121 Wrap/Unwrap (seal) on every LDAP PDU:
     LDAP BER codec (47), sync TCP transport + rootDSE (48), CFX wrap/unwrap+MIC (49), sealed
     bind+search (50), and the discovery wiring behind `--ldap-seal` via a `DiscoveryTransport`
     abstraction (51a Filter descriptor + 51b wiring). Credentialed `--dc` discovery / roasting /
     delegation now work against a DC that refuses an unsigned/plaintext 389 bind, with no LDAPS/636.
   - **NEXT: MS-BKRP domain backup-key DPAPI** (`\protected_storage` BackuprKey,
     `BACKUPKEY_RETRIEVE_BACKUP_KEY_GUID`) — reuses the LSAT/DCERPC stack, verifiable with `smlab_da`.
   (DONE: LSAT SID→name — chunk 32; LDAPS discovery — chunk 33. Both live-verified.)
   (Test any new domain code with `smlab_da` / `smlab_dom`; password in `LAB-CREDENTIALS.txt`.)
6. Continue the roadmap "Next (in order)" list in PROGRESS.md.
