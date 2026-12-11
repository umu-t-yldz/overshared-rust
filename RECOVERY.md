# RECOVERY — read this first

**Purpose:** if you are a fresh Claude Code session (after a VMware snapshot restore, a reboot
from DC promotion, or a lost session), read this file top to bottom before doing anything. It is
the single source of truth for *where the project is right now* and *what to do next*. Update it
whenever state changes materially.

**As of:** 2026-12-11 — **Stage B promotion is ARMED but not yet run** (see "Stage B" + "RESUME HERE").
**Working dir:** `C:\Users\Administrator\Documents\shareMapper\rust` (the Rust tool; the parent
`shareMapper\` also holds the original PowerShell `Scripts/` — **not** part of the Rust project).

---

## What this is

ShareMapper (Rust) — a cross-platform Rust rewrite of NetSPI's PowerHuntShares: discover SMB
shares across a domain, collect ACLs, crawl readable shares, extract secrets, analyze risk, and
emit CSVs + an interactive HTML dashboard. Authorized internal security tooling. It does **not**
shell out to PowerShell at runtime — a pure-Rust SMB2/3 client (`crates/sm-smb`) and a Win32-FFI
native backend (`src/smb/windows_native.rs`) do the scanning.

Roadmap/status detail lives in `PROGRESS.md`; the build plan in `PLAN.md`. This file is the
fast-orientation + recovery layer on top of those.

## Current status (code)

- **231 tests green** (root 88, sm-secrets 100, sm-smb 33, sm-auth 8, integration 2; +1 doctest ignored).
- All three gates green: `fmt`, `clippy -D warnings`, `test --workspace`.
- 57 secret parsers; 13-column insights dashboard; remediation section; heuristic fingerprinting.
- Last completed chunk: **(30)** Path-aware parser trigger (`Trigger::PathContains` + `Registry::wants_path`) + AWS SSO/CLI token-cache parser (sha-named `*.json` under `.aws/sso|cli/cache`) → 57 parsers, live-verified via `secretscan` (control file outside the cache dir correctly ignored). Earlier this session: (29) MSAL + GitHub CLI token-cache parsers, (28) crawl-phase resume (`resume::CrawlCheckpoint`, sibling `<file>.crawl`; persists extracted secrets per host since file content is `#[serde(skip)]`, live-verified on the loopback lab), (27) Firefox/Terraform Cloud parsers, (26) SMB3 AES-128-GCM encryption (auto-enables on `SMB2_SHAREFLAG_ENCRYPT_DATA` shares), (23) SMB 3.1.1 preauth-integrity signing vs a signing-REQUIRED host, (24) server-response signature verification, (25) PKCS#12/Java-keystore/`.udl` parsers. See PROGRESS.md "Done" list.
- **Release binary builds clean** → `target\release\sharemapper.exe` (~3.9 MB).

## How to build & verify (exact environment — THIS MATTERS, read the gotcha)

Use the repo's **`build.ps1`** — it sets the MinGW linker on PATH and `RUSTFLAGS` in the
environment (needed so build scripts / proc-macros also get self-contained linking):

```powershell
Set-Location C:\Users\Administrator\Documents\shareMapper\rust
.\build.ps1 test       # cargo test  (gates)
.\build.ps1 release    # cargo build --release  -> target\release\sharemapper.exe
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
cargo build --release --manifest-path C:\Users\Administrator\Documents\shareMapper\rust\Cargo.toml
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

**Box facts:** `sharemapperwind\administrator`, elevated admin; VMware guest; **WORKGROUP**;
Server 2025; AD-DS / DNS / Hyper-V installable; FS-FileServer installed; SMB signing currently
NOT required (toggleable).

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

**Stage B (ARMED, reboots the box → kills the session):** promote to `lab.local` single-node forest
for Kerberos, LDAP discovery, MS-BKRP. **Resume via this file after reboot.**
- **Promotion script is ready:** `C:\ShareMapperLab\_build\stageB.ps1` (idempotent — exits if already
  a DC). It installs AD-DS, then `Install-ADDSForest -DomainName lab.local -DomainNetbiosName LAB
  -InstallDns` and **auto-reboots**. DSRM password = the lab password, read at runtime from
  `LAB-CREDENTIALS.txt` (never hardcoded). Prereqs before running it: GitHub pushed (done) **and the
  user has taken a fresh VMware snapshot** (the step that gates the reboot).
- **What promotion changes:** the box becomes a DC (`DomainRole` 4→5). The **Stage A local accounts
  are removed** (a DC has no local SAM) — `smlab_user1/svc/pth/admin` vanish; the former local
  `Administrator` becomes `LAB\Administrator` (same password). The share *folders* under
  `C:\ShareMapperLab` survive but their local-SID ACLs are orphaned, so Stage B rebuilds the lab with
  **domain** principals.
- **Post-reboot (do these in the new session):**
  1. Read this file. Verify the DC: `Get-ADDomain`, `Get-ADForest`, `(Get-CimInstance
     Win32_ComputerSystem).DomainRole` = 5, and DNS resolves `lab.local`.
  2. Rebuild the lab with domain principals: create a domain test user (e.g. `LAB\smlab_dom`) with the
     lab password + a couple of shares whose ACLs grant domain groups (Domain Users / a custom group),
     so there are domain-SID ACLs to enumerate. (Write `_build\stageB_lab.ps1` for this.)
  3. **Test with EXISTING code first (no new build needed):**
     - LDAP discovery: `sharemapper --dc 192.168.30.141 --domain lab.local -u LAB\smlab_dom -p <pw>`
       (exercises `discovery::ldap::discover_computers`).
     - Pure-Rust enum against the DC (DCs REQUIRE signing — supported since chunk 23):
       `sharemapper --pure --target 192.168.30.141 -u LAB\smlab_dom -p <pw>` (and `--nt-hash` PtH).
  4. **Then BUILD the domain-only features** (these are NOT implemented yet; Stage B is the env to
     build + verify them): Kerberos/SPNEGO auth (GSS/ASN.1 + KDC), LDAP hardening (paged search, OS/UAC
     filters, LDAPS), MS-BKRP domain backup-key DPAPI. See PROGRESS.md "Next".
  - **Credentials caveat:** the new session must run as a domain admin to do steps 2–4. If the Claude
    session does not persist as `LAB\Administrator` across the reboot, the user may need to log in /
    relaunch it elevated. `LAB\Administrator`'s password is whatever the local Administrator's was.

## Git / GitHub

- **git:** `C:\Program Files\Git\cmd\git.exe`. Local repo INITIALIZED in `rust/`, branch `main`.
  Identity is neutral (`ShareMapper Dev <sharemapper-dev@localhost>`) to avoid committing the user's
  private email. `core.autocrlf=false`.
  - Commits: `c2e6da7` (initial, 203 tests) → … → `2a51976` (chunk 26) → `2a3a10b` (28, crawl resume)
    → `2394286` (29, MSAL/gh) → `c69a30d` (30, path-trigger/AWS) → **this update** (Stage B armed).
- **GitHub remote: WIRED & PUSHED (2026-12-09).** Private repo **`umu-t-yldz/sharemapper-rust`**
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
2. **GitHub safety net: DONE.** Private repo `umu-t-yldz/sharemapper-rust` created and `main` pushed
   (12 commits, in sync). Future work: just `git push` after committing (run the pre-push secret
   scan above first).
3. **Hard-testing against Stage A is DONE/verified** (no reboot needed): pure-Rust backend,
   pass-the-hash, SMB3 signing (enabled-not-required), a 509-share multi-PDU enumeration, and —
   as of chunk 23 — **SMB 3.1.1 negotiate contexts + preauth-integrity signing against a
   signing-REQUIRED host** (SecurityMode=0x3). Live finding: a *signed* session-setup leg is
   rejected with STATUS_INVALID_PARAMETER even on a required server, but an *unsigned* final leg is
   accepted; so we send it unsigned, fold it into the preauth hash, and sign from TREE_CONNECT on
   with the 3.1.1 key. Also handles interim STATUS_PENDING async responses (`recv_final`).
4. **Stage B (ARMED):** run `C:\ShareMapperLab\_build\stageB.ps1` to promote to `lab.local` — it
   **auto-reboots and kills this session**. Prereqs: GitHub pushed (done) + the user has taken a fresh
   VM snapshot (see `SNAPSHOT-DEFENDER.md`). After reboot, come back here and follow the Stage B
   "Post-reboot" checklist above (verify DC → rebuild domain lab → test LDAP/pure-NTLM with existing
   code → build Kerberos/LDAP-hardening/MS-BKRP).
5. Continue the roadmap "Next (in order)" list in PROGRESS.md.
