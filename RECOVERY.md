# RECOVERY — read this first

**Purpose:** if you are a fresh Claude Code session (after a VMware snapshot restore, a reboot
from DC promotion, or a lost session), read this file top to bottom before doing anything. It is
the single source of truth for *where the project is right now* and *what to do next*. Update it
whenever state changes materially.

**As of:** 2026-12-07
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

- **203 tests green** (root 84, sm-secrets 84, sm-smb 25, sm-auth 8, integration 2; +1 doctest ignored).
- All three gates green: `fmt`, `clippy -D warnings`, `test --workspace`.
- 49 secret parsers; 13-column insights dashboard; remediation section; heuristic fingerprinting.
- Last completed chunk: **(19)** `.boto` + `wpa_supplicant.conf` parsers. See PROGRESS.md "Done" list.

## How to build & verify (exact environment — this matters)

```powershell
$env:PATH = "C:\Users\Administrator\opt\mingw64\bin;$env:PATH"   # MinGW for x86_64-pc-windows-gnu
$env:RUSTFLAGS = "-C link-self-contained=yes"
$cargo = "$env:USERPROFILE\.cargo\bin\cargo.exe"
Set-Location C:\Users\Administrator\Documents\shareMapper\rust
& $cargo fmt --all -- --check            # gate 1
& $cargo clippy --workspace --all-targets -- -D warnings   # gate 2
& $cargo test --workspace                # gate 3
& $cargo run --quiet --example sample_report   # regenerates sample-report/ShareMapperReport.html
```

## Invariants / gotchas (don't rediscover these)

- **No runnable doctests** on this target — rustdoc can't link the MinGW runtime (`crt2.o`/`-lbcrypt`).
  Keep doc examples ```` ```ignore ````; `no_run` is not enough. (memory: `env-windows-gnu-doctest-link`)
- **Turkish locale** — use ASCII/ordinal case ops only (`to_ascii_lowercase`, `eq_ignore_ascii_case`);
  culture-sensitive case folding breaks on I/i. (memory: `env-turkish-locale`)
- After any `Edit`, re-run `cargo fmt --all` before the fmt gate (formatting reflow is expected).
- Build artifacts: `target/` is ~5.4 GB and is gitignored — never commit it.

## Lab environment

**Goal:** stand up a real test environment on this box so the infra-blocked items (remote crawl
e2e, pass-the-hash, signing-required, Kerberos, LDAP discovery, MS-BKRP) can be *hard-tested*.

**Box facts:** `sharemapperwind\administrator`, elevated admin; VMware guest; **WORKGROUP**;
Server 2025; AD-DS / DNS / Hyper-V installable; FS-FileServer installed; SMB signing currently
NOT required (toggleable); git/gh/winget NOT installed.

**Plan (user approved "go all the way: Stage A + DC promotion"):**
- **Stage A (WORKGROUP, no reboot, reversible):** local test accounts (one for pass-the-hash),
  shares with varied ACLs, planted secret files (GPP, web.config, rclone.conf, .boto, …), toggle
  `RequireSecuritySignature`. Test remote auth / PtH / crawl / secrets / signing against this host.
- **Stage B (reboots the box → kills the session):** promote to `lab.local` single-node forest for
  Kerberos, LDAP discovery, MS-BKRP. **Resume via this file after reboot.**

**LAB STATE: NOT BUILT YET.** (Update this line as stages complete.)
Lab credentials are test-only and must **never** be committed to git — document them in a local
`lab/` note that is gitignored, not here.

## Git / GitHub

- **git binary:** portable MinGit at `C:\Users\Administrator\opt\mingit\cmd\git.exe` (git 2.56.1;
  not on PATH — call by full path). Installed because winget/choco/git were all absent.
- **Local git:** INITIALIZED in `rust/`, branch `main`. Identity is neutral
  (`ShareMapper Dev <sharemapper-dev@localhost>`) to avoid committing the user's private email —
  change if a real identity is wanted. `core.autocrlf=false`.
  - Initial commit: **`c2e6da7`** ("parity-plus rewrite snapshot", 203 tests green).
- **GitHub remote:** none yet. Push is blocked on two things, both needing the user:
  1. **gh / install:** Chocolatey bootstrap is **denied by the Claude Code auto-mode classifier**
     ("Undermining Oversight" — it runs remote code via `iex`). `gh` can instead be fetched as a
     portable zip (same method that worked for MinGit), or the user bootstraps choco via `!`.
  2. **GitHub auth:** needs a fine-grained PAT (repo scope) via `GH_TOKEN`, or an interactive
     `gh auth login` the user runs. Repo should be **private**; root = `rust/` only (never publish
     the parent `Scripts/`, which is NetSPI's original PowerShell).
- The VMware snapshot captures the full working tree + local git history, so progress survives a
  reboot even before GitHub is wired up.

## RESUME HERE (next actions, in order)

1. Confirm gates still green (commands above).
2. Finish the git safety net: install git, `git init` in `rust/`, commit, then push to the private
   GitHub repo **once the user provides GitHub auth**.
3. Build the lab: Stage A, then Stage B (reboot — come back to this file).
4. Continue the roadmap "Next (in order)" list in PROGRESS.md.
