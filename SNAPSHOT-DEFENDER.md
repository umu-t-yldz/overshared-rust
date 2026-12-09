# Snapshot & Windows Defender runbook

Operational notes for the ShareMapper dev/lab box: the current Windows Defender posture, how it
treats this (authorized, internal) offensive-security tool, and how to protect work-in-progress
with a VM snapshot — especially **before the Stage B reboot** (domain-controller promotion ends the
session; see `RECOVERY.md`).

This file contains **no secrets**. Lab test credentials live only on-box in
`C:\ShareMapperLab\LAB-CREDENTIALS.txt` (git-ignored) — never commit them.

---

## 1. Windows Defender state (snapshot — 2026-12-09)

Host: `SHAREMAPPERWIND` · Windows Server 2025 Standard (Eval), 10.0.26100.

| Setting | Value |
|---|---|
| AMRunningMode | Normal |
| RealTimeProtectionEnabled | **True** |
| BehaviorMonitorEnabled | **True** |
| OnAccessProtectionEnabled | **True** |
| IoavProtection (downloaded files) | True |
| AntivirusEnabled / AntispywareEnabled | True |
| IsTamperProtected | False (TamperProtectionSource = Signatures) |
| DisableRealtimeMonitoring / DisableScriptScanning | False / False |
| MAPSReporting | **2 (Advanced)** |
| SubmitSamplesConsent | **1 (send safe samples automatically)** |
| ExclusionPath / ExclusionExtension / ExclusionProcess | **(none)** |

Defender is at stock, fully-enabled settings with no exclusions.

### Detections on record

```
amsi:_C:\Users\Administrator\Documents\shareMapper\ShareMapper.psm1   (ThreatID 2147962837, actioned)
```

- This is the **original PowerShell module** (`ShareMapper.psm1`, the PowerHuntShares-family code in
  the parent `Scripts/` tree) — AMSI flags it as a hacktool, as expected for that family.
- The **Rust rewrite is not flagged**: `target\release\sharemapper.exe` builds and runs cleanly, and
  the pure-Rust SMB backend does its own protocol work (no PowerShell / AMSI surface).

## 2. Implications for this tool

1. **Cloud sample submission is ON** (MAPS Advanced + `SubmitSamplesConsent = 1`). A file Defender
   considers suspicious can be **uploaded to Microsoft automatically**. For an authorized internal
   security tool you may not want the binary leaving the box. Options (pick per policy):
   - Add a path/process exclusion for the tool (below), **or**
   - Set `-SubmitSamplesConsent 2` (never send) / `-SubmitSamplesConsent 0` (always prompt).
2. **No exclusions today** means a future Defender signature/AMSI update *could* start quarantining
   the binary or build artifacts mid-work. Nothing is flagged now, but scope an exclusion if it
   happens.

> ⚠️ **Exclusions reduce the box's protection.** Apply them only on this isolated, authorized lab
> host, scoped as narrowly as possible, and record them here. Do **not** carry them to production.
> These commands are **recommendations for the operator to run** — they are intentionally *not*
> applied automatically (changing the security posture is a human decision) and require an elevated
> PowerShell.

```powershell
# Scope Defender away from the tool's build + run tree and the lab (authorized lab host only):
Add-MpPreference -ExclusionPath 'C:\Users\Administrator\Documents\shareMapper\rust\target'
Add-MpPreference -ExclusionPath 'C:\ShareMapperLab'
Add-MpPreference -ExclusionProcess 'sharemapper.exe'
# Optional: stop auto-uploading samples of the tool to Microsoft
Set-MpPreference -SubmitSamplesConsent 2    # 2 = never send

# To review / undo later:
Get-MpPreference | Select-Object ExclusionPath, ExclusionProcess, SubmitSamplesConsent
Remove-MpPreference -ExclusionPath 'C:\Users\Administrator\Documents\shareMapper\rust\target'
```

Re-run the capture in §1 after any change and update this file so the snapshot stays accurate:

```powershell
Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, BehaviorMonitorEnabled, IsTamperProtected
Get-MpPreference     | Select-Object ExclusionPath, ExclusionExtension, ExclusionProcess, SubmitSamplesConsent, MAPSReporting
Get-MpThreatDetection | Select-Object ThreatID, @{n='Resource';e={$_.Resources -join ','}}
```

## 3. VM snapshot / restore runbook (protect progress before a reboot)

Stage B promotes the box to a `lab.local` domain controller, which **reboots and ends the Claude
Code session**. Take a snapshot first so a bad promotion is recoverable.

**Before the reboot:**
1. **Push to GitHub** (the primary, off-box safety net) — see `RECOVERY.md` → "Git / GitHub".
   The git history is the source of truth for the code; the snapshot protects the lab + toolchain.
2. Confirm the working tree is clean and gates pass:
   ```powershell
   git -C C:\Users\Administrator\Documents\shareMapper\rust status --porcelain   # empty
   C:\Users\Administrator\Documents\shareMapper\rust\build.ps1 test               # all green
   ```
3. Take the VMware snapshot (name it, e.g., `pre-stageB-YYYYMMDD`, memory optional).

**State the snapshot must preserve** (none of it is in GitHub):
- the git repo at `C:\Users\Administrator\Documents\shareMapper\rust` (HEAD + any unpushed commits),
- the lab at `C:\ShareMapperLab` (shares, planted secrets, `LAB-CREDENTIALS.txt`, `_build\stageA.ps1`),
- the Rust toolchain + MinGW at `C:\Users\Administrator\opt\mingw64` and `~\.cargo`,
- Chocolatey + `git` + `gh`,
- this Defender configuration.

**On restore:** re-read `RECOVERY.md` ("RESUME HERE"), re-run `build.ps1 test` to confirm the
toolchain, and re-capture Defender state (§1) in case a restore reset it.

## 4. Quick reference

| Concern | Where |
|---|---|
| Resume after a reboot / session loss | `RECOVERY.md` |
| What's done / next | `PROGRESS.md` |
| Lab build (idempotent) | `C:\ShareMapperLab\_build\stageA.ps1` |
| Lab credentials (on-box, git-ignored) | `C:\ShareMapperLab\LAB-CREDENTIALS.txt` |
