# overShared — v2 Roadmap (SMB & shares)

> **SCOPE BOUNDARY (hard rule).** overShared assesses **SMB and shares** — it finds shares, reads
> their ACLs, crawls their contents, recovers secrets from them, and scores how exposed that data
> is. It is **NOT an AD-assessment tool.** General AD attack-pathing to Domain Admin, AD CS
> (ESC*), domain/trust hygiene scoring, Kerberos-delegation-to-DA analysis, and multi-protocol host
> collection (WinRM/MSSQL/RDP/SSH) are **out of scope** and belong to a separate tool. Every item
> below earns its place only by making SMB/share assessment better. (The Kerberos/LDAP/DCERPC stack
> we built is *plumbing to reach and read shares on hardened DCs* — not an AD-audit feature.)

## 1. Where overShared is today (1.0)
A single dependency-light **pure-Rust, cross-platform** binary: discovers hosts, enumerates SMB
shares + level-502 ACLs over its own SMB2/3 stack (NTLMv2, PtH, 3.1.1 signing/GCM, Kerberos,
sealed LDAP/DCERPC) and a Win32 fast-path, crawls readable shares, runs 57 secret parsers with
offline DPAPI decryption, resolves ACL SIDs to names, scores risk, and emits CSV/JSON + an
interactive HTML dashboard (pan/zoom ShareGraph) + a PowerHuntShares-compatible export.

## 2. Landscape — only the share-relevant neighbours
- **PowerHuntShares** (origin): share hunting + excessive-privilege analytics + exec report — our
  closest peer; we match most, they still have a richer remediation narrative.
- **Snaffler / ManSpider**: content-aware credential/keyword hunting across share files (regex +
  severity rules; ManSpider adds document/OCR). This is squarely in our lane and we're light on it.
- **DonPAPI / HEKATOMB**: decrypt DPAPI secrets found on hosts/shares domain-wide via the DC backup
  key. We have the crypto + MS-BKRP retrieve/restore RPC; we haven't closed the end-to-end for
  blobs we recover from shares.
- *(Explicitly NOT our peers: BloodHound, PingCastle, Certipy, NetExec — they're AD-assessment /
  multi-protocol tools. We may interoperate with BloodHound as an output target, but we don't
  become it.)*

## 3. The four lanes (re-scoped to SMB/shares)
**A. Content hunting + share-secret decryption** (Snaffler/DonPAPI gap, fully in-scope)
- A1. **Content-rule engine**: severity-ranked name/extension/content rules (regex + entropy +
  keywords), user-tunable via a rules file, running beside the 57 typed parsers over crawled files.
- A2. **Document parsing**: extract text + secrets from PDF/Office/zip/OneNote found in shares;
  optional OCR for images (pure-Rust: `lopdf`, `calamine`, `zip`).
- A3. **Close MS-BKRP mass-DPAPI** for DPAPI blobs **recovered from crawled shares** (RDP/Chrome/
  cred files + harvested masterkeys): harvest → extract domain-key portion → DC RESTORE → decrypt,
  feeding the existing resolver. (RPC is done + dispatch-verified; wire the end-to-end.)

**B. Share-exposure graph + BloodHound-edge export** (re-scoped — share edges only, NOT AD paths)
- B1. **BloodHound-compatible JSON** emitting only the **share edges** we already collect
  (computer → share → trustee: CanRead/CanWrite), so share exposure drops into a graph teams use —
  without us doing SharpHound-style AD collection (sessions/GPO/trusts/ACL-to-DA).
- B2. **Native share-reachability view**: extend ShareGraph into "which identities can reach which
  *sensitive data*, and whether via a direct ACE or a broad group," with simple filters/queries.
  Scope stays "reach to share data," not "path to Domain Admin."

**C. Scale + diffing for share assessment** (drop multi-protocol; keep share-scale)
- C1. **Scan diffing**: compare two runs → new/removed shares, ACL changes, newly-exposed secrets
  (share-exposure drift/regression). *Quick win, high value.*
- C2. **Multi-domain / large-estate share enumeration**: domain sharding, the async pipeline (done),
  resume (done), rate-limit (done), optional SQLite state for very large runs.

**D. Share-exposure posture scoring** (re-scoped — NOT domain-risk/PingCastle)
- D1. **Posture score + exec summary**: roll share/ACL/secret/exposure findings into a single
  *SMB-share attack-surface* score with a prioritized, remediation-focused exec summary (how much
  sensitive data is broadly readable/writable, trend vs last scan). Strictly about shares, not the
  domain.

## 4. Sequenced plan (quick wins first)
- **M-v2.1 — Quick wins:** C1 scan diffing · D1 posture score + exec summary · B1 BloodHound share-
  edge export. *(All reuse data we already collect; no new protocol work.)*
- **M-v2.2 — Content depth:** A1 content-rule engine · A2 document/Office/PDF parsing (+ optional OCR).
- **M-v2.3 — DPAPI closure:** A3 end-to-end MS-BKRP mass-DPAPI for share-found blobs (live-verify
  with a harvested masterkey).
- **M-v2.4 — Graph:** B2 share-reachability view + filters/queries on the dashboard.
- **M-v2.5 — Scale:** C2 multi-domain sharding + optional SQLite state for large estates.

## 5. Explicit non-goals (so we don't drift)
AD attack-path-to-DA graphs · AD CS (ESC*) · domain/trust hygiene scoring · GPO/session collection ·
WinRM/MSSQL/RDP/SSH or other non-SMB protocol modules · a general creds-spraying framework. If a
future need wants these, they go in a *separate* AD-assessment tool, not overShared.

---
*Agreed lanes: A, B (share-scoped), C (scale+diffing), D (posture). Next: I can expand M-v2.1 into
concrete chunks and start the quick wins.*
