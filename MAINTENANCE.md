# MAINTENANCE — Adversarial-Tenant Local IR PoC

Contract: **3.0.0** · hash in `agent/CONTRACT.sha256` · Durable schemas for the
JSONL files live here because JSONL cannot hold comments. Never hand-edit
`agent/PLAYBOOK.jsonl`; emit a delta and let `tools/playbook.py` merge it (§5.5).

**Schemas**
- `agent/RESEARCH.jsonl` — `id, claim, class, confidence, surfaces[], sources[{url,title,retrieved,quote}], verified_on, expires_on, status, affects[]` (§7.3)
- `agent/PLAYBOOK.jsonl` — `pid, sig, kind, scope[], severity, status, trigger, wrong_assumption, root_cause, correction, oracle, guard, src[], helpful, harmful, seen, rrr, created, last_used, supersedes` (§6.2)
- `agent/TURNLOG.jsonl` — `turn, mode, predicted, observed, verdict, retrieved[], drift{}, notes` (§4.5, §6.9)

## STATE-INDEX
- cursor: **S3 / Lap 3** (S1 EXIT turn 31; S2 EXIT turn 42; advanced to S3 turn 43).
- contract: 3.0.0, hash match (3ba5da65…)
- surface status: **S3 NOT COMPLETE - per-CVE status (corrected turn 47)**. The
  contract's S3 section names SEVEN CVEs; turn 46 wrongly declared "4 of 4" by
  counting coverage rows instead of requirements. Machine-checked by V-114.
  · CVE-2026-97631 (PXE): DETECTED, S3-02 · CVE-2025-4275 (Hydroph0bia):
  DETECTED, S3-03 · CVE-2025-3052 (dbx mitigation): DETECTED, S3-05, content-
  counted · CVE-2025-3462 + CVE-2025-3463 (ASUS DriverHub): **DETECTED, S3-06**
  - promoted L1 -> L2 this turn: NVD (source ASUS) gives the gate as
  'Affected before 1.0.6.0'. Detection is a VERSION GATE, not a removal:
  DriverHub arrives via WPBT, so an uninstall returns on the next boot, and the
  two real levers (update it, disable BIOS auto-install) are outside this tool.
  No CVSS stored - the circulated scores disagree and none is NVD's (R-0051) ·
  CVE-2022-21894 (BlackLotus / Baton Drop): **DETECTED, S3-07, read-only** -
  promoted to a REVOCATION-STATE audit, not a bootkit scan: a user-mode tool
  cannot prove a bootkit absent, but it can answer the decidable question (has
  the dbx revocation closed the rollback path?). R-0053/R-0054 ·
  CVE-2025-47827: **UNRESOLVED**, deliberately uncited. Also NOT IMPLEMENTED: the
  WDAC WPBT blocking policy and WinRE/recovery-partition artifacts. ARTIFACTS
  SHIPPED: WPBT,
  the CVE-2026-97631 PXE exposure window, the CVE-2025-4275 Hydroph0bia
  SecureFlash shadow, and the firmware CVE life-cycle table, all read-only
  (`docs/S3-COVERAGE.md`) · STILL NOT IMPLEMENTED: the WDAC WPBT blocker (the last
  unshipped S3 countermeasure) and WinRE/recovery artifacts - these are the S3
  EXIT gaps, NOT a fifth artifact to open · **S2 EXIT READY** (6 rows, 0 lacking a detector, all five
  EXIT clauses evidenced) · S1 **15 detectors, 0 executed** (never on Windows) ·
  S7 complete (L1) · S8 strong (54 checks, 560 tests) · S5 reviewed + runbook
  written, unrun · S4/S6 not started · **S10 IMPLEMENTED (read-only trust-chain
  audit)** · **S1 rows: 19 total, 0 lack a test, EVERY row has a detector** - §8
  S1 EXIT criterion MET as of turn 31, though 1 row (S1-07) is deliberately
  PARTIAL because half its artifact is unsourced.
- last 3 completed: S3-07 boot-chain revocation state (16/18 -> **18/18** after
  four test revisions, two of them started by a survivor that turned out to be a
  BAD mutant; G-088/G-089; R-0053/R-0054; PB-0114/PB-0115) · S3-06 ASUS
  DriverHub version gate (18/18; G-086/G-087; R-0051/R-0052; PB-0111..PB-0113) ·
  S3-04 firmware CVE life-cycle, five dated phases and no
  boolean (14/14 after 3 added tests, G-079; R-0047/R-0048; PB-0106) · S3-03
  CVE-2025-4275 Hydroph0bia SecureFlash shadow (15/15 after 3 added branch tests,
  G-078; R-0045/R-0046; PB-0105) · S3-02 CVE-2026-97631 PXE exposure window
  (11/11 on FIRST PASS, G-077; R-0043/R-0044; PB-0104) · S2-05
  Secure Boot KEY STORE audit, S2
  EXIT clause 4 closed (10/10; G-075; R-0040; PB-0102) ·
  S2-05b enumeration surfaced (8/8; G-073) · S2-05 namespace enumeration
  (10/10; G-071/G-072) · S2 P/Invoke marshalling repair (4/4)
- open P1/P2: 1/3 · drift 0 (normal work) — **stabilization discharged turn 48**
- **continuation bridge: `HANDOFF.md`** — read this file, then HANDOFF.md, then
  the failing guard. Nothing else is required.

## TURN 49 — S3-06 ASUS DriverHub (CVE-2025-3462 / CVE-2025-3463)
- **L1 -> L2, and the promotion changed the design.** NVD (source ASUS) states
  the range as **"Affected before 1.0.6.0"**, so exposure is a VERSION
  COMPARISON, not a vendor claim. Shipped `Compare-DriverHubVersion` (pure,
  numeric per segment; `UNPARSEABLE` for absent input, never 0.0.0.0) and
  `Get-DriverHubExposureState` (FIXED / VULNERABLE / VERSION-UNKNOWN /
  NOT-LOCATED / UNREADABLE; worst-case rank `LESS > UNPARSEABLE > EQUAL >
  GREATER`). Read-only; the RPC port is a constant and is NEVER probed.
- **two claims deliberately NOT carried into code.** No CVSS is stored: the
  circulated scores disagree (3462: 8.4 vs 7.5; 3463: 9.4 vs 9.6) and NVD rates
  neither (§4.3 blocks a disputed number, PB-0111). ASUS's "limited to
  motherboards" text is relayed by NVD but disputed by the discloser, so there
  is **no chassis filter** in the detector.
- **`NOT-LOCATED` is a coverage statement, not a clean bill** - ASUS publishes
  no install path and DriverHub arrives via WPBT, so a relocated install is
  invisible.
- **mutation 18/18 after two rounds.** Round one: 12/14. A comparator that read
  only the FIRST segment survived - it gets 1.0.10.0 vs 1.0.6.0 wrong. Fixed
  with the repo's own precedent (a Python reference implementation in the tests,
  as for the EFI parser), then 4/4 reference mutants died (PB-0112). One
  remaining survivor proved EQUIVALENT (trailing-zero loop is redundant given
  positional padding; 0 differences in 200,000 random pairs) and that is now
  pinned by a test rather than quietly deleted (PB-0113).
- **next**: CVE-2022-21894 (BlackLotus ESP persistence - needs an ESP writer
  scan), or the WDAC WPBT blocking policy, the one S3 countermeasure unshipped.

## TURN 50 — S3-07 CVE-2022-21894 / BlackLotus boot-chain revocation
- **the scope finding IS the deliverable.** The naive plan was a bootkit scanner.
  R-0053 says a user-mode tool cannot see it: BlackLotus writes a malicious
  bootloader to the ESP and **locks the files**, and by the time Windows is up the
  bootmgr it replaced has already run. What IS decidable locally is whether the
  device has completed the **dbx revocation of the Windows Production PCA 2011**
  chain, which is what closes the rollback path Baton Drop abuses. Shipped that.
- **five states, never collapsed**: `REVOKED` (dbx contains 'Microsoft Windows
  Production PCA 2011'; the only state meaning the path is closed) ·
  `REVOCATION-DECLINED` (marker absent, 0x80 clear - **the default on a fully
  patched machine**) · `REVOCATION-PENDING` (asked, not delivered) ·
  `UNKNOWN` (dbx unreadable) · `UNREADABLE` (probe failed after Secure Boot was
  confirmed on). **dbx CONTENT outranks the registry flag both ways**: OEM and
  firmware dbx delivery bypasses `AvailableUpdates` entirely.
- **three claims deliberately NOT code.** (1) No bootkit detection - locked ESP
  files and event 1037 are corroboration, never a verdict. (2) **Certificate
  expiry is never a verdict input**: PCA 2011 expired 2026-10-19 and firmware
  validates at signing time, so an expired signer does not stop a vulnerable
  bootmgr from loading unless it is blocklisted. (3) No remediation action: the
  opt-in is irreversible while Secure Boot is on, survives a disk reformat, and
  breaks PXE boot - so the prerequisite is a BitLocker recovery key and a built
  recovery drive, not a command this script types.
- **mutation 16/18 -> 18/18.** Both survivors had to be diagnosed rather than
  "fixed". One was a BAD mutant (a ban-string on a rendered `Write-Status` line,
  which no static test can reach); one was a real gap in the per-flag output
  (unobserved vs explicit-0 rendered identically) and took FOUR test revisions
  because the first three each failed on correct code - PB-0114.
- **a five-turn-old staleness found and removed**: `tools/s3_coverage.py`
  hard-coded the §8 S3 EXIT table from turn 44 and kept claiming S3-03..S3-06 were
  NOT IMPLEMENTED while they shipped; V-112 passed throughout because it compares
  the file to the renderer. The table is now `exit_status` DATA in
  `docs/s3-coverage.json` (PB-0115, G-089).
- **next**: the WDAC WPBT blocking policy - the last unshipped S3 countermeasure.

## ARCHIVE
- `archive/MAINTENANCE-lap-1-history.md` — narrative for S1-A1 and stabilizations 1–4.
- `archive/MAINTENANCE-lap-2-plan-history.md` — PLAN entries 0a10–0a6, rolled at
  turn 43 when this file reached 248/250.
- `archive/MAINTENANCE-lap-3-plan-history.md` — PLAN entries 0a12–0a6, rolled at
  turn 46 when this file reached 236/250.
- `archive/MAINTENANCE-lap-3-turn50-drift-roll.md` — the TURN 48 narrative and the
  DRIFT lines for turns 34–47, rolled at turn 50 when this file reached 249/250.
  **Its FILENAME is load-bearing**: V-107 counts rolled-off DRIFT entries only in
  `archive/*drift*.md`, so rolling these into a file without "drift" in the name
  turns a proper roll into a `DRIFT covers N < M turns` failure. Found the hard
  way this turn - the first name had no "drift" in it and the roll read as a drop.

## PLAN-THIS-LAP
0a14. **S3-07 answered a narrower question than asked, and that was the work.**
   The plan said "BlackLotus ESP scan". A user-mode tool cannot do it (R-0053), so
   the shipped detector audits the **dbx revocation state** instead - the only
   locally decidable fact that changes the outcome. NEXT TURN: the **WDAC WPBT
   blocking policy**, the last unshipped S3 countermeasure; after it, S3 WRAP
   (§8 EXIT audit, S9 doc sync, lap rollover). Do NOT open a fifth S3 artifact.
0a13. **S3 Lap 3's CVE life-cycle is five dated phases, not one word** (turn 46).
   `Get-FirmwareCveLifecycleState` renders a DATA table with six fields per CVE
   and NO boolean; `FirmwareState` is UNKNOWN for every row and is never derived,
   because TianoCore -> silicon -> BIOS supplier -> OEM -> device is a long relay.

3. **Resolve Q-4 (contract vs Microsoft on the NGC container path)** — the human
   owns this one. Until then S1-15 reports the discrepancy rather than guessing.
4. **Lab execution** — `docs/RUNBOOK-LAB.md` is written and checked; it raises no
   evidence level until a human runs it. Human step, queued not blocked.

## IMPLEMENTED-VS-CLAIMED (read this before believing any output)
- Real: mode/gate stack, tenant binding, `Test-IsElevated`, journal creation, hash-chained
  entries, chain verification with fail-closed refusal, reversible/irreversible plan
  split, `-PlanOnly`/`-WhatIf`, exit codes 2/3/4.
- Real (tooling): `tools/playbook.py` deterministic delta merger (12 entries replayed
  from 3 deltas, 18 unittest tests, idempotent), `tools/validate.py` 51 checks.
- Rule now enforced by machine: nothing may mutate live state while inspecting it.
  V-090 replays in a temp copy; V-096 fails if the test suite dirties agent/ or
  validation/.
- Real detectors now exist: S1 has 14, covering all 19 rows (NGC/WHfB, PRT/WAM,
  MDM certs, IME, MMP-C, WorkplaceJoin, dsregcmd parser, enrollment types, fixture
  reader, MDM Bridge policy surface, push service start surface,
  provisioning/MDM-diagnostic surface, rogue-device artifact surface). Stubbed: S2–S6 and S10 print
  `NOT IMPLEMENTED`. S7's rollback and resume print `NOT IMPLEMENTED` after
  verifying the chain.
- Unverified: **all of it.** `pwsh` is absent, so not one line of this file has been
  parsed, let alone run. Every claim about its behaviour is `UNVERIFIED` until a
  human runs it on Windows.

## OPEN-QUESTIONS
- Q-4 (2026-12-04, NEW, NEEDS A HUMAN): **The contract and Microsoft disagree about
  where NGC/WHfB keys live.** §8 S1 names
  `HKLM:\SOFTWARE\Microsoft\Cryptography\Ngc\*`; Microsoft states "There are no
  physical containers on disk, in the registry, or elsewhere" (R-0014). S1-15 probes
  the contract path and reports its absence as EXPECTED, rather than implementing
  the contract literally and reporting "no Hello keys" on every healthy device. Per
  §5.1 this is surfaced, not silently resolved. **A human must either correct the
  contract path or demonstrate a Windows build where it exists.**
- Q-1: Does the runbook require the *hostile* tenant's tenant ID as `-ConfirmTenantId`, given the tenant is controlled by the adversary and the ID is itself evidence? Leaning: yes, but it must be journaled as an IOC, not trusted as authorization.
- Q-2: When MMP-C and classic enrollment both exist, is clearing order material to re-enrollment risk? Evidence needed before coding order.
- Q-3: Is `CVE-2025-47827` real? Contract §15 marks it UNRESOLVED; do not cite.

## PLATFORM-CONSTRAINTS
PC-001 … PC-020 as seeded by contract §14. Additions:
- PC-021 (2026-12-04): `pwsh` is **absent** in this sandbox. PowerShell parsing is permanently `NOT RUN` here; do not pretend text-level green is parse-level green (PB-0005).
- PC-022 (2026-12-04): Python 3.11.2 available; `tools/*.py` are the executable oracle tier of choice.

## PLAYBOOK-ACTIVE (top 7, ranked)
1. **PB-0002** HIGH · Every state field derived from a command this turn, or `UNKNOWN`.
2. **PB-0011** HIGH · Never inspect an artifact by mutating it; verify on a copy.
3. **PB-0010** HIGH · Silent success: never nest a conditional expression inside a condition; verify the write.
4. **PB-0007** HIGH · Never satisfy a check by editing text to match it; fix the logic or split the check.
5. **PB-0008** HIGH · Structural checks over line-oriented data must be line-scoped, and mutation-tested both ways.
6. **PB-0012** MED · A test you cannot name a failing mutation for measures presence, not the property.
7. **PB-0003** HIGH · Absent input ⇒ `NOT RUN`, never `PASS`.

## PLAYBOOK-REJECTED
(none)

## DRIFT
- Ledger-derived, one line per TURNLOG entry (§6.9 totals as recorded; the
  source of truth is `python3 tools/state.py drift`, never this list).

- turn 48 (2026-12-04T660000, STABILIZATION): **drift 0** — all components zero
  (mandate carried separately from the per-turn score so it cannot reset away;
  G-013 paid; 3 phantom pending guards closed; R-0007/R-0026/R-0037 re-verified
  against primaries; mutation 127/127 across 12 harnesses; PB-0109/PB-0110;
  G-082..G-085)

- turn 50 (2026-12-04T880000, ADOPT): **drift 0** — all components zero (S3-07
  Baton Drop revocation audit; scope narrowed by R-0053 to what is decidable;
  mutation 166/166 across 15 harnesses (S3-07's own round 16/18 -> 18/18), one survivor a bad mutant and one a real per-flag gap;
  a five-turn stale generated table found; R-0053/R-0054; PB-0114/PB-0115;
  G-088/G-089)
- turn 49 (2026-12-04T770000, ADOPT): **drift 0** — all components zero (S3-06
  DriverHub CVE-2025-3462/3463; L1->L2 on NVD's 'affected before 1.0.6.0';
  mutation 18/18 after 12/14 and a Python reference implementation; R-0051/R-0052;
  PB-0111/PB-0112/PB-0113; G-086/G-087)

## RESEARCH-SNAPSHOT
- `agent/RESEARCH.jsonl`: **54 claims, 53 VALID, 1 EXPIRED** (R-0004, expired
  2026-03-04, documented, backs no `# SRC:` constant). R-0001–R-0012 cover
  enrollment typing, MMP-C dual channel, dsregcmd field semantics, WorkplaceJoin
  scopes, IME lifecycle, and MDM certificate placement/issuers.
- R-0004 status corrected VALID → **EXPIRED** this turn. It lapsed 2026-03-04 and
  was never rotated onto; V-106 now catches that class. It backs no `# SRC:`
  constant.
- **Standing weakness:** R-0012's two issuer CNs (`Microsoft Intune MDM Device CA`,
  `Microsoft Intune Device Management Device CA`) rest on community write-ups plus
  the CSP node structure. No Microsoft page retrieved states the CN literals. If
  they are wrong, S1-09 silently matches nothing — the code's own Note says so.
- Watchlist class checked this turn (29): **Windows servicing + management-plane
  documentation** — provisioning package locations and the MDM diagnostic channel
  (2 searches of 5, 0 fetches). R-0024/R-0025 recorded; R-0026 recorded as L1 and
  deliberately NOT implemented.
- **New standing gap:** R-0013 establishes the PRT is opaque, so no local code can
  prove a PRT is unusable by an attacker. Only cloud-side session revocation does
  that; the PoC can only inventory and say so.

## LAB-READINESS
Gate (§11.2) **not met**. S1 detectors exist but are L0 on behaviour - not one
has run on Windows. S2–S6/S10 are L0 (stubs). S7 is L1. S8 is L2. No phase
has produced a single observation of a real system.
Prerequisites (§11.3) unmet and unrecorded. Nothing in this repository may be
executed against a device yet — and note that even a fully green validator here
would only prove the Linux-side text invariants, never PowerShell behaviour.


Lap-1 history (S1-A1, four stabilization turns) archived to
`archive/MAINTENANCE-lap-1-history.md` when this file passed 250 lines (§5).
