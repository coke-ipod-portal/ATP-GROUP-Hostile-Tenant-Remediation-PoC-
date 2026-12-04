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
  counted · CVE-2025-3462 + CVE-2025-3463 (ASUS DriverHub WPBT): **NOT
  IMPLEMENTED** - L1-sourced only, no primary advisory retrieved · CVE-2022-21894
  (BlackLotus, ESP persistence): **NOT IMPLEMENTED** - needs an ESP writer scan ·
  CVE-2025-47827: **UNRESOLVED**, deliberately uncited. Also NOT IMPLEMENTED: the
  WDAC WPBT blocking policy and WinRE/recovery-partition artifacts. ARTIFACTS
  SHIPPED: WPBT,
  the CVE-2026-97631 PXE exposure window, the CVE-2025-4275 Hydroph0bia
  SecureFlash shadow, and the firmware CVE life-cycle table, all read-only
  (`docs/S3-COVERAGE.md`) · STILL NOT IMPLEMENTED: the WDAC WPBT blocker, WinRE
  artifacts, CVE-2025-3052 dbx-currency and BlackLotus ESP checks - these are the
  S3 EXIT gaps, NOT a fifth artifact to open · **S2 EXIT READY** (6 rows, 0 lacking a detector, all five
  EXIT clauses evidenced) · S1 **15 detectors, 0 executed** (never on Windows) ·
  S7 complete (L1) · S8 strong (54 checks, 500 tests) · S5 reviewed + runbook
  written, unrun · S4/S6 not started · **S10 IMPLEMENTED (read-only trust-chain
  audit)** · **S1 rows: 19 total, 0 lack a test, EVERY row has a detector** - §8
  S1 EXIT criterion MET as of turn 31, though 1 row (S1-07) is deliberately
  PARTIAL because half its artifact is unsourced.
- last 3 completed: S3-04 firmware CVE life-cycle, five dated phases and no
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

## TURN 48 — STABILIZATION (discharged)

- **why it was a stabilization turn.** Turn 47 closed at **drift 4**
  (`false_claims 3x1` + `advisory_debt 1x1`), which §6.9 says forces the next
  turn to stabilize. `tools/state.py` printed **drift 1 -> normal work** at the
  start of turn 48, because the per-turn components reset. Both numbers were
  right about different questions; the ledger wins, so stabilization was owed.
  The mismatch is recorded, not dropped: turn 47's row keeps `total: 4`.
- **the fix (this turn's highest-value change).** The MANDATE is now state
  separate from the SCORE. `state.py` emits `prior_turn_drift`,
  `stabilization_mandated` and `stabilization_reason`; `sitrep()` prints
  `STABILIZATION (turn N closed at drift X)` on the first turn after any
  drift>=4 turn, even when that turn's own score is 0. A per-turn score cannot
  enforce a carry-over obligation. Guarded by G-082 (7 tests, 11/11 mutants).
- **advisory debt paid.** G-013 was `PLANNED` while **V-072 had implemented it
  all along** — a paid guard misfiled as debt, inflating `advisory_debt` by 1.
  Now PASSING and cross-referenced to V-108. **Guards 86, all PASSING, 0
  planned** (was 82 with 1 planned).
- **three phantom `pending:` guards closed.** PB-0002 (named no guard, said
  `--`), PB-0004 (`pending:G-005`, which is PASSING), PB-0108 (V-114 shipped
  last turn). Re-linked to the guards that actually exist. The two remaining
  pendings — PB-0006/GUARD-0016 and PB-0074/GUARD-0049 — are genuinely
  unbuilt and stay honestly declared.
- **expiring claims re-verified against primaries (not merely re-dated).**
  R-0007 endpoint confirmed verbatim → 2026-12-18. R-0037 (KB5068202 re-read):
  the three-status enum is **unchanged**, but its change log shows
  `UEFICA2023ErrorEvent`/`BucketHash`/`ConfidenceLevel` added 2026-02-20 and
  `AvailableUpdatesPolicy` 2026-03-20, the latter explicitly *"For reference
  only – do not update this key through the registry"*. R-0026 re-read: the
  undocumented `PackageLocations` registry half is **still single-sourced at
  L1** and still not implemented, but Microsoft's own "How provisioning works"
  page corroborates the *impact* premise — image-embedded packages apply
  *"regardless of whether the package is signed and trusted"*. → 2027-01-18.
- **acted on R-0037 in code.** `ROTATED` now says it is a **device-local**
  success signal that does not assert the certificate set is current; the S10
  render prints `AvailableUpdates` as reference-only (never a verdict) and
  hedges that ROTATED does not prove the **latest dbx** — point at S3.
  Guarded by G-083 (5 tests, 7/7 mutants).
- **state at close**: validator 52/0/2 GREEN (54 checks) · **500 tests** ·
  guards 86/86 · playbook 110 (109 ACTIVE) · research 50 (49 VALID) · turnlog
  50 · S3 coverage 5 rows · mutation **127/127 across 12 harnesses** ·
  drift **0**. No `pwsh`: V-030 still NOT RUN.
- **next**: resume S3 at CVE-2022-21894 (needs an ESP writer scan) or the ASUS
  DriverHub pair — but those two are **L1-sourced**, so retrieving a primary
  advisory comes *first*.

## ARCHIVE
- `archive/MAINTENANCE-lap-1-history.md` — narrative for S1-A1 and stabilizations 1–4.
- `archive/MAINTENANCE-lap-2-plan-history.md` — PLAN entries 0a10–0a6, rolled at
  turn 43 when this file reached 248/250.
- `archive/MAINTENANCE-lap-3-plan-history.md` — PLAN entries 0a12–0a6, rolled at
  turn 46 when this file reached 236/250.

## PLAN-THIS-LAP
0a13. **Turn 46 closes S3 Lap 3: the CVE life-cycle is five dated phases, not one word.**
   §4.3 has always required advisory publication, upstream merge, stable release,
   vendor delivery and exploitation status to be recorded separately - and until
   this turn they existed ONLY as prose in one CVE's header comment, which no test
   could constrain. `Get-FirmwareCveLifecycleState` renders `$script:CveLifecycle`,
   a DATA table with six fields per CVE and NO boolean. The phases are not merely
   distinct, they are OUT OF ORDER: CVE-2026-97631's fix merged 2026-10-15, a week
   BEFORE the advisory published 2026-10-22, and the advisory still read "Not
   patched currently" while the fix sat in the tree (R-0047) - stale on the day it
   shipped. `FirmwareState` is UNKNOWN for every row and is never derived, because
   TianoCore -> silicon -> BIOS supplier -> OEM -> device is a long relay and a
   distro edk2 package does not replace physical firmware. Exploitation is a field
   read from data, never asserted in code, and never inferred from a CVSS score.
   **Mutation 12/14 first pass**, and both survivors were the predicted classes -
   a blank-phase guard that computed then discarded its result, and an Exploitation
   value hardcoded instead of read - closed with 3 tests, then **14/14**.
   **S3 Lap 3 now has 4 of 4 artifacts. NEXT TURN: S3 WRAP** - §8 S3 EXIT audit,
   then S9 doc sync and the lap rollover; do NOT open a fifth S3 artifact.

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

- turn 34 (2026-12-04T00s190, ADOPT): **drift 2** — advisory_debt 2
- turn 35 (2026-12-04T00s200, ADOPT): **drift 2** — advisory_debt 2
- turn 36 (2026-12-04T00s210, ADOPT): **drift 2** — advisory_debt 2
- turn 36b (2026-12-04T00s211, ADOPT): **drift 2** — advisory_debt 2 (correction record;
  +1 false_claim self-logged for the G-009 claim, scored in the next stabilization)
- turn 37 (2026-12-04T00s220, ADOPT): **drift 2** — advisory_debt 2
- turn 38 (2026-12-04T00s230, CALIBRATION): **drift 1** — advisory_debt 1 (down from 2;
  V-113 added and the open P1/P2 split narrowed to 1/3)
- turn 39 (2026-12-04T00s240, ADOPT): **drift 1** — advisory_debt 1
- turn 40 (2026-12-04T00s250, ADOPT): **drift 1** — advisory_debt 1
- turn 41 (2026-12-04T00s260, ADOPT): **drift 1** — advisory_debt 1
- turn 41b (2026-12-04T00s261, ADOPT): **drift 1** — advisory_debt 1 (stale mutation
  harness diagnosed as PATTERN BROKEN, not a guard regression; PB-0101)
- turn 42 (2026-12-04T00s262, ADOPT): **drift 1** — advisory_debt 1 (S2 WRAP: clause 4
  of five had no detector, closed with S2-05; mutation 5/10 then 10/10; PB-0102)
- turn 43 (2026-12-04T00s263, ADOPT): **drift 1** — advisory_debt 1 (S3-01 WPBT;
  cursor advanced; mutation 10/10 FIRST PASS; R-0041/R-0042; PB-0103; G-076)
- turn 44 (2026-12-04T00s264, ADOPT): **drift 1** — advisory_debt 1 (S3-02 PXE
  exposure; mutation 11/11 FIRST PASS; R-0043/R-0044; PB-0104; G-077)
- turn 44b (2026-12-04T00s265, ADOPT): **drift 1** — advisory_debt 1 (ledger +
  docs sync for the same turn; no code change)
- turn 46 (2026-12-04T00s267, ADOPT): **drift 1** — advisory_debt 1 (S3-04
  life-cycle table; mutation 12/14 then 14/14 after 3 tests that closed a guard
  which computed and discarded, and a hardcoded exploitation value; R-0047/R-0048;
  PB-0106; G-079)
- turn 45 (2026-12-04T00s266, ADOPT): **drift 1** — advisory_debt 1 (S3-03
  Hydroph0bia; mutation 12/15 then 15/15 after 3 branch-direction tests exposed real
  gaps; R-0045/R-0046; PB-0105; G-078)
- turn 47 (2026-12-04T530000, ADOPT): **drift 4** — false_claims 1 · advisory_debt 1
  (corrected turn 46's false completion; V-114 caught 4 dropped CVEs on first run;
  S3-05 dbx revocation content; mutation 12/15 then 15/15; R-0049/R-0050;
  PB-0107/PB-0108; G-080/G-081). **This is the turn that mandated turn 48.**
- turn 48 (2026-12-04T660000, STABILIZATION): **drift 0** — all components zero
  (mandate carried separately from the per-turn score so it cannot reset away;
  G-013 paid; 3 phantom pending guards closed; R-0007/R-0026/R-0037 re-verified
  against primaries; mutation 127/127 across 12 harnesses; PB-0109/PB-0110;
  G-082..G-085)

## RESEARCH-SNAPSHOT
- `agent/RESEARCH.jsonl`: **50 claims, 49 VALID, 1 EXPIRED** (R-0004, expired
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
