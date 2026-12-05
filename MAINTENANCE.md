# MAINTENANCE — Adversarial-Tenant Local IR PoC

Contract: **3.0.0** · hash in `agent/CONTRACT.sha256` · Durable schemas for the
JSONL files live here because JSONL cannot hold comments. Never hand-edit
`agent/PLAYBOOK.jsonl`; emit a delta and let `tools/playbook.py` merge it (§5.5).

**Schemas**
- `agent/RESEARCH.jsonl` — `id, claim, class, confidence, surfaces[], sources[{url,title,retrieved,quote}], verified_on, expires_on, status, affects[]` (§7.3)
- `agent/PLAYBOOK.jsonl` — `pid, sig, kind, scope[], severity, status, trigger, wrong_assumption, root_cause, correction, oracle, guard, src[], helpful, harmful, seen, rrr, created, last_used, supersedes` (§6.2)
- `agent/TURNLOG.jsonl` — `turn, mode, predicted, observed, verdict, retrieved[], drift{}, notes` (§4.5, §6.9)

## STATE-INDEX
- cursor: **S9 / Lap 7** (**`L6-05` S9 Lap 6 Wrap & Lap 7 Rollover DONE (turn 69)**;
  `L6-04` Lap 6 R-Cycle turn 68; `L6-03` S8 Linux CI & Machine-Derived SITREP
  turn 67; `L6-02` S8 Playbook `STABLE` Compaction turn 66; `L6-01` S7 EXIT
  READY & Turn-65 §6.10 calibration turn 65; S1/S3/S10/S4/S9 EXIT MET;
  S2/S5/S6/S7 EXIT READY; next: **`L7-01` Lab-Readiness & Runbook Parity**).
- contract: 3.0.0, hash match (`3ba5da65…`).
- surface status:
  - **S1**: EXIT MET (19 rows, **0 lack a test**, every row has a detector; S1-07
    deliberately PARTIAL; 0 executed on Windows, L0).
  - **S2**: EXIT READY (7 rows in `docs/S2-COVERAGE.md` incl. S10-01 & S10-02,
    0 lacking a detector, all five EXIT clauses evidenced; read-only, L0).
  - **S3**: **EXIT MET** (9 rows, 5/5 sub-clauses PASS via `tools/s3_exit.py` and
    pinned by V-115; all 7 contract-named CVEs accounted for: `CVE-2026-97631`
    PXE window S3-02, `CVE-2025-4275` Hydroph0bia S3-03, `CVE-2025-3052` dbx
    content S3-05, `CVE-2025-3462` + `CVE-2025-3463` ASUS DriverHub version gate
    S3-06, `CVE-2022-21894` BlackLotus/Baton Drop revocation audit S3-07,
    `CVE-2025-47827` UNRESOLVED/uncited; plus WPBT S3-01, lifecycle table S3-04,
    WDAC coverage audit S3-08, WinRE S3-09; all read-only, L0).
  - **S10**: **EXIT MET** (turn 55; read-only servicing keys + `System`/`TPM-WMI`
    event-log audit `1808`/`1801`/`1795`/`1802`/`1803`/`1032`/`1797` + BitLocker
    escrow warning + UI caveat; `KB5132953` PCA 2011 expiration documented turn
    63; 8/8 mutation; L0).
  - **S4**: **EXIT MET** (turn 57; `Implemented = $true`, strictly read-only, L0;
    S4-01 BitLocker-first protector inventory, 48-digit redaction & escrow/risk
    guidance; S4-02 TPM ownership with `OwnerAuth` redaction & `Win32_Tpm`
    honesty, DFCI BIOS lock, HP/Lenovo/Dell BIOS WMI probes & SMBIOS `X-4`
    degradation; 8/8 mutation each).
  - **S5**: **EXIT READY (L0 on Linux)** (turn 60; 6 emittable L2-backed NRPT
    rules `BR-001`, `BR-004`–`BR-008` + 2 withdrawn `BR-002`/`BR-003`; read-only
    OS/Edge/Chrome DoH & TCP/UDP 853 audit + reversible `DoHPolicy=1` / `off` /
    `853` containment plan banning `DoHPolicy=3` Require encryption,
    `R-0068`/`R-0069`/`R-0070`; `docs/RUNBOOK-LAB.md` updated, `NOT RUN` L0).
  - **S6**: **EXIT READY (L0 on Linux)** (turns 61–62; `Implemented = $true`,
    `Mutating = $false`; `Get-S6BaselineFromJournal` hash-chain-verified S7
    baseline loader failing closed as `BASELINE-CHAIN-INVALID`;
    `Compare-PostRebootEvidence` covering all S6 recurrence channels;
    `Test-RogueDeviceFingerprint` `R-0071` + `-ExtraPatterns`; `Get-WatchTaskPlan`
    & `Test-WatchTaskSymmetry` `R-0072` verified byte-identical on disposable
    fixtures; 29 S6 unit/fixture cases, 8/8 mutation each).
  - **S7**: **EXIT READY (L1/L0 on Linux)** (turn 65; journal creation, hash
    chain, fail-closed 4-axis installation binding
    `Test-JournalInstallationBinding` / `verify_installation_binding` refusing
    foreign machine/tool/version/tenant journals with `REFUSED` + `exit 4`,
    reversible vs irreversible `-WhatIf` split, and byte-identical multi-store
    newest-first disposable rollback symmetry verified in
    `tests/test_s7_rollback.py`, 8/8 mutation; Windows store writes gated).
  - **S8**: Strong (`tools/validate.py` 55 checks; 781 tests OK; 123 guards all
    PASSING; playbook `ACTIVE` 35 entries / 49.8 KB <= 64 KB cap with 112
    `STABLE` guarded entries; Linux CI `validate.yml` with zero-step guard +
    `tools/sitrep.py` machine-derived SITREP; `pwsh` and
    `tree-sitter-powershell` absent in sandbox).
  - **S9**: Synchronized & **EXIT MET** at turn 64 (Lap 5 wrap & Lap 6 rollover;
    `README.md` parity guarded by `G-106`, S9 wrap parity guarded by `G-115`).
- last 3 completed: **`L6-03` S8 Linux CI & Machine-Derived SITREP** (turn 67;
  added `.github/workflows/validate.yml` (Linux CI running `tools/state.py` +
  `tools/validate.py` + unittest with zero-step guard), `tools/sitrep.py`
  (§13.0 machine-derived 6-line SITREP + JSON, `UNKNOWN` for turn-local
  fields), `tests/test_sitrep.py` +12 -> 773, fixed HANDOFF head `d50f584` ->
  `c127a2e` (V-108) & mechanically regenerated `records.json` (V-109);
  `PB-0144`, `G-118`) · **`L6-02` S8 Playbook `STABLE` Compaction** (turn 66;
  `STABILIZE`/`REACTIVATE`/`active_bytes`, `V-110` `STABLE`/`REJECTED`,
  compacted 112 entries to `STABLE` [<= 64 KB cap, 0 deleted],
  `StableCompactionTest` +10 -> 761, 8/8 mutation; `PB-0143`, `G-117`) ·
  **`L6-01` S7 EXIT READY & Turn-65 §6.10 Calibration** (turn 65;
  `Test-JournalInstallationBinding`, `tests/test_s7_rollback.py` +16 -> 751,
  8/8 mutation; `PB-0142`, `G-116`).
- open P1/P2: 0/2 · drift 0 (normal work).
- **continuation bridge: `HANDOFF.md`** — read this file, then `HANDOFF.md`,
  then any failing guard.

## PLAN-THIS-LAP (Lap 6 — S7 EXIT & Rollback → S8 Compaction/Calibration/CI → Lap 6 R-Cycle)
- **L6-01 [DONE · turn 65 · S7 / §8 S7 EXIT READY]**: Added
  `Test-JournalInstallationBinding` wired into `Rollback`/`Resume` (fail-closed
  `REFUSED` + `exit 4` on foreign machine/tool/version/tenant),
  `verify_installation_binding` & `reverse_journal_bound` in `tools/journal.py`,
  and `tests/test_s7_rollback.py` (+16 -> 751, 8/8 mutation) proving 4-axis
  foreign-journal refusal, multi-store newest-first byte-identical rollback
  symmetry, mixed irreversible/secret refusal, and `-WhatIf` split; ran Turn-65
  §6.10 falsifiability calibration on `PB-0024`; `PB-0142`, `G-116`.
- **L6-02 [DONE · turn 66 · S8 / Playbook `STABLE` Compaction]**: Added
  fail-closed `STABILIZE` (single `pid` or batch `pids`, refusing empty/pending
  guards or non-`ACTIVE`), `REACTIVATE`, and `active_bytes` to
  `tools/playbook.py`; extended `V-110` in `tools/validate.py` with §6.5
  `STABLE`/`REJECTED`; merged `agent/deltas/20261204Tao0000.json` stabilizing
  112 guarded Lap 1–3 entries (reducing `ACTIVE` 219.8 KB -> 43.4 KB <= 64 KB
  cap, 0 deleted); added `StableCompactionTest` (+10 -> 761, 8/8 mutation);
  `PB-0143`, `G-117`.
- **L6-03 [DONE · turn 67 · S8 / CI & Machine-Derived SITREP]**: Added Linux CI
  workflow `.github/workflows/validate.yml` running `tools/state.py` +
  `tools/validate.py` + unittest with zero-step guard (`VERDICT: GREEN` grep +
  `steps.*.outcome` checks, §8 S8) and `tools/sitrep.py` (§13.0) machine-deriving
  all 6 SITREP lines (pure parsers + `state.snapshot()`, `UNKNOWN` for
  turn-local fields) with `tests/test_sitrep.py` (+12 -> 773); fixed HANDOFF
  head (V-108) & regenerated `records.json` (V-109); `PB-0144`, `G-118`.
- **L6-04 [P2 · R-Cycle / Lap 6]**: Rotate the `2027-01-03` 30-day cohort
  (`R-0043`, `R-0047`, `R-0048`, `R-0060`, `R-0061`, `R-0067`, `R-0071`, `R-0075`)
  and check §7.4 Entra/Intune management-plane abuse + `MC1509780` (`2027-01-15`
  CNAME deprecation) + S5 denylist currency.
- **L6-05 [P2 · Human]**: Resolve `Q-4` (NGC container path) and execute
  `docs/RUNBOOK-LAB.md` on isolated physical hardware (`L4-HW`, human-only;
  never agent-run).

## IMPLEMENTED-VS-CLAIMED (verified against live PoC `$script:Phases`)
- **Implemented (`Implemented = $true`)**: **ALL 8 PHASES** — `S1`, `S2`,
  `S3`, `S10`, `S4`, `S5` (6 L2 NRPT rules + DoH/853 audit/plan), `S6`
  (read-only post-reboot baseline-diff, all S6 recurrence channels, L2
  rogue-device matcher & verified watch-task symmetry), `S7` (gates, tenant
  binding, hash-chained journal, reversible/irreversible plan split).
- **Stubbed (`Implemented = $false`)**: **(none — 0 stub phases)**. Store-level
  rollback in S7, task registration in S6, and firmware mutation in S2 remain
  gated (`NOT RUN`).
- **Tooling**: `tools/validate.py` (55 checks), `tools/playbook.py` (144 entries
  from 73 deltas: 31 `ACTIVE` [44.8 KB <= 64 KB], 112 `STABLE`, 1 `SUPERSEDED`,
  idempotent), `tools/state.py`, `tools/sitrep.py`, `tools/s3_exit.py`,
  `tools/s{1,2,3}_coverage.py`, `tools/journal.py`, `.github/workflows/validate.yml`.
- **Unverified**: **All PowerShell execution.** `pwsh` is absent in this Linux
  sandbox; every PoC behavior claim is `L0` / `UNVERIFIED` until human-attested
  on Windows.

## OPEN-QUESTIONS
- **Q-4 (NEEDS A HUMAN)**: Contract §8 S1 names
  `HKLM:\SOFTWARE\Microsoft\Cryptography\Ngc\*`; Microsoft states there are no
  physical NGC containers on disk or in registry (R-0014). S1-15 probes the
  contract path and reports absence as EXPECTED; human must resolve.
- **Q-1**: Should `-ConfirmTenantId` require the hostile tenant ID (journaled as
  an IOC, not trusted as authorization)? Leaning yes.
- **Q-2**: Does clearing order between MMP-C and classic MDM affect re-enrollment
  risk? Needs Windows lab evidence before implementing removal order.
- **Q-3**: Is `CVE-2025-47827` real? Contract §15 marks it UNRESOLVED; uncited.

## PLATFORM-CONSTRAINTS
PC-001 … PC-020 as seeded by contract §14. Additions:
- PC-021 (2026-12-04): `pwsh` is absent in this sandbox; PS parsing is `NOT RUN`.
- PC-022 (2026-12-04): Python 3.11 available; `tools/*.py` + `unittest` are the
  executable oracle tier.

## PLAYBOOK-ACTIVE (top 7, ranked)
1. **PB-0002** HIGH · Derive every state field from a command this turn, or `UNKNOWN`.
2. **PB-0122** HIGH · Parse typed ledger fields structurally (never `if m:` over `str(dict)`); verify all recorded digests/phases in V-109.
3. **PB-0132** HIGH · Guard `README.md` phase-status table parity directly against `$script:PhaseRegistry` (`G-106`).
4. **PB-0144** HIGH · Machine-derive SITREP via `tools/sitrep.py` and run Linux CI with zero-step guard (`G-118`).
5. **PB-0141** HIGH · Guard every S9 lap rollover with executable archive, 0-unguarded-ACTIVE, and README/records parity checks (`G-115`).
6. **PB-0120** HIGH · Mutation-test source-scanning auditors before trusting their verdicts.
7. **PB-0011** HIGH · Never inspect an artifact by mutating it; verify on a copy.

## PLAYBOOK-REJECTED
(none)

## DRIFT
- Ledger-derived, one line per TURNLOG entry (§6.9 totals as recorded; source of
  truth is `python3 tools/state.py`).

- turn 72 (2026-12-05Tae0000, ADOPT / S9): **drift 0** — all components zero
  (`L7-03` Pre-Lab Convergence & §6.10 Calibration: falsifiability-tested
  `PB-0144` and §11.2/§16.2 convergence invariants in
  `ConvergenceCalibrationTest` +2 -> 781, `PB-0148`, `G-122` 123 guards
  PASSING, `records.json` regenerated; ready for human `L7-04` lab phase)
- turn 71 (2026-12-05Tad0000, ADOPT / S9): **drift 0** — all components zero
  (`L7-02` Companion Actions Parity: verified `docs/COMPANION-ACTIONS.md`
  against §17.3 9-row matrix, added `CompanionActionsParityTest` +2 -> 779,
  `PB-0147`, `G-121` 122 guards PASSING, `records.json` regenerated)
- turn 70 (2026-12-05Tac0000, ADOPT / S9): **drift 0** — all components zero
  (`L7-01` Lab-Readiness & Runbook Parity: verified `docs/RUNBOOK-LAB.md`
  T0–T11 against §11.4, added `RunbookLabParityTest` +2 -> 777, `PB-0146`,
  `G-120` 121 guards PASSING, `records.json` regenerated)
- turn 69 (2026-12-05Tab0000, ADOPT / S9): **drift 0** — all components zero
  (`L6-05` S9 Lap 6 Wrap & Lap 7 Rollover: synchronized `MAINTENANCE.md`,
  `HANDOFF.md`, `CHANGELOG.md`, `validation/records.json`; seeded Lap 7
  `L7-01`..`L7-04`; 775 tests OK, 120 guards PASSING, 53/0/2 GREEN)
- turn 68 (2026-12-05Taa0000, ADOPT / R): **drift 0** — all components zero
  (`L6-04` Lap 6 R-Cycle: rotated 2027-01-03 8-claim cohort to 2027-01-04,
  recorded `R-0076` L2 [MC1509780, Learn Intune endpoints, Huntress/Howler Cell],
  added `ResearchRCycleLap6Test` +2 -> 775, `PB-0145`, `G-119`)
- turn 67 (2026-12-04Tap0000, ADOPT / S8): **drift 0** — all components zero
  (`L6-03` S8 Linux CI & Machine-Derived SITREP: added
  `.github/workflows/validate.yml` with zero-step guard, `tools/sitrep.py`
  (§13.0 6-line SITREP + JSON), `tests/test_sitrep.py` +12 -> 773, fixed
  HANDOFF head `d50f584` -> `c127a2e` (V-108) & regenerated `records.json`
  (V-109); `PB-0144`, `G-118`)
- turn 66 (2026-12-04Tao0000, ADOPT / S8): **drift 0** — all components zero
  (`L6-02` S8 Playbook `STABLE` Compaction: added fail-closed `STABILIZE`/
  `REACTIVATE`/`active_bytes` to `tools/playbook.py`, added `STABLE`/`REJECTED`
  to `V-110`, compacted 112 guarded Lap 1–3 entries reducing `ACTIVE` 219.8 KB
  -> 43.4 KB <= 64 KB cap [0 deleted], `StableCompactionTest` +10 -> 761, 8/8
  mutation; `PB-0143`, `G-117`)
- turn 65 (2026-12-04Tan0000, ADOPT / S7): **drift 0** — all components zero
  (`L6-01` S7 EXIT READY & Turn-65 §6.10 calibration: added
  `Test-JournalInstallationBinding` wired into `Rollback`/`Resume`,
  `verify_installation_binding` & `reverse_journal_bound` in `tools/journal.py`,
  `tests/test_s7_rollback.py` +16 -> 751, 8/8 mutation; calibrated `PB-0024`;
  `PB-0142`, `G-116`)
- turn 64 (2026-12-04Tam0000, ADOPT / S9): **drift 0** — all components zero
  (S9 Lap 5 wrap & Lap 6 rollover: archived Lap 5 in `archive/MAINTENANCE-lap-5.md`
  & rolled turns 59–63 DRIFT, synced `README.md` with `KB5132953` (`R-0075`),
  seeded Lap 6 `L6-01`..`L6-05`, added `Lap5WrapParityTest` +6 -> 735, 6/6
  mutation; `PB-0141`, `G-115`)
[DRIFT turns 1–63 archived in `archive/MAINTENANCE-lap-3-drift-history.md`,
`archive/MAINTENANCE-lap-3-turn50-drift-roll.md`,
`archive/MAINTENANCE-lap-3-turn49-50-drift-roll.md`,
`archive/MAINTENANCE-lap-3-turn51-53-drift-roll.md`,
`archive/MAINTENANCE-lap-4-turn54-58-drift-roll.md`, and
`archive/MAINTENANCE-lap-5-turn59-63-drift-roll.md`]

## RESEARCH-SNAPSHOT
- `agent/RESEARCH.jsonl`: **75 claims, 74 VALID, 1 EXPIRED** (`R-0004`, expired
  2026-03-04, retained append-only and **superseded turn 58 by `L2` `R-0066`**;
  0 unresolved expired claims, **0 unrotated imminent <=14d claims**). Turn 63
  added `R-0073` (supersedes `R-0007`), `R-0074` (supersedes `R-0037`), and
  `R-0075` (`KB5132953` PCA 2011 expiration & WDAC pinning hazard +
  `CVE-2026-97631` `edk2-stable202611` / non-KEV status). Next 30d cohort
  (`2027-01-03`, queued in `L6-04`): `R-0043`, `R-0047`, `R-0048`, `R-0060`,
  `R-0061`, `R-0067`, `R-0071`, `R-0075`.
- Standing weaknesses: `R-0012` MDM issuer CN literals rest on community
  write-ups + CSP structure (no Microsoft literal retrieved); `R-0013` confirms
  PRT is opaque locally so only cloud session revocation proves invalidation.

## LAB-READINESS
Gate (§11.2) **not met**. `S1`, `S2`, `S3`, `S10`, `S4`, `S5`, `S6` have
read-only/plan code in the PoC (**0 stub phases**) but are **L0** (never run on
Windows); `S7` is L1; `S8` is L2 (Linux only). Prerequisites (§11.3) unmet.
Device Association requires physical hardware + TPM 2.0 (VMs unsupported, §11.6).

## ARCHIVE
- `archive/MAINTENANCE-lap-1-history.md` — Lap 1 narrative & stabilizations 1–4.
- `archive/MAINTENANCE-lap-2-plan-history.md` — Lap 2 plan entries.
- `archive/MAINTENANCE-lap-3.md` & `archive/MAINTENANCE-lap-3-*.md` — Lap 3 wrap,
  turn details (48–52), and rolled DRIFT logs (turns 1–53).
- `archive/MAINTENANCE-lap-4.md` & `archive/MAINTENANCE-lap-4-turn54-58-drift-roll.md`
  — Lap 4 wrap (`L4-01`..`L4-04`) and rolled DRIFT logs (turns 54–58).
- `archive/MAINTENANCE-lap-5.md` & `archive/MAINTENANCE-lap-5-turn59-63-drift-roll.md`
  — Lap 5 wrap (`L5-01`..`L5-04`) and rolled DRIFT logs (turns 59–63).
