# MAINTENANCE — Adversarial-Tenant Local IR PoC

Contract: **3.0.0** · hash in `agent/CONTRACT.sha256` · Durable schemas for the
JSONL files live here because JSONL cannot hold comments. Never hand-edit
`agent/PLAYBOOK.jsonl`; emit a delta and let `tools/playbook.py` merge it (§5.5).

**Schemas**
- `agent/RESEARCH.jsonl` — `id, claim, class, confidence, surfaces[], sources[{url,title,retrieved,quote}], verified_on, expires_on, status, affects[]` (§7.3)
- `agent/PLAYBOOK.jsonl` — `pid, sig, kind, scope[], severity, status, trigger, wrong_assumption, root_cause, correction, oracle, guard, src[], helpful, harmful, seen, rrr, created, last_used, supersedes` (§6.2)
- `agent/TURNLOG.jsonl` — `turn, mode, predicted, observed, verdict, retrieved[], drift{}, notes` (§4.5, §6.9)

## STATE-INDEX
- cursor: **R / Lap 7** (**`L7-03` Pre-`2027-01-15` `MC1509780` & `BR-009` Readiness Audit DONE (turn 73)**;
  `L7-02` Lap 3–4 `STABLE` Compaction turn 72; `L7-01` Jan-03 R-Cycle &
  GhostCode Watchlist turn 71; S1/S3/S10/S4/S9 EXIT MET; S2/S5/S6/S7 EXIT READY;
  next: **Turn-75 §6.10 calibration (`PB-0144`/`PB-0145`/`PB-0146`) + S9 Lap 7
  wrap prep, or `L7-04` human lab**).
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
    `CVE-2025-47827` UNRESOLVED/uncited; read-only, L0).
  - **S10**: **EXIT MET** (read-only servicing keys + `System`/`TPM-WMI` event-log
    audit `1808`/`1801`/`1795`/`1802`/`1803`/`1032`/`1797` + BitLocker escrow
    warning + UI caveat; `KB5132953` PCA 2011 expiration documented; L0).
  - **S4**: **EXIT MET** (`Implemented = $true`, strictly read-only, L0; S4-01
    BitLocker-first protector inventory, 48-digit redaction; S4-02 TPM ownership
    with `OwnerAuth` redaction, DFCI lock, HP/Lenovo/Dell BIOS WMI probes).
  - **S5**: **EXIT READY (L0 on Linux)** (turns 60, 69; 7 emittable L2-backed NRPT
    rules `BR-001`, `BR-004`–`BR-009` incl. `*.trouter.communications.svc.cloud.microsoft`
    `R-0082` + 2 withdrawn `BR-002`/`BR-003`; DoH/853 audit & `DoHPolicy=1` plan).
  - **S6**: **EXIT READY (L0 on Linux)** (`Implemented = $true`, `Mutating = $false`;
    `Get-S6BaselineFromJournal` fail-closed chain loader, post-reboot evidence
    diff, L2 rogue-device matcher, verified watch-task symmetry).
  - **S7**: **EXIT READY (L1/L0 on Linux)** (journal, hash chain, fail-closed
    4-axis `Test-JournalInstallationBinding`, reversible/irreversible `-WhatIf`
    split, byte-identical multi-store disposable rollback symmetry; writes gated).
  - **S8**: Strong (`tools/validate.py` 55 checks; 800 tests OK; 125 guards all
    PASSING; playbook `ACTIVE` compacted to 26 entries <= 64 KB cap with 122
    `STABLE`, 2 `SUPERSEDED`, 0 `pending:` `ACTIVE` guards; CI +
    `tools/sitrep.py` active; `pwsh` absent).
  - **S9**: Synchronized & **EXIT MET** at turn 70 (Lap 6 wrap & Lap 7 rollover;
    `README.md` parity guarded by `G-106`/`G-121`, Lap 6 wrap guarded by `G-121`).
- last 3 completed: **`L7-03` Pre-`2027-01-15` `MC1509780` & `BR-009` Readiness
  Audit** (turn 73; aligned `docs/RUNBOOK-LAB.md` T3/T6/T7/T8/T10 to all 7
  emittable rules `BR-001`/`BR-004`–`BR-009`, added `MC1509780` `discovery.svc`
  & `NotificationInfra.log` Trouter concrete-host checks, updated
  `docs/COMPANION-ACTIONS.md` §13/§15, added `Mc1509780AndBr009RunbookParityTest`
  +5 -> 800 tests, 5/5 mutation; `PB-0150`, `G-124`) · **`L7-02` Lap 3–4
  `STABLE` Compaction & Pending-Guard Resolution** (turn 72) · **`L7-01`
  Complete Jan-03 R-Cycle & GhostCode Watchlist** (turn 71).
- open P1/P2: 0/2 · drift 0 (normal work).
- **continuation bridge: `HANDOFF.md`** — read this file, then `HANDOFF.md`,
  then any failing guard.

## PLAN-THIS-LAP (Lap 7 — Jan-03 R-Cycle Rotation → Advisory/Tooling Polish → Physical Lab)
- **L7-01 [DONE · turn 71 · R-Cycle]**: Rotated remaining 3 `2027-01-03` claims
  (`R-0083` -> `R-0061` `KB5016061` `1032`, `R-0084` -> `R-0067` `AADSTS530036`,
  `R-0085` -> `R-0075` `KB5132953` + `CVE-2026-97631` Dec 2026 KEV status) and
  recorded Lap 7 §7.4 watchlist `R-0086` (`GhostCode` Intune persistence + Dec
  2026 ROADtools campaign, `5/5` budget); updated `docs/COMPANION-ACTIONS.md`
  §14 & `tests/test_research_currency.py::Lap7RCycleCurrencyTest` (+5 -> 790
  tests, 5/5 mutation); `PB-0148`, `G-122`.
- **L7-02 [DONE · turn 72 · S8 Compaction]**: Evaluated Lap 3–5 guarded entries;
  stabilized 10 replay-clean `>=3`-lap entries (`PB-0120`, `PB-0122`,
  `PB-0124`–`PB-0131`) via `tools/playbook.py`, superseded stale `PB-0006`
  (`pending:GUARD-0016`) -> `PB-0149` (0 `ACTIVE` `pending:` guards), reduced
  `ACTIVE` 51,194 B -> 35,371 B (25 `ACTIVE`, 122 `STABLE`, 2 `SUPERSEDED`), and
  pinned Turn-75 §6.10 calibration candidates (`PB-0144`–`PB-0146`) in
  `Lap4CompactionAndPendingGuardAuditTest` (+5 -> 795 tests, 5/5 mutation; `G-123`).
- **L7-03 [DONE · turn 73 · S5 / S10 Readiness]**: Audited `MC1509780`
  (`2027-01-15`, `R-0081`) & `BR-009` (`R-0082`) across `docs/RUNBOOK-LAB.md`
  and `docs/COMPANION-ACTIONS.md`; fixed stale 2-rule T3/T6/T7/T10 runbook
  instructions to cover all 7 emittable rules (`BR-001`, `BR-004`–`BR-009`),
  manual `discovery.svc` fallback, `NotificationInfra.log` concrete Trouter
  verification, and Teams/Remote Help collateral; updated §13/§15 in
  `docs/COMPANION-ACTIONS.md`; added `Mc1509780AndBr009RunbookParityTest` (+5 ->
  800 tests, 5/5 mutation; `PB-0150`, `G-124`). Turn-75 §6.10 calibration
  scheduled on `PB-0144`/`PB-0145`/`PB-0146` at turn 75.
- **L7-04 [P2 · Human]** (carried from `L6-05`): Resolve `Q-4` (NGC container
  path) and execute `docs/RUNBOOK-LAB.md` on isolated physical hardware
  (`L4-HW`, human-only; never agent-run).

## IMPLEMENTED-VS-CLAIMED (verified against live PoC `$script:Phases`)
- **Implemented (`Implemented = $true`)**: **ALL 8 PHASES** — `S1`, `S2`,
  `S3`, `S10`, `S4`, `S5` (7 L2 NRPT rules + DoH/853 audit/plan), `S6`
  (read-only post-reboot baseline-diff, all S6 recurrence channels, L2
  rogue-device matcher & verified watch-task symmetry), `S7` (gates, tenant
  binding, hash-chained journal, reversible/irreversible plan split).
- **Stubbed (`Implemented = $false`)**: **(none — 0 stub phases)**. Store-level
  rollback in S7, task registration in S6, and firmware mutation in S2 remain
  gated (`NOT RUN`).
- **Tooling**: `tools/validate.py` (55 checks), `tools/playbook.py` (150 entries
  from 79 deltas: 26 `ACTIVE` <= 64 KB, 122 `STABLE`, 2 `SUPERSEDED`,
  idempotent), `tools/state.py`, `tools/sitrep.py`, `tools/s3_exit.py`,
  `tools/s{1,2,3}_coverage.py`, `tools/journal.py`, `.github/workflows/ci.yml`.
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
2. **PB-0132** HIGH · Guard `README.md` phase-status table parity directly against `$script:PhaseRegistry` (`G-106`, calibrated turn 70).
3. **PB-0147** HIGH · Guard S9 Lap 6 wrap, `README.md` rule-count/CI sync, archive parity, and Lap 7 seeding (`G-121`).
4. **PB-0144** HIGH · Guard `tools/sitrep.py` & `.github/workflows/ci.yml` parity (`G-118`; Turn-75 calibration candidate).
5. **PB-0149** MEDIUM · Keep `ACTIVE` <= 40 KB via `STABILIZE` (`>=3` laps), resolve `pending:` guards (`G-123`).
6. **PB-0011** HIGH · Never inspect an artifact by mutating it; verify on a copy.
7. **PB-0003** HIGH · Absent input ⇒ `NOT RUN`, never `PASS`.

## PLAYBOOK-REJECTED
(none)

## DRIFT
- Ledger-derived, one line per TURNLOG entry (§6.9 totals as recorded; source of
  truth is `python3 tools/state.py`).

- turn 73 (2026-12-05T060000, ADOPT / S5): **drift 0** — all components zero
  (`L7-03` Pre-`2027-01-15` `MC1509780` & `BR-009` Readiness Audit: aligned
  `docs/RUNBOOK-LAB.md` T3/T6/T7/T8/T10 to all 7 emittable rules, manual
  `discovery.svc`, & `NotificationInfra.log`; updated `docs/COMPANION-ACTIONS.md`
  §13/§15; added `Mc1509780AndBr009RunbookParityTest` +5 -> 800 tests, 5/5
  mutation; `PB-0150`, `G-124`)
- turn 72 (2026-12-05T050000, ADOPT / S8): **drift 0** — all components zero
  (`L7-02` Lap 3–4 `STABLE` Compaction & Pending-Guard Resolution: stabilized
  10 replay-clean guarded Lap 3–4 entries `PB-0120`/`PB-0122`/`PB-0124`–`PB-0131`,
  superseded `PB-0006` `pending:GUARD-0016` -> `PB-0149`, compacted `ACTIVE`
  51,194 B -> 35,371 B (25 `ACTIVE`, 122 `STABLE`, 2 `SUPERSEDED`), added
  `Lap4CompactionAndPendingGuardAuditTest` +5 -> 795 tests, 5/5 mutation; `G-123`)
- turn 71 (2026-12-05T040000, ADOPT / R): **drift 0** — all components zero
  (`L7-01` Complete Jan-03 R-Cycle & GhostCode Watchlist: rotated `R-0061`/
  `R-0067`/`R-0075` via `L2` `R-0083`–`R-0085` and logged `GhostCode` Intune
  persistence & Dec 2026 ROADtools watchlist `R-0086` within `5/5` budget;
  added `docs/COMPANION-ACTIONS.md` §14 & `Lap7RCycleCurrencyTest` +5 -> 790
  tests, 5/5 mutation; `PB-0148`, `G-122`)
- turn 70 (2026-12-05T030000, ADOPT / S9): **drift 0** — all components zero
  (S9 Lap 6 wrap & Lap 7 rollover + Turn-70 §6.10 `PB-0132` calibration: synced
  `README.md` with S5 `BR-009` 7 emittable rules, `MC1509780` `R-0081`,
  `R-0080`, S7 4-axis binding, & S8 `tools/sitrep.py`/CI/compaction; archived
  Lap 6 & turns 64–69 DRIFT in `archive/MAINTENANCE-lap-6-turn64-69-drift-roll.md`;
  seeded Lap 7 `L7-01`..`L7-04`; added `Lap6WrapParityTest` +6 -> 785 tests,
  6/6 mutation; `PB-0147`, `G-121`)
[DRIFT turns 1–69 archived in `archive/MAINTENANCE-lap-3-drift-history.md`,
`archive/MAINTENANCE-lap-3-turn50-drift-roll.md`,
`archive/MAINTENANCE-lap-3-turn49-50-drift-roll.md`,
`archive/MAINTENANCE-lap-3-turn51-53-drift-roll.md`,
`archive/MAINTENANCE-lap-4-turn54-58-drift-roll.md`,
`archive/MAINTENANCE-lap-5-turn59-63-drift-roll.md`, and
`archive/MAINTENANCE-lap-6-turn64-69-drift-roll.md`]

## RESEARCH-SNAPSHOT
- `agent/RESEARCH.jsonl`: **86 claims, 85 VALID, 1 EXPIRED** (`R-0004`, expired
  2026-03-04, retained append-only and **superseded turn 58 by `L2` `R-0066`**;
  0 unresolved expired claims, **0 unrotated <=29d (`2027-01-03`) claims**).
  Turn 71 (`L7-01`) added `R-0083`–`R-0085` (rotating `R-0061`, `R-0067`,
  `R-0075`) and `R-0086` (`GhostCode` Intune enrollment survival + Dec 2026
  ROADtools watchlist); next 30-day cohort expires `2027-01-04` (`R-0076`,
  `R-0077`, `R-0079`, `R-0080`, `R-0082`, `R-0085`, `R-0086`).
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
- `archive/MAINTENANCE-lap-6-turn64-69-drift-roll.md` — Lap 6 wrap (`L6-01`..`L6-06`)
  and rolled DRIFT logs (turns 64–69).
