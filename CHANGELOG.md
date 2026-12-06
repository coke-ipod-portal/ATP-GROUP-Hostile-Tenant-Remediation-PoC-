# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project does not yet follow semantic versioning; the PoC version is pinned in
`validation/records.json` and the governing contract version in
`agent/CONTRACT.sha256`.

## [Unreleased]

### Research-only (turn 85 — CI cause isolated, memory compacted)
- Hosted CI on `arena/803ced05-…` (run `47664775506`) was observed **FAILURE** while local runs were GREEN. Cause reproduced in a detached-HEAD clone: `actions/checkout` with `ref: …head.sha || github.sha` leaves no current branch, `tools/sitrep.py` reports `UNKNOWN` and `tools/state.py` reports `''`, failing `test_sitrep_json_agrees_with_state_snapshot` and cascading into V-095/V-109 (51/2/2 RED). Not fixed this turn; queued as `L8-07` with its guard, because an unguarded HIGH playbook entry would itself be advisory debt.
- Compacted memory to respect the §5 cap: rolled Lap 8 DRIFT turns 74–76 and 80–84 into `archive/MAINTENANCE-lap-8-turn74-76-drift-roll.md` and `archive/MAINTENANCE-lap-8-turn80-84-drift-roll.md` (`MAINTENANCE.md` 236 → 243 lines including the new CI block). No source, guard, or PoC change.

### Research-only (turn 85 — HANDOFF head/branch resync)
- Repaired the red validator by syncing `HANDOFF.md` to live session state: `head:` `140deeb` → `cb8dd0f` and `branches:` `arena/430e3eba-…` → `arena/803ced05-…`, with the open-blocker line now stating that the current branch has no remote/PR yet. No source, test, records, or PoC change. Linux validator: 53 pass, 0 fail, 2 NOT RUN; 819 tests. No Windows, VM, hardware, firmware, reboot, or WinRE behavior was run; all 52 review findings remain open.

### Research-only (turn 84 — PR #4 opened)
- Published the S5 Audit plan-only guard and Review-52 acceptance tracker. All 52 findings remain open; #1/#34 snapshots, #4, and #42 are still outstanding. Linux validator: 53 pass, 0 fail, 2 NOT RUN; 819 tests. GitHub reported checks in progress when queried; Windows and lab evidence remain NOT RUN.

### Research-only (turn 83 — validation recheck)
- GitHub connector lookup returned unsupported, so source/test implementation remained blocked by §3.1. The canonical Linux validator exited 0: 53 pass, 0 fail, 2 NOT RUN; 819 tests. Windows, VM, hardware, firmware, reboot, and WinRE behavior remain unverified; all Review-52 findings remain open.

### Research-only (turn 81 — Review-52 priority triage)
- Static inspection recorded for #1/#4/#42 in `docs/REVIEW-52-REMEDIATION-PLAN.md`: the current worktree has an Audit plan-only latch and writer-order guard but lacks before/after NRPT/DNS-policy snapshots; S1 push-task lookup uses a non-recursive root and compares a task name with an enrollment GUID; no `LibraryOnly` path is present. All three remain open pending guards/implementation and Windows validation. GitHub connector lookup was unsupported, so no source/test edits were made.

### Documentation (turn 80 — Review-52 acceptance plan)
- Added `docs/REVIEW-52-REMEDIATION-PLAN.md` with all 52 supplied findings as open acceptance targets and proposed guards/oracles. Claims remain unverified; no source or test fixes are claimed. The GitHub connector was unsupported, so contract §3.1 limited the turn to research/planning.

### Changed & Hardened (turn 77 — S5 Audit fail-closed boundary)
- **Audit no longer reaches the S5 NRPT writer.** The invocation latches Audit,
  `-WhatIf`, and `-PlanOnly` into the plan-only gate before any phase dispatch;
  S5 emits its plan and returns before `Add-DnsClientNrptRule`. Added
  `tests/test_audit_safety.py` with two source guards and a Windows-only child
  process test that mocks the NRPT read/write cmdlets for default Audit and
  explicit `-Phase S5` Audit. Linux: 819 tests OK, one Windows test skipped;
  Windows PowerShell execution remains NOT RUN.

### Changed & Verified (turn 76 — Lap 8 `L8-02` Jan-04 R-Cycle Cohort Rotation & Watchlist per §4.3 / §7.4)
- **Jan-04 30-day cohort rotation & Lap 8 §7.4 watchlist (`agent/RESEARCH.jsonl`, `docs/COMPANION-ACTIONS.md`).**
  Rotated all seven `2027-01-04` expiring claims past `2027-01-04` (`expires_on`
  `2027-01-05`) within the `5/5` search/fetch cap: `R-0087` (`R-0076`),
  `R-0088` (`R-0077`), `R-0089` (`R-0079`), `R-0090` (`R-0080`), `R-0091`
  (`R-0082`), `R-0092` (`R-0085`), and `R-0093` (`R-0086`). Executed Lap 8
  §7.4 watchlist checks across firmware/UEFI (`CVE-2026-97631` `mu_basecore`,
  `edk2-stable202611`, HPE `HPESBHF05190`, Supermicro, NOT in CISA KEV) and
  Windows servicing / Secure Boot (`KB5132953`, `UEFICA2023Status`, Events
  `1801`/`1808`, Intune/GPO non-mixing warning), plus Microsoft Learn Intune
  endpoints (`ID 163`, `AzureFrontDoor.MicrosoftSecurity`) and `GhostCode`/
  ROADtools campaign currency; documented findings in `docs/COMPANION-ACTIONS.md` §16.
- **Executable currency & transitive supersession guard (`tests/test_research_currency.py::Lap8RCycleCurrencyTest`, `PB-0153`, `G-127`).**
  Fixed transitive supersession resolution in `unrotated_expiring_claims` and
  added 5 `Lap8RCycleCurrencyTest` checks (`+5 -> 816` tests OK, `5/5` mutation
  kills); merged `agent/deltas/20261205T090000.json` (`PB-0153`, `153` entries),
  registered `G-127` (`128` PASSING guards), and regenerated `validation/records.json`.

### Changed & Hardened (turn 75 — Lap 8 `L8-01` Turn-75 §6.10 `PB-0144` Calibration per §6.10 / §8 S8)
- **CI runner-blocker gate & workflow calibration (`tools/sitrep.py`, `.github/workflows/ci.yml`).**
  Falsifiability calibration of `PB-0144` uncovered and fixed two real defects:
  (1) `.github/workflows/ci.yml` previously ran `python3 tools/validate.py | tee ...`
  under `set -euo pipefail`, which terminated the step before `rc=${PIPESTATUS[0]}`
  and `echo "validate"` executed, causing real `RED` validator failures to be
  misreported as `RUNNER BLOCKER (steps_run=2 < 3)`; wrapped the pipe with
  `set +e`/`set -e` so `"validate"` is recorded before exiting with `$rc`.
  (2) `tools/sitrep.py::evaluate_ci_gate` previously accepted outputs carrying
  `[ FAIL  ]` / `VERDICT: RED` alongside a trailing `VERDICT: GREEN`, duplicate
  `RESULT:` lines, or `passed + failed + not_run != total` arithmetic mismatches.
- **Executable calibration guard (`tests/test_state.py::Pb0144CalibrationTest`, `PB-0152`, `G-126`).**
  Added 5 falsification and regression tests (`+5 -> 811` tests OK, `5/5`
  mutation kills); merged `agent/deltas/20261205T080000.json` (bumping `PB-0144`
  `helpful`, adding `PB-0152`, `152` entries), registered `G-126` (`127`
  PASSING guards), and regenerated `validation/records.json`.

### Changed (turn 74 — S9 Lap 7 Wrap & Lap 8 Rollover per §5 / §8 S9)
- **Lap 7 wrap, `README.md` parity sync, and Lap 8 rollover (`README.md`, `archive/MAINTENANCE-lap-7-turn70-73-drift-roll.md`, `MAINTENANCE.md`, `HANDOFF.md`).**
  Synchronized `README.md` with Lap 7 deliverables (`GhostCode` Intune
  persistence `R-0086`, `KB5016061` Event `1032` `R-0083`, `AADSTS530036`
  cloud protocol tracking `R-0084`, `MC1509780` `discovery.svc` fallback,
  `BR-009` `NotificationInfra.log` concrete-host verification & full 7-rule
  `AntiTenant-BR-*` T10 rollback). Archived Lap 7 outcomes (`L7-01`–`L7-04`) and
  rolled DRIFT turns 70–73 into `archive/MAINTENANCE-lap-7-turn70-73-drift-roll.md`;
  seeded Lap 8 (`L8-01`..`L8-04`, starting with Turn-75 §6.10 calibration).
- **Executable S9 parity guard (`tests/test_state.py::Lap7WrapParityTest`, `PB-0151`, `G-125`).**
  Rolled `Lap6WrapParityTest` Lap-7 checks to the Lap-7 archive and added 6
  Lap-7 wrap parity tests (`+6 -> 806` tests OK, `6/6` mutation kills); merged
  `agent/deltas/20261205T070000.json` (`PB-0151`, `151` entries), registered
  `G-125` (`126` PASSING guards), and regenerated `validation/records.json`.

### Changed & Hardened (turn 73 — Lap 7 `L7-03` Pre-`2027-01-15` `MC1509780` & `BR-009` Readiness Audit per §4.3 / §8 S5 / §11.4)
- **Lab runbook & companion-actions alignment (`docs/RUNBOOK-LAB.md`, `docs/COMPANION-ACTIONS.md`).**
  Updated `docs/RUNBOOK-LAB.md` T3, T6, T7, T8, and T10 from the stale two-rule
  (`BR-001`, `BR-004`) baseline to all seven emittable rules (`BR-001`,
  `BR-004`–`BR-009`), closing the T10 rollback omission that left
  `AntiTenant-BR-005`–`AntiTenant-BR-009` behind; documented `MC1509780`
  (`2027-01-15`) manual `discovery.svc` fallback (`BR-005`/`BR-006`/`BR-007`),
  `NotificationInfra.log` concrete-host verification for `BR-009`, and Teams /
  Remote Help collateral. Updated `docs/COMPANION-ACTIONS.md` §13 (clearing
  stale `"queued"` wording for `BR-009`) and added §15 readiness summary.
- **Executable parity guard (`tests/test_block_rules.py::Mc1509780AndBr009RunbookParityTest`, `PB-0150`, `G-124`).**
  Added 5 parity tests (`+5 -> 800` total, `5/5` mutation kills), merged
  `agent/deltas/20261205T060000.json` (`PB-0150`, `150` entries), registered
  `G-124` (`125` PASSING guards), and regenerated `validation/records.json`.

### Changed & Hardened (turn 72 — Lap 7 `L7-02` Lap 3–4 `STABLE` Compaction & Pending-Guard Resolution per §5 / §6.5 / §6.10)
- **Lap 3–4 `STABLE` playbook compaction & `PB-0006` pending-guard resolution (`agent/deltas/20261205T050000.json`, `agent/PLAYBOOK.jsonl`).**
  Evaluated all Lap 3–5 guarded playbook entries for §6.5 compaction: stabilized
  10 replay-clean `>=3`-lap guarded entries (`PB-0120`, `PB-0122`, `PB-0124`–`PB-0131`)
  carrying `PASSING` guards in `agent/GUARDS.json`, and superseded stale `PB-0006`
  (`pending:GUARD-0016`) with `G-016`-linked `PB-0149` (eliminating all `pending:`
  guards on `ACTIVE` entries). Reduced `ACTIVE` footprint from `51,194 B` (`35`
  entries) to `35,371 B` (`25 ACTIVE`, `122 STABLE`, `2 SUPERSEDED`; `149` total,
  `0` deletions) and pinned Turn-75 §6.10 calibration readiness (`PB-0144`–`PB-0146`)
  in `tests/test_playbook.py::Lap4CompactionAndPendingGuardAuditTest` (`+5 -> 795`
  tests OK, `5/5` mutation; `G-123` `124` guards).

### Added (turn 71 — Lap 7 `L7-01` Complete Jan-03 Cohort Rotation & GhostCode Intune-Persistence Watchlist per §7.4)
- **Zero unrotated `2027-01-03` research claims (`agent/RESEARCH.jsonl`, `R-0083`–`R-0085`).**
  Re-verified and rotated the remaining three `2027-01-03` claims to `L2` within
  the 5-call research budget: `R-0083` (supersedes `R-0061`, `KB5016061` Event
  `1032` BitLocker recovery block), `R-0084` (supersedes `R-0067`, Entra
  Authentication Flows `AADSTS530036` / `Original transfer method` / Sep 2024
  DRS enforcement), and `R-0085` (supersedes `R-0075`, `KB5132953` `2026-10-19`
  PCA 2011 expiration & WDAC pinning + `CVE-2026-97631` `edk2-stable202611` NOT
  in CISA KEV `2026.11.30`, no exploitation on record as of `2026-12-02`).
- **Lap 7 §7.4 watchlist & Intune-persistence documentation (`R-0086`,
  `docs/COMPANION-ACTIONS.md` §14).** Recorded `L2` claim `R-0086` capturing
  eSentire `GhostCode` analysis (9 API calls in 78s registering 3 devices and
  enrolling into Intune, where **Intune enrollment survived token revocation**
  until explicit device deletion) plus corroborated December 2026 ROADtools
  campaign infrastructure (`5` rotating datacenter IPs, `1,186` failed / `197`
  successful sign-ins across `361` accounts / `337` orgs, Defender XDR alert
  `"Suspicious Entra device join or registration"`).
- **Executable currency & watchlist guard (`tests/test_research_currency.py::Lap7RCycleCurrencyTest`,
  `agent/deltas/20261205T040000.json`, `agent/GUARDS.json`).** Tightened
  `test_remaining_unrotated_jan_03_cohort_reduced_to_three` to assert `0`
  remaining unrotated claims and added `Lap7RCycleCurrencyTest` (+5 tests ->
  790 tests OK, 5/5 mutation kill rate); merged `PB-0148` idempotently and
  registered `G-122` `PASSING` (`123` total guards).

### Added (turn 70 — S9 Lap 6 wrap, `README.md` sync, Turn-70 §6.10 `PB-0132` calibration & Lap 7 rollover)
- **Lap 6 archive & DRIFT rollover (`archive/MAINTENANCE-lap-6-turn64-69-drift-roll.md`,
  `MAINTENANCE.md`, `HANDOFF.md`).** Archived Lap 6 (`L6-01`–`L6-06`, turns
  64–69) and rolled turns 64–69 DRIFT to keep `MAINTENANCE.md` compact (~170/250
  lines); seeded Lap 7 (`L7-01` Jan-03 `R-0061`/`R-0067`/`R-0075` pre-expiry
  rotation & §7.4 watchlist, `L7-02` Turn-75 calibration & Lap 4/5 `STABLE`
  compaction, `L7-03` pre-`2027-01-15` `MC1509780`/`BR-009` readiness audit,
  `L7-04` human-only physical hardware lab & `Q-4`); advanced cursor to
  `S9 / Lap 7`.
- **Documentation parity (`README.md`).** Synced S5 (`7 emittable` L2-backed
  NRPT rules `BR-001`, `BR-004`–`BR-009` incl.
  `*.trouter.communications.svc.cloud.microsoft` with Teams/Remote Help
  collateral disclosure), S7 (`Test-JournalInstallationBinding` 4-axis binding &
  `§8 S7 EXIT READY`), S8 (`STABLE` compaction, `tools/sitrep.py`,
  `.github/workflows/ci.yml`), and Lap 6 containment/identity-eviction notes
  (`MC1509780` `R-0081`, corroborated `468`-device ROADtools/GraphSpy `R-0080`).
- **Turn-70 §6.10 `PB-0132` calibration & Lap 6 wrap guard (`tests/test_state.py::Lap6WrapParityTest`,
  `agent/deltas/20261205T030000.json`, `agent/GUARDS.json`).** Added 6 tests
  (-> 785 tests OK, 6/6 mutation kill rate) proving `PB-0132` catches stale
  phase stub claims, migrating `Lap5WrapParityTest` Lap 6 plan checks to the
  Lap 6 archive, and enforcing dynamic `README.md` emittable-rule-count, S7/S8
  tooling, archive, `HANDOFF.md`, `MAINTENANCE.md` (`<= 250` lines), and zero
  advisory-debt / `<= 64 KB` active-playbook invariants (`PB-0147`, `G-121`).

### Added (turn 69 — Lap 6 `L6-06` S5 / `BR-009` Intune Trouter Push Containment per §8 S5 & G-012)
- **Intune push-notification NRPT block (`data/block-rules.json`, `BR-009`).**
  Verified Microsoft Learn Intune Endpoints (Endpoint Set ID 181, TCP 443)
  and Nov 17, 2026 What's New (`R-0082`) and added emittable L2 NRPT wildcard
  rule `BR-009` (`*.trouter.communications.svc.cloud.microsoft`) to block
  immediate push triggers for Intune Device actions, Win32 apps, PowerShell
  scripts, Remediations, and Remote Help, bringing S5 to **7 emittable rules**
  (`BR-001`, `BR-004`–`BR-009`) plus 2 withdrawn negative-memory rules
  (`BR-002`, `BR-003`).
- **Explicit collateral disclosure & lab runbook sync (`docs/RUNBOOK-LAB.md`).**
  Documented `BR-009` wildcard blast radius (`breaks_if_wrong`: Microsoft Teams
  real-time notification/calling signaling and Remote Help Trouter signaling
  across all tenants), verified `allowed` collateral assertions for Windows
  Update, Defender definitions, WNS OS notifications (`*.notify.windows.com`),
  and CRL/AIA, plus idempotent rollback (`Remove-DnsClientNrptRule -Name
  'AntiTenant-BR-009'`).
- **Tests & substrate (`tests/test_block_rules.py::Br009TrouterPushRuleTest`,
  `agent/deltas/20261205T020000.json`, `agent/GUARDS.json`).** Added 5 tests
  (-> **779 tests OK**, **5/5 mutation kill rate** on `Br009TrouterPushRuleTest`)
  registered as `G-120` / `PB-0146` (121 guards all PASSING; 146 playbook
  entries, idempotent); logged turn 69 in `agent/TURNLOG.jsonl` (`drift: 0`);
  updated `MAINTENANCE.md`, `HANDOFF.md` (`head: b643ade`), and mechanically
  regenerated `validation/records.json`.

### Added (turn 68 — Lap 6 `L6-04` R-Cycle Cohort Rotation, `MC1509780` & S5 Currency per §7.3–§7.4)
- **Lap 6 R-Cycle research rotation & corroboration (`agent/RESEARCH.jsonl`,
  `R-0076`–`R-0082`).** Rotated 5 of 8 entries in the `2027-01-03` cohort:
  `R-0076`/`R-0077` (`CVE-2026-97631` `edk2-stable202611` + HPE/Supermicro/RHEL
  OEM lag, superseding `R-0043`/`R-0047`), `R-0078`/`R-0079` (Secure Boot 2023
  CA names & `TPM-WMI` `1808`/`1801`/`1795`/`1803` + `0x5944`, superseding
  `R-0048`/`R-0060`), and `R-0080` (independently corroborating the November
  2026 `468`-device / `326`-identity / `305`-org ROADtools/GraphSpy campaign and
  `AADSTS50199` / `python-requests/2.32.5` & `2.34.2` IOCs, superseding
  `R-0071`). Remaining `2027-01-03` entries (`R-0061`, `R-0067`, `R-0075`) stay
  `VALID` and queued for pre-expiry rotation (5/5 search budget spent).
- **§7.4 Watchlist checks: `MC1509780` & S5 denylist (`R-0081`, `R-0082`,
  `docs/COMPANION-ACTIONS.md` §13).** Documented `MC1509780` (`2027-01-15`
  retirement of `EnterpriseEnrollment` DNS CNAME auto-discovery for Windows
  MDM-only enrollment while `discovery.svc` manual MDM enrollment and Entra/hybrid
  join continue) and confirmed `BR-001`/`BR-004`–`BR-008` currency alongside
  `AzureFrontDoor.MicrosoftSecurity`, while identifying Intune's Nov 17, 2026
  push endpoint **`*.trouter.communications.svc.cloud.microsoft`** as a
  queued candidate S5 `BR-009` containment namespace rule.
- **Tests & substrate (`tests/test_research_currency.py::Lap6RCycleCurrencyTest`,
  `agent/deltas/20261205T010000.json`, `agent/GUARDS.json`).** Added 6 tests
  (-> **774 tests OK**, **5/5 mutation kill rate** on `Lap6RCycleCurrencyTest`)
  registered as `G-119` / `PB-0145` (120 guards all PASSING; 145 playbook
  entries, idempotent); logged turn 68 in `agent/TURNLOG.jsonl` (`drift: 0`);
  updated `MAINTENANCE.md`, `HANDOFF.md` (`head: 8c77ef0`), and mechanically
  regenerated `validation/records.json`.

### Added (turn 67 — Lap 6 `L6-03` S8 / Linux CI Workflow & Machine-Derived SITREP per §8 S8 & §13.0)
- **Machine-derived 6-line SITREP (`tools/sitrep.py`).** Added `tools/sitrep.py`
  deriving all six §13.1 SITREP lines (`mode`/`repo`/`branch`/`head`,
  `cursor`/`contract`/`last verified`/`open P1/P2`, `memory`/`guards`/`debt`/
  `drift`, `research`/`watchlist`/`searches`/`budget`, `plan`, `unverified`) from
  live repository state and git commands, degrading absent files/commands to
  `UNKNOWN` rather than carrying remembered values (§13.0), plus `--json` and
  `--ci-gate` zero-step/zero-check runner-blocker evaluation.
- **Linux CI workflow with zero-step detection (`.github/workflows/ci.yml`).**
  Added GitHub Actions workflow on `ubuntu-latest` (`fetch-depth: 0` and PR
  head checkout so `V-108` ancestor checks see branch history) running
  `python3 tools/state.py`, `python3 tools/sitrep.py`, and
  `python3 tools/validate.py`, gated by `if: always()` `--ci-gate --min-steps 3`
  so zero-step or zero-check runner executions fail loudly as `RUNNER BLOCKER`
  instead of passing (§8 S8).
- **Tests & substrate (`tests/test_state.py::SitrepAndLinuxCiTest`,
  `agent/deltas/20261205T000000.json`, `agent/GUARDS.json`).** Added 7 tests
  (-> **768 tests OK**, **6/6 mutation kill rate** on `tools/sitrep.py` and
  `.github/workflows/ci.yml`) registered as `G-118` / `PB-0144` (119 guards
  all PASSING; 144 playbook entries, idempotent); fixed `HANDOFF.md` `head` to
  live `c127a2e` resolving `V-108`; logged turn 67 in `agent/TURNLOG.jsonl`
  (`drift: 0`); updated `MAINTENANCE.md` and mechanically regenerated
  `validation/records.json`.

### Added (turn 66 — Lap 6 `L6-02` S8 / Playbook `STABLE` Lifecycle Compaction per §6.5 & §5.3)
- **§6.5 `STABLE` lifecycle ops (`tools/playbook.py`, `tools/validate.py`).**
  Added fail-closed `STABILIZE` (supporting single `pid` or batch `pids`,
  refusing missing `reason`, non-`ACTIVE` entries, and empty/`pending:` guards),
  `REACTIVATE` (`STABLE -> ACTIVE` on guard regression), and canonical
  `active_bytes(entries)` to `tools/playbook.py`. Extended `V-110` in
  `tools/validate.py` to include the §6.5 lifecycle statuses `STABLE` and
  `REJECTED` (aligning `V-110` with `V-075` and `tools/state.py::retrieve`).
- **Compaction delta & §5 64 KB `ACTIVE` cap enforcement
  (`agent/deltas/20261204Tao0000.json`, `tests/test_playbook.py`).** Merged
  deterministic delta `20261204Tao0000.json` (4,116 bytes <= 8 KB cap;
  idempotent on replay from empty) stabilizing 112 guarded Lap 1–3 entries to
  `STABLE` and adding `PB-0143`, reducing the live `ACTIVE` footprint by 80.3%
  from 141 entries / 219.8 KB down to **30 `ACTIVE` entries / 43.4 KB** (well
  under the §5 64 KB cap) with **0 entries deleted** and all 118 guards active.
  Added `StableCompactionTest` (+10 tests -> **761 tests OK**, **8/8 mutation
  kill rate**) registered as `G-117` in `agent/GUARDS.json`; logged turn 66 in
  `agent/TURNLOG.jsonl` (`drift: 0`); updated `MAINTENANCE.md`, `HANDOFF.md`,
  and mechanically regenerated `validation/records.json`.

### Added (turn 65 — Lap 6 `L6-01` S7 / §8 S7 EXIT READY & Turn-65 §6.10 Calibration: installation binding & multi-store rollback symmetry)
- **Fail-closed 4-axis installation binding (`Invoke-AdversarialTenantIR.ps1`,
  `tools/journal.py`).** Added `Test-JournalInstallationBinding` (single return
  shape, fail-closed on missing header or mismatched `machine`, `tool`,
  `tool_version`, or `tenant_id`) and wired it into `Rollback`/`Resume` mode
  immediately after `Test-JournalChain` and before `Invoke-JournalReverse`,
  failing closed with `REFUSED` + `exit 4` against foreign journals. Added
  mirror functions `verify_installation_binding` and `reverse_journal_bound` in
  `tools/journal.py` verifying chain integrity and installation binding before
  reversing any fixture mutation.
- **§8 S7 EXIT test harness (`tests/test_s7_rollback.py`).** Added 16 tests
  (-> 751 tests OK, 8/8 mutation kill rate) covering foreign-machine,
  foreign-tenant, missing-`-ConfirmTenantId`, foreign-tool/build, broken-chain,
  and missing-header fail-closed refusal (zero fixture mutation), multi-store
  (`registry` + `file` + `NRPT` + `watch-task`) newest-first byte-identical
  rollback symmetry including repeated writes to the same target, mixed
  reversible/irreversible/secret-hash-only refusal by name, `-WhatIf`
  reversible vs irreversible separation, and contiguous PoC fail-closed branch
  pinning.
- **Turn-65 §6.10 calibration & substrate.** Verified `PB-0024` falsifiability
  by mutating `prior_value` out of the PoC and confirming `tests.test_rollback`
  catches the violation (`BUMP helpful` on `PB-0024`). Merged delta
  `agent/deltas/20261204Tan0000.json` (`PB-0142` + `PB-0024` helpful bump ->
  142 entries, idempotent); registered `G-116` (117 guards all PASSING); logged
  turn 65 in `agent/TURNLOG.jsonl` (67 entries, `drift: 0`); updated
  `MAINTENANCE.md`, `HANDOFF.md`, and mechanically regenerated
  `validation/records.json`.

### Added (turn 64 — S9 Lap 5 wrap & Lap 6 rollover: archive, `README.md` `KB5132953` sync, Lap 6 backlog & `G-115` parity guard)
- **Lap 5 archive & DRIFT rollover (`archive/MAINTENANCE-lap-5.md`,
  `archive/MAINTENANCE-lap-5-turn59-63-drift-roll.md`, `MAINTENANCE.md`,
  `HANDOFF.md`).** Archived Lap 5 (`L5-01`–`L5-04`, turns 59–63) and rolled
  turns 59–63 DRIFT to keep `MAINTENANCE.md` compact (183/250 lines); seeded
  Lap 6 backlog (`L6-01` S7 EXIT & store-rollback symmetry, `L6-02` S8 playbook
  `STABLE` compaction & Turn-65 §6.10 calibration, `L6-03` Linux CI &
  machine-derived SITREP, `L6-04` Lap 6 R-Cycle 30-day cohort rotation, `L6-05`
  human-only lab attestation & `Q-4`); advanced cursor to `S7 / Lap 6`.
- **Documentation parity (`README.md`).** Synced S10 Secure Boot prose with
  Microsoft `KB5132953` (`R-0075`): post-2026-10-19 PCA 2011 expiration freezes
  2011 Windows Boot Manager binaries with no future security patches and creates
  a custom-WDAC PCA 2011 pinning hazard (`docs/COMPANION-ACTIONS.md` §12).
- **Executable S9 wrap guard (`tests/test_state.py::Lap5WrapParityTest`).**
  Added 6 tests (-> 735 tests OK, 6/6 mutation kill rate) pinning archive file
  existence, zero unguarded `ACTIVE` playbook entries, 0-stub / `lab_attestation
  = null` parity between `MAINTENANCE.md` and `validation/records.json`,
  `README.md` `KB5132953` + S5/S6 `EXIT READY` parity, and Lap 6 seeding in
  `MAINTENANCE.md` / `HANDOFF.md`.
- **Substrate & ledgers.** Merged delta `agent/deltas/20261204Tam0000.json`
  (`PB-0141` -> 141 playbook entries, idempotent); registered `G-115` (116
  guards all PASSING); appended turn 64 to `agent/TURNLOG.jsonl` (66 entries,
  `drift: 0`); mechanically regenerated `validation/records.json`.

### Added (turn 63 — Lap 5 `L5-04` R-Cycle & Expiry Rotation: proactive `R-0007`/`R-0037` rotation & §7.4 `KB5132953` / `CVE-2026-97631` watchlist)
- **Lap 5 R-Cycle L2 research claims (`agent/RESEARCH.jsonl`).** Within the §7.2
  5-call web budget, proactively superseded imminent-expiry claims (`2026-12-18`)
  while preserving append-only ledger history: `R-0073` (`L2`, supersedes
  `R-0007`, expires `2027-03-04` — re-verified `microsoft.com/devicelogin` path
  vs `login.microsoftonline.com` token endpoint and Microsoft Entra unilateral
  Conditional Access Device Code Flow block, confirming `BR-003` stays
  `WITHDRAWN`) and `R-0074` (`L2`, supersedes `R-0037`, expires `2027-03-04` —
  re-verified 3-value `UEFICA2023Status` enum, read-only `WindowsUEFICA2023Capable`
  and `AvailableUpdatesPolicy`, and `AvailableUpdates = 0x5944` step bitmask &
  event IDs). Added `R-0075` (`L2`, expires `2027-01-03`) for the §7.4 watchlist
  rotation (checked: Windows servicing/Secure Boot trust-chain & firmware/UEFI
  advisories; skipped: Entra/Intune & S5 denylist already verified turns 58–61):
  records Microsoft `KB5132953` (2026-10-22) post-2026-10-19 PCA 2011 expiration
  (frozen 2011 Windows Boot Manager binaries with no future security patches,
  cessation of PCA 2011 signing, and WDAC/App Control PCA 2011 pinning hazard)
  plus `CVE-2026-97631` Dec 2026 status (`edk2-stable202611` 2026-11-23,
  Project Mu backports, HPE/Supermicro/RHEL shipping, NOT in CISA KEV 2026.11.30,
  confirming local `PatchState = UNKNOWN`).
- **Companion guidance (`docs/COMPANION-ACTIONS.md`).** Added §12 documenting
  post-October-2026 `KB5132953` PCA 2011 expiration, frozen 2011 bootloaders,
  WDAC PCA 2011 pinning audit guidance, and `R-0073`/`R-0074`/`R-0075` citations.
- **Executable currency guards (`tests/test_research_currency.py`).** Added
  `unrotated_expiring_claims` helper and `Lap5RCycleCurrencyTest` (+8 tests ->
  729 OK, 6/6 mutation kill rate) pinning zero unrotated imminent <=14d claims,
  `R-0073`/`R-0074`/`R-0075` L2 provenance & <=25w quotes, and
  `docs/COMPANION-ACTIONS.md` §12 parity.
- **Substrate & ledgers.** Merged delta `agent/deltas/20261204Tal0000.json`
  (`PB-0139`, `PB-0140` -> 140 playbook entries, idempotent); registered
  `G-113`, `G-114` (115 guards all PASSING); logged turn 63 in
  `agent/TURNLOG.jsonl` (65 entries, `drift: 0`); updated `MAINTENANCE.md`,
  `HANDOFF.md`, and mechanically regenerated `validation/records.json`.

### Added (turn 62 — Lap 5 `L5-03` S6-02 / §8 S6 EXIT READY: hash-chained baseline diff, watch symmetry & recurrence fixture harness)
- **S6 hash-chained baseline diff, full recurrence channels & watch-task symmetry
  (`Invoke-AdversarialTenantIR.ps1`, `README.md`).** Expanded
  `Compare-PostRebootEvidence` with `BaselineChainValid` (fail-closed
  `BASELINE-CHAIN-INVALID` when prior S7 journal fails hash-chain check) plus
  re-provisioned MDM certs, re-applied policy providers, NGC/WHfB key
  re-creation, post-reboot PRT issuance, and device-code auth success vs
  blocked channels; added `Get-S6BaselineFromJournal` (verifies `Test-JournalChain`
  before trusting baseline timestamps/counts) and `Test-WatchTaskSymmetry`
  (proves bounded `1..168h`, `-WhatIf` + confirmation, non-irreversible, and
  single-command `Unregister-ScheduledTask` without `;` chaining); wired both
  into `'S6' {` with `REFUSED` status on `BASELINE-CHAIN-INVALID`; updated
  `README.md` S6 row to `§8 S6 EXIT READY (L0 on Linux)` (`G-106`).
- **Disposable fixture harness & guards (`tests/test_s6_watch.py`,
  `agent/deltas/20261204Tak0000.json`, `agent/GUARDS.json`).** Added
  `S6ExitFixtureHarnessTest` (+14 tests -> **721** total, **8/8 mutation kill
  rate**) exercising real `tools/journal.py` `Fixture`/`Journal` rounds for
  byte-identical watch install/remove symmetry, `-WhatIf` non-mutation, valid
  vs tampered baseline journal hash chains, all S6 recurrence channels, and
  runtime-generated JWT redaction (`G-005`); merged `PB-0137`–`PB-0138` (138
  entries) and registered `G-111`–`G-112` (113 guards PASSING).

### Added (turn 61 — Lap 5 `L5-02` S6-01 read-only post-reboot evidence, rogue-device matcher & bounded watch plan)
- **Research claims (`agent/RESEARCH.jsonl`, `R-0071`–`R-0072`).** Added two
  `L2` claims: `R-0071` (corroborated Huntress Dec 3 2026 + Palo Alto Unit 42
  May 22 2026 rogue Entra ID device registration fingerprints: ROADtools
  default build `10.0.19041.928` with no hardware IDs, `GraphSpy-Device`,
  `^Device-`, `python-requests`, plus volatile campaign names kept out of
  hardcoded constants) and `R-0072` (Microsoft Learn MDM Diagnostics Event IDs
  `75`/`76` under `Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin`
  and `ScheduledTasks` single-command `Unregister-ScheduledTask` removal
  symmetry).
- **Read-only S6 post-reboot evidence & bounded watch plan
  (`Invoke-AdversarialTenantIR.ps1`, `README.md`, `tests/test_s6_watch.py`).**
  Flipped `S6` in `$script:PhaseRegistry` to `Implemented = $true` and
  `Mutating = $false` (**0 stub phases remaining** across `S1..S10`), synced
  `README.md` S5/S6 rows (`G-106`), added `Compare-PostRebootEvidence` (5
  states requiring `Win32_OperatingSystem.LastBootUpTime > BaselineUtc` for
  `STABLE-POST-REBOOT`), `Test-RogueDeviceFingerprint` (L2 structural/tool
  patterns + `-ExtraPatterns` for volatile campaign regexes),
  `Get-WatchTaskPlan` (opt-in bounded 72h plan with `-WhatIf` & single-command
  `Unregister-ScheduledTask` symmetry), and `Get-PostRebootWatchState` wired
  after `'S4' {` in `Invoke-Phase` with `post-reboot-watch-audit` journaling.
- **Guards & playbook (`tests/test_s6_watch.py`, `agent/deltas/20261204Taj0000.json`,
  `agent/GUARDS.json`).** Added `S6PostRebootWatchTest` (+15 tests -> **707**
  total, **8/8 mutation kill rate**), `PB-0135`–`PB-0136` (136 entries), and
  `G-109`–`G-110` (111 guards PASSING).

### Added (turn 60 — Lap 5 `L5-01` S5 encrypted-DNS DoH/DoT/DoQ bypass prevention, Entra DRS + `*.manage.microsoft.com` containment & turn-60 §6.10 calibration)
- **Research claims (`agent/RESEARCH.jsonl`, `R-0069`–`R-0070`).** Added two
  `L2` claims: `R-0069` (Windows DNS Client `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient!DoHPolicy`
  `Prohibit=1` / `Allow=2` / `Require=3` from Microsoft Learn `ADMX_DnsClient`
  CSP & Windows 11 policy settings, banning `Require encryption` which breaks
  non-DoH resolvers; DoT/DoQ on `TCP/UDP 853`, DoH on `TCP 443`) and `R-0070`
  (Microsoft Edge & Google Chrome mandatory `DnsOverHttpsMode = off` policy).
- **Intune wildcard pair & Entra DRS NRPT rules (`data/block-rules.json`,
  `docs/RUNBOOK-LAB.md`).** Added four `L2`-backed emittable NRPT rules
  (`BR-005` `*.manage.microsoft.com` closing the `PB-0033` second `R-0006`
  Intune wildcard gap alongside `BR-004`, plus `BR-006`
  `enterpriseregistration.windows.net`, `BR-007`
  `certauth.enterpriseregistration.windows.net`, and `BR-008`
  `device.login.microsoftonline.com` from `R-0068`), each with full collateral
  budgets (`allowed` + `blocked`) and single-command `Remove-DnsClientNrptRule`
  rollback; kept `BR-002`/`BR-003` `WITHDRAWN`; updated `docs/RUNBOOK-LAB.md`
  (`V-102` PASS).
- **Encrypted-DNS (DoH/DoT/DoQ) audit & reversible containment plan
  (`Invoke-AdversarialTenantIR.ps1`, `tests/test_emit.py`).** Added read-only
  `Resolve-EncryptedDnsPosture` / `Get-EncryptedDnsPosture` (5 states including
  `REQUIRE-ENCRYPTION-HAZARD`, `UNKNOWN`, `HARDENED`, `PARTIAL`, `BYPASS-OPEN`)
  and reversible `Get-EncryptedDnsContainmentPlan` (`EDNS-01`..`EDNS-05`: OS
  `DoHPolicy=1` Prohibit — never `3`/Require, Edge/Chrome `DnsOverHttpsMode=off`,
  outbound `TCP/UDP 853` blocks `AntiTenant-DoT-TCP853` / `AntiTenant-DoQ-UDP853`
  with `Remove-NetFirewallRule` rollback, plus Defender TLS-SNI & TCP 443
  residual-risk notes) wired into `'S5' {`; added
  `EncryptedDnsAndDrsContainmentTest` (+12 tests -> 692 total, 8/8 mutation)
  including Turn 60 `§6.10` anti-folklore calibration of `PB-0030` & `PB-0033`;
  merged `agent/deltas/20261204Tai0000.json` (`PB-0133`/`PB-0134`, `BUMP helpful`
  `PB-0030`/`PB-0033`, 134 playbook entries) and registered `G-107`/`G-108`
  (109/109 guards PASSING).

### Added (turn 59 — S9 Lap 4 wrap, `README.md` parity guard & Lap 5 rollover)
- **Documentation & surface-status sync (`README.md`, `MAINTENANCE.md`,
  `HANDOFF.md`, `archive/MAINTENANCE-lap-4.md`,
  `archive/MAINTENANCE-lap-4-turn54-58-drift-roll.md`).** Synchronized
  `README.md` with Lap 4 outcomes (`S10` EXIT MET `S10-01`/`S10-02`, `S4`
  `Implemented = $true` & §8 S4 EXIT MET BitLocker-first / TPM / DFCI / OEM WMI
  read-only audits, `S5` `R-0068` currency & Lap 5 queue, `S6` Lap 5 queue)
  while preserving verbatim Alex Eska attribution, GPLv3 legal notice, Linux
  sandbox caveat, zero-outbound-calls guarantee, and DFCI lock-out hazard.
  Archived Lap 4 outcomes and turns 54–58 DRIFT logs; compacted `MAINTENANCE.md`
  to ~163/250 lines and seeded Lap 5 (`L5-01`..`L5-05`: S5 DoH/DoT/DoQ + DRS
  containment, S6 read-only watch & post-reboot evidence, S6 EXIT, `R-0007`/
  `R-0037` pre-`2026-12-18` rotation & turn-60 calibration, human hardware lab).
- **Executable README parity guard (`tests/test_state.py`,
  `agent/deltas/20261204Tah0000.json`, `agent/GUARDS.json`).** Added
  `ReadmeSurfaceParityTest` (+5 tests -> 680 total, 5/5 mutation kill rate)
  pinning every PoC `$script:PhaseRegistry` entry to its `README.md` surface
  status row (failing if any `Implemented = $true` phase is described as a stub
  or any `Implemented = $false` phase claims `EXIT MET`) plus verbatim
  attribution, GPLv3, Linux caveat, zero-outbound, and DFCI hazard notices;
  merged `PB-0132` (plus `BUMP` `helpful` on `PB-0122`, 132 playbook entries)
  and registered `G-106` (107/107 guards PASSING).

### Added (turn 58 — Lap 4 R-Cycle `L4-04`: `R-0004` supersession, `AADSTS530036` L2, S5 denylist currency & guards)
- **Research rotation & primary-source verification (`agent/RESEARCH.jsonl`,
  `R-0066`–`R-0068`).** Rotated §7.4 watchlist across Entra/Intune management-plane
  abuse, DRS/device-code, and S5 denylist currency (skipping firmware/UEFI and
  Secure Boot servicing, checked turns 55–57):
  - **`R-0066` (`L2`, supersedes expired `R-0004`):** Verified
    `isMdmEnrollmentDuringRegistrationDisabled` on Microsoft Graph `/beta`
    `microsoft.graph.mobileDeviceManagementPolicy` (`PATCH /policies/mobileDeviceManagementPolicies/{id}`,
    `Policy.ReadWrite.MobilityManagement`, `Cloud Device Administrator`);
    confirmed benign-tenant-only control.
  - **`R-0067` (`L2`, promotes `AADSTS530036` from L1):** Verified Microsoft
    Entra ID Conditional Access authentication-flows protocol tracking:
    `AADSTS530036` is a cloud-side refresh-token invalidation error when an
    all-applications CA authentication-flows policy matches a protocol-tracked
    session (`Original transfer method` in sign-in logs), and applies to Device
    Registration Service (`01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9`) from Sept 2024.
  - **`R-0068` (`L2`, S5 denylist currency):** Re-verified Intune/Entra endpoints
    from Microsoft Learn (2026-08-21): confirmed legacy Office 365 Endpoint
    PowerShell scripts are inaccurate for Intune, confirmed `BR-001`
    (`login.microsoftonline.com`) and `BR-004` (`*.dm.microsoft.com`, plus
    `*.manage.microsoft.com`), and recorded Endpoint Set ID 59
    (`enterpriseregistration.windows.net`, `certauth.enterpriseregistration.windows.net`)
    and `device.login.microsoftonline.com` for future S5 DRS containment.
- **Companion-action boundary & executable currency guards (`docs/COMPANION-ACTIONS.md`,
  `tests/test_research_currency.py`, `agent/deltas/20261204Tag0000.json`,
  `agent/GUARDS.json`).** Documented `AADSTS530036` strictly as a cloud-side
  Conditional Access signal (never produced by local DNS/NRPT) and recorded the
  2026-12-04 endpoint re-verification; added `ResearchCurrencyAndSupersessionTest`
  (+9 tests -> 675 total, 5/5 mutation kill rate) pinning `VALID`/unexpired/`L2+`
  provenance on every emittable S5 block rule and supersession of all `EXPIRED`
  claims; merged `PB-0130`/`PB-0131` (131 playbook entries) and registered
  `G-104`/`G-105` (106/106 guards PASSING).

### Added (turn 57 — S4-02 TPM ownership/state + DFCI BIOS lock & vendor firmware interface audit, §8 S4 EXIT MET)
- **S4-02 TPM ownership & state read-only audit (`Invoke-AdversarialTenantIR.ps1`,
  R-0064).** Added sourced constants (`$script:TpmCimNamespace`, `$script:TpmCimClass`,
  `$script:TpmOwnerAuthRedactionLabel`), pure reducer `Resolve-TpmOwnershipState`
  (5 verdicts: `UNKNOWN`, `ABSENT`, `LOCKED-OUT`, `OWNED-AND-READY`,
  `PRESENT-NOT-READY`), and strictly read-only collector `Get-TpmOwnershipState`
  (`Get-Tpm` primary + `Root\CIMV2\Security\MicrosoftTpm` / `Win32_Tpm` CIM
  fallback). Immediately strips `OwnerAuth` to its integer length at collection
  (`«REDACTED:TpmOwnerAuth:<len>»`), refuses to claim `OWNED-AND-READY` on
  `Win32_Tpm`-only fallback (which omits `TpmReady` and `LockedOut`), and
  escalates `TpmClearHazard` for every non-`NOT-ENCRYPTED` BitLocker host verdict.
- **S4-02 BIOS auth / DFCI menu lock, OEM WMI interfaces & SMBIOS hardware IDs
  (`Invoke-AdversarialTenantIR.ps1`, R-0036, R-0065).** Added sourced OEM BIOS
  WMI table `$script:VendorBiosWmiInterfaces` (HP `root\hp\instrumentedBIOS`,
  Lenovo `root\wmi`, Dell `root\dcim\sysman\biosattributes` & `root\dcim\sysman`),
  pure reducer `Resolve-FirmwareInterfaceState`, and read-only collector
  `Get-FirmwareInterfaceState` reusing `Get-DfciState` (with `G-009` DFCI
  non-unlock guidance) and recording explicit `SmbiosAvailable = $false` +
  `ProbeErrors` degradation on both `Win32_BIOS` catch and empty-result paths
  (`S3 X-4` / `V-115` parity). Wired both audits into `'S4'` strictly after the
  BitLocker-first audit (`tpm-ownership-audit` and `firmware-interface-dfci-audit`
  read-only journal entries), completing **§8 S4 EXIT** (read-only, L0 on Linux).
- **Tests, playbook, and guards (`tests/test_s4_hardware_safety.py`,
  `agent/deltas/20261204Taf0000.json`, `agent/GUARDS.json`).** Added
  `S4HardwareSafetyAuditTest` (+15 tests -> 666 total, 8/8 mutation kill rate),
  merged `PB-0128`/`PB-0129` (129 playbook entries, 0 problems), and registered
  `G-102`/`G-103` (104/104 guards PASSING).

### Added (turn 56 — S4-01 BitLocker-first read-only protector inventory & safety audit)
- **S4-01 BitLocker-first read-only audit (`Invoke-AdversarialTenantIR.ps1`,
  R-0062, R-0063).** Implemented pure reducer `Resolve-BitLockerSafetyState` and
  read-only collector `Get-BitLockerSafetyState` (primary `Get-BitLockerVolume`,
  read-only CIM fallback `Root\CIMV2\Security\MicrosoftVolumeEncryption` /
  `Win32_EncryptableVolume` without ever invoking `GetKeyProtectorNumericalPassword`
  or `wmic`), registered `S4` as `Implemented = $true`, `Mutating = $false`,
  `Firmware = $true`, and wired `'S4'` into `Invoke-Phase` with a read-only
  `bitlocker-protector-audit` journal entry (`irreversible = $false`).
- **Redaction & three BitLocker safety traps closed (`§2.4`, `§17.2`, `G-005`).**
  Immediately reduces any plaintext 48-digit `RecoveryPassword` on `KeyProtector`
  objects to `«REDACTED:BitLockerRecoveryPassword:<len>»`; classifies encrypted
  `ProtectionStatus = Off` volumes (Suspended / Waiting for Activation clear key)
  as `ENCRYPTED-PROTECTION-OFF-OR-SUSPENDED` instead of `NOT-ENCRYPTED`; and
  distinguishes `TPM-BOUND-NO-RECOVERY-PROTECTOR` from `TPM-BOUND-ESCROW-UNVERIFIED`
  with an escalated firmware-change lockout warning and offline escrow checklist.
- **Tests, playbook, and guards (`tests/test_bitlocker_safety.py`,
  `agent/deltas/20261204Tae0000.json`, `agent/GUARDS.json`).** Added
  `BitLockerSafetyAuditTest` (+18 tests → 651 total, 8/8 mutation kill rate,
  including synthetic 48-digit negative redaction test), `PB-0126`/`PB-0127` (127
  playbook entries), and `G-100`/`G-101` (102 guards PASSING). All PoC runtime
  behavior remains `L0` / `NOT RUN` on Linux.

### Added (turn 55 — S10-02 Secure Boot event-log signal audit, BitLocker warning, §8 S10 EXIT)
- **S10-02 read-only Secure Boot event-log signal audit (`Invoke-AdversarialTenantIR.ps1`,
  R-0060, R-0061).** Added pure chronological reducer `Resolve-SecureBootEventSignals`
  and read-only `Get-WinEvent` collector `Get-SecureBootEventLogState` covering all
  seven Microsoft KB5016061 event IDs (`1808`, `1801`, `1795`, `1802`, `1803`, `1032`,
  `1797`) under `System` / `TPM-WMI` (explicitly NOT `Microsoft-Windows-TPM-WMI`).
  Earlier Level=Error `1801`/error events strictly older than the newest `1808` are
  classified as `HistoricalErrors`, while any post-`1808` blocker stays active;
  `NoMatchingEventsFound*` maps to `NO-EVENTS` while all other errors map to `UNKNOWN`
  (never `-ErrorAction SilentlyContinue`).
- **BitLocker interaction warning & S10 EXIT (`Invoke-AdversarialTenantIR.ps1`,
  `docs/s2-coverage.json`, `docs/S2-COVERAGE.md`).** Phase `'S10'` now renders
  event-log signals, prints the mandatory BitLocker recovery-key escrow warning
  (escalated on Event `1032`) and Windows Security green-checkmark caveat, and writes
  a read-only `secure-boot-event-log-audit` journal entry (`irreversible = $false`)
  with zero BitLocker or Secure Boot write paths. Added `S10-02` to
  `docs/s2-coverage.json` and regenerated `docs/S2-COVERAGE.md` (7 rows, V-112 PASS).
- **Tests, playbook, and guards (`tests/test_device_link.py`, `agent/deltas/20261204Tad0000.json`,
  `agent/GUARDS.json`).** Added `SecureBootEventSignalTest` (+16 tests → 633 total,
  8/8 mutation kill rate), `PB-0124` and `PB-0125` (125 playbook entries), and
  `G-098` and `G-099` (100 guards PASSING), meeting §8 S10 EXIT (all PoC runtime
  behavior remains `L0` / `NOT RUN` on Linux).

### Added (turn 54 — S9 doc sync, V-109 parity hardening, Lap 3 → Lap 4 rollover)
- **V-109 (`tools/validate.py::verify_records`) hardened against silent skips and
  stale metadata (PB-0122, G-096).** Previously, `V-109` matched `test_suite`
  with a string regex (`(\d+)\s+tests`), which silently returned `None` once
  `test_suite` became `{"count": N, "result": "OK"}`; meanwhile `po_c_bytes`,
  `state_tool_sha256`, `runbook_sha256`, and `implementation.{implemented,stub}_phases`
  went unchecked across 50+ turns while `validation/records.json` still claimed
  only `S7` was implemented. `V-109` now checks all recorded file digests,
  `po_c_bytes`/`po_c_lines`, structured `test_suite.count`, `guards` map parity,
  and live PoC `$script:Phases` `Implemented = $true/$false` parity. `V-111` now
  pairs `runbook_sha256` with `docs/RUNBOOK-LAB.md` instead of `HANDOFF.md`.
- **`tests/test_state.py::RecordsParityTest` (5 tests)** pins `V-109` against
  disposable temporary copies for dict `test_suite.count` mismatch, stale
  `implemented_phases`, stale `po_c_bytes`/tool digest, clean baseline, and
  `_poc_phase_registry` `$true`/`$false`/comment parsing (suite 612 → 617).
- **Documentation synchronized & Lap 3 rolled to Lap 4 (§8 S9):**
  - `README.md` updated with surface-status documentation map (linking
    `docs/S1-COVERAGE.md`, `docs/S2-COVERAGE.md`, `docs/S3-COVERAGE.md`,
    `docs/RUNBOOK-LAB.md`, `docs/COMPANION-ACTIONS.md`), explicit DFCI lock-out
    hazard, S3-03..S3-09 & S10 audit summaries, and §11.6 VM-vs-physical
    validation split (legal & author notices preserved verbatim).
  - `MAINTENANCE.md` compacted (250 → ~155 lines) with Lap 3 wrap archived to
    `archive/MAINTENANCE-lap-3.md` and turns 48, 50–52 DRIFT rolled to
    `archive/MAINTENANCE-lap-3-turn51-53-drift-roll.md`; `IMPLEMENTED-VS-CLAIMED`
    and `LAB-READINESS` corrected to match live PoC phases (`S1, S2, S3, S10,
    S5, S7` implemented; `S4, S6` stubbed; all Windows execution still L0);
    Lap 4 backlog seeded (`L4-01`..`L4-05`, cursor `S10 / Lap 4`).
  - `HANDOFF.md` updated for the live post-merge session branch
    `arena/bc40e0f6-atp-group-hostile-tenant-remed` (`head: 3ce718d`), clearing
    the post-merge `V-108` failure (PB-0123, G-097).
  - `validation/records.json` re-derived mechanically from live hashes, sizes,
    counts, phase registry, and guard inventory.
- Playbook entries PB-0122, PB-0123; guards G-096, G-097.

### Deliberately not added (turn 54)
- No S10, S4, or S6 PoC feature code (per `HANDOFF.md` single-task discipline:
  S9 doc sync and lap rollover only; `Invoke-AdversarialTenantIR.ps1` raw-byte
  SHA-256 unchanged).

### Added (turn 53 — §8 S3 EXIT audited clause by clause, and MET)
- **`tools/s3_exit.py`** — the EXIT sentence is a conjunction, so it is decided
  as one. Five sub-clauses, each a machine check over the repo: CVE coverage
  taken from the contract text (never from a row), research-driven rather than
  vendor assertion, every detector reaching a VALID research entry (body →
  `$script:` constant → caller), graceful SMBIOS degradation on **every** try
  path, and separately stored life-cycle dates with no boolean. A sub-clause it
  cannot decide is reported **UNDECIDABLE**, never PASS.
- **V-115** recomputes that verdict and fails in either direction, so a recorded
  `exit_met` can no longer drift from the code that earns it.
- `S3ExitAuditorTest` (5 tests) pins the scanner bugs that produced wrong
  verdicts; the auditor is itself mutation-tested, 10/10.
- Six constants gained the `# SRC:` tags their prose already implied
  (`DriverHubProbePaths`, `DriverHubUninstallKeys`, `SecureBootBits`,
  `ProductionPca2011DbxMarker`, `CveLifecycle`, `SecureBootKeyStoreNames`).
- PB-0120 (the auditor's scanner invents structure inside comments and string
  literals), PB-0121 (an EXIT clause read as one sentence is never tested);
  G-094, G-095.

### Deliberately not added (turn 53)
- No relaxing of any check to make the audit pass. The four constants that were
  genuinely untagged were fixed in the source; the two that the checker got
  wrong were fixed in the checker. A tool adjusted until it agrees with the code
  it audits is not an audit.

### Added (turn 52 — S3-09 WinRE / recovery partition, the last S3 artifact)
- **The obvious check answers backwards, and that is the finding.** `reagentc
  /enable` does not only register WinRE — it **MOVES** `Winre.wim` off
  `C:\Windows\System32\Recovery` onto the recovery partition (R-0058). So on a
  healthy device the image is **ABSENT** from its documented default location,
  and its **PRESENCE** means the move never completed. A detector written on the
  natural instinct reports every healthy machine as having lost its recovery
  image and every stalled one as fine.
- `Get-WinReArtifactState` — three facts kept apart, five coverage states:
  **REGISTRATION** (`reagentc /info`; English labels only, so an unparsed
  localized output is `UNKNOWN` — never `Disabled`), **PARTITION IDENTITY** (GPT
  type `de94bba4-06d1-4d40-a16a-bfd50179d6ac`, attributes `0x8000000000000001`;
  an unreadable type is `UNKNOWN`, not `INVALID`), and **IMAGE PRESENCE**
  (inverted, above). States: `HEALTHY-ON-PARTITION`, `STAGED-NOT-ON-PARTITION`,
  `DISABLED-WITH-IMAGE`, `DISABLED-NO-IMAGE`, `UNKNOWN`. Only
  `HEALTHY-ON-PARTITION` renders `OK`.
- `Read-ReAgentXmlState` — parses `ReAgent.xml` and reports **every field as a
  HISTORICAL claim**, with `ClaimsAreCurrent = $false` on every path, because the
  file records the last used location and survives a disable (R-0059). A
  zero-GUID file is reported as uninitialized rather than as registered.
- WinRE servicing failures (system event **4502**, Microsoft KB5028997) are read
  so that a disabled state can be explained as a space problem instead of being
  silently attributed to tampering.
- `docs/s3-coverage.json` now carries `artifacts_complete`, `exit_met` and
  `exit_blockers` as **data**, and the renderer projects them. The artifact count
  reaching zero is not the EXIT, and the generated page previously said "NOT at
  its EXIT" directly above a line reading "Open S3 artifacts: 0".

### Deliberately not added (turn 52)
- **No mutating `reagentc` verb of any kind.** `reagentc /disable` is the step a
  cleanup-minded operator reaches for and it removes the only rollback path a
  hostile-tenant remediation leaves behind. The file may name `/info` and nothing
  else, enforced by an **allowed-set** test rather than a denylist.
- **No `diskpart`, no partition create/resize/delete, no GPT attribute write, no
  image extraction.** Repair of a `DISABLED-NO-IMAGE` finding is a human step
  with matching install media, and the detector says so where the operator reads
  it.
- **No "recovery is intact" claim.** `HEALTHY-ON-PARTITION` means the image is not
  on the system volume — it does not establish that the partition's copy is
  undamaged, and the row states that limitation rather than implying more.

### Added (turn 51 — S3-08 App Control coverage of WPBT code, the last S3 countermeasure)
- **The contract asked for "a WDAC-based WPBT blocking policy". The shipped
  artifact is a COVERAGE AUDIT, and the difference is the finding.** On
  Microsoft's own rule-option table (R-0055), the two options that decide whether
  App Control can see a WPBT-delivered binary both default to the permissive
  side: option 0 `Enabled:UMCI` is **absent** by default, so "by default, only
  kernel-mode binaries are restricted", and option 3 `Enabled:Audit Mode` is
  **present** by default, so a policy logs what it "would have been blocked".
  `wpbbin.exe` is a user-mode native binary. **A device can therefore show a
  deployed `.cip`, a successful 3099 "policy loaded" event, and zero enforcement
  — and that is the default configuration, not an edge case.**
- `Resolve-WdacPolicyPosture` — a **pure** rule-option reducer. Four postures
  (`ENFORCED-UMCI`, `ENFORCED-KERNEL-ONLY`, `AUDIT-MODE`, `UNKNOWN`), and
  **audit outranks UMCI**: a policy may set both 0 and 3, and that combination
  blocks nothing, so reporting it as protection would be the turn-46 "4 of 4"
  mistake in a new costume. `UNKNOWN` is returned for absent input and for any
  unparseable option, because a bad value might be the UMCI flag.
- `Get-WdacWpbtCoverageState` — keeps Microsoft's **three separable observables**
  apart (R-0056): the policy binary on disk (`CodeIntegrity\SiPolicy.p7b` or
  `CIPolicies\Active\*.cip`), the 3099 load events, and the 3076
  would-have-blocked vs 3077 blocked split. Rule options are not text-readable
  from a binary policy without CiTool, so coverage stays **`UNKNOWN`** rather
  than defaulting to the reassuring answer — and that limitation is printed.
- `tools/s3_coverage.py` now **derives** the open-artifact count from
  `exit_status` instead of printing a typed sentence. The same PB-0115 class that
  produced turn 50's five-turn staleness was caught in this file before it could
  drift a second time.

### Deliberately not added (turn 51)
- **No policy deployment of any kind.** No `ConvertFrom-CIPolicy`, no CiTool, no
  `PS_UpdateAndCompareCIPolicy`, no file copy, no service control — each asserted
  absent by test. A wrongly deployed WDAC policy can prevent boot, so deployment
  stays a human action with recovery media in hand (§10.4).
- **No "protected" verdict from a loaded policy.** Audit mode is a real
  configuration that LOOKS configured; it renders `NOT RUN`, not `OK`.
- **No resolution of the WPBT suppression question.** Microsoft's specification
  shows Code Integrity does gate the binary (execution status 3 on CI failure),
  while operator write-ups present the undocumented `DisableWpbtExecution` value
  as the universal switch (R-0057). Both are recorded; neither is asserted, and
  the registry value remains L1, read-only.

### Added (turn 50 — S3-07 CVE-2022-21894 "Baton Drop" / BlackLotus boot-chain revocation)
- **The scope change is the change.** The queued task was an ESP writer scan for
  BlackLotus. A user-mode tool cannot do that: the bootkit writes a malicious
  bootloader to the ESP, **locks the files**, and has already run before Windows
  starts. So the deliverable answers the decidable question instead — has this
  device completed the dbx revocation of the **Windows Production PCA 2011**
  chain, the revocation that closes the rollback path Baton Drop abuses (R-0053).
- `Read-SecureBootUpdateFlags` — a **pure** interpreter of the documented
  `AvailableUpdates` value under `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot`:
  `-band` against `0x5944` (2023 CA + boot manager), `0x0080` (adds PCA 2011 to
  DBX) and `0x0200` (SVN). It **masks and never compares equal**, reports each
  flag independently rather than summing them into a score, and yields `$null` —
  not `$false` — for a value it never observed, because **a mitigation nobody
  opted into and a mitigation nobody could read are different facts**.
- `Get-BootManagerRevocationState` — five states, none collapsible:
  `REVOKED` (dbx contains `Microsoft Windows Production PCA 2011`; the only state
  meaning the rollback path is closed), `REVOCATION-DECLINED` (marker absent and
  `0x80` clear — **the default on a fully patched machine**, because the
  mitigation is opt-in and is not applied by installing updates),
  `REVOCATION-PENDING` (asked, not delivered), `UNKNOWN` (dbx unreadable) and
  `UNREADABLE` (probe failed after Secure Boot was confirmed on). **dbx content
  outranks the registry flag in both directions**, since OEM and firmware dbx
  delivery bypasses `AvailableUpdates` entirely and leaves it clear.
- **Three claims kept out of the code.** No bootkit detection (locked ESP files
  and event 1037 are corroboration, never a verdict). **No certificate-expiry
  verdict**: PCA 2011 expired 2026-10-19, but firmware validates at signing time,
  so the expired signer keeps loading vulnerable bootloaders until the dbx
  blocklists it. No remediation act: the mitigation is irreversible while Secure
  Boot is on, survives a disk reformat, and breaks PXE boot, so its prerequisite
  is a BitLocker recovery key and a built recovery drive — not a command this
  script types.
- `tools/s3_coverage.py` now renders the §8 S3 EXIT table from
  `docs/s3-coverage.json::exit_status` instead of a string literal. The literal
  had gone stale in the worst possible place: for five turns the generated matrix
  called four shipped detectors NOT IMPLEMENTED, and V-112 passed throughout
  because it compares the file to the renderer and the renderer agreed with
  itself (PB-0115).

### Deliberately not added (turn 50)
- **No automatic application of the mitigation.** `Set-SecureBootUEFI`,
  `Start-ScheduledTask` for `\Microsoft\Windows\PI\Secure-Boot-Update`, and any
  `Set-ItemProperty` on the SecureBoot key all remain absent, asserted by test.
  A tool that can brick a boot chain is not a remediation tool.
- **No ESP write-handle scan.** It was the planned artifact; it is unbuildable
  from user mode without a filter driver, and claiming it would have been the
  turn-46 mistake (a completion claim the repo could not support) repeated.
- **No severity score and no "patched" boolean** anywhere in the new block: the
  advisory's Enforcement Phase has no announced date (R-0054), so "up to date"
  has no definition to test against.

### Added (turn 49 — S3-06 ASUS DriverHub, CVE-2025-3462 / CVE-2025-3463)
- **Both CVEs promoted L1 → L2 and now DETECTED.** NVD (source: ASUS) states the
  affected range as **"Affected before 1.0.6.0"**, which turns the exposure
  question into a **version comparison** rather than a vendor assertion — the
  reason this was implementable where the contract had parked it at L1.
- `Compare-DriverHubVersion` — a **pure** comparator: numeric per segment so
  `1.0.10.0 > 1.0.6.0` (a lexical compare gets that backwards), positional
  zero-padding so `1.0.6` equals `1.0.6.0.0`, and `UNPARSEABLE` for absent or
  unreadable input — **never** padded to `0.0.0.0`, which would turn every read
  failure into a VULNERABLE finding.
- `Get-DriverHubExposureState` — five distinct states (`FIXED`, `VULNERABLE`,
  `VERSION-UNKNOWN`, `NOT-LOCATED`, `UNREADABLE`) reduced by an explicit
  precedence rank (`LESS > UNPARSEABLE > EQUAL > GREATER`) so one stale copy
  beside one updated copy is still exposure and a readable copy cannot mask an
  unreadable one. Read-only: no service control, no uninstall, and the
  documented RPC port is a constant that is **never probed**, because connecting
  to it would touch the surface under audit.
- **`NOT-LOCATED` is a coverage statement, and a test forbids reading it as
  clean.** ASUS publishes no install path and DriverHub is delivered by the BIOS
  via WPBT, so a relocated or per-user install is invisible to the probe.

### Deliberately not added (turn 49)
- **No CVSS score.** The circulated figures disagree (3462: 8.4 vs 7.5;
  3463: 9.4 vs 9.6) and **none is an NVD assessment** — NVD marks both records
  "Not Scheduled" with no NIST score. §4.3 blocks a disputed number, so none is
  stored and no severity is derived from one. Trap: PB-0111.
- **No chassis scope filter.** ASUS's CVE text leads with "limited to
  motherboards and does not affect laptops, desktop computers, or other
  endpoints"; NVD merely *relays* that text and the discloser disputes it. The
  detector has no chassis filter, so it cannot inherit the claim.
- **No uninstall path.** WPBT is the *delivery* mechanism, not the
  vulnerability; the flaw is a user-mode origin-validation error. Uninstalling
  DriverHub returns it on the next boot from the same firmware table, so the two
  real levers — update it, disable its BIOS auto-install — are stated as
  operator actions, not performed.

### Changed (turn 48 — STABILIZATION, mandated by turn 47's drift 4)
- **`tools/state.py` now carries the §6.9 mandate separately from the score.**
  Turn 47 closed at drift 4; because drift is recomputed per turn, the same tool
  printed `drift: 1 = 1*advisory_debt(1) -> normal work` at the start of turn 48.
  Both numbers were right about different questions, and the wrong one was the
  one that gates work. `snapshot()` now emits `prior_turn_drift`,
  `stabilization_mandated` and `stabilization_reason`, and `sitrep()` prints
  `STABILIZATION (turn N closed at drift X)`. Guarded by **G-082**
  (`StabilizationMandateTest`, 7 tests, 11/11 mutants killed). Trap: PB-0109.
- **Advisory debt paid.** `G-013` was `PLANNED` while `V-072` had implemented it
  all along — the `advisory_debt` component counted a guard that already existed.
  Now `PASSING`, cross-referenced to V-108. Guards **86, all PASSING, 0 planned**
  (was 82 with 1 planned). Three playbook entries whose guard read `pending:`
  while naming a guard that exists (PB-0002, PB-0004, PB-0108) were re-linked;
  the two genuinely unbuilt ones (PB-0006/GUARD-0016, PB-0074/GUARD-0049) stay
  declared as debt.
- **S10 `ROTATED` no longer implies currency.** R-0037 re-verified against
  KB5068202: the three-status enum is unchanged, but `Updated` is a
  *device-local* success signal. The verdict reason and the S10 render now say
  so and point at S3 for dbx content; `AvailableUpdates` is printed as
  reference-only, and `AvailableUpdatesPolicy` is never named because Microsoft
  marks it *"For reference only – do not update this key through the registry"*.
  Guarded by **G-083** (5 tests, 7/7 mutants killed). Trap: PB-0110.
- **`V-107` is archive-aware.** §5 caps `MAINTENANCE.md` at 250 lines, so the
  DRIFT ledger rolls into `archive/`; the check required every turn in the live
  file, making the two rules unsatisfiable at 50 turns. It now counts rolled-off
  files *and* requires the live section to carry the newest turn, so "archive
  everything" still fails. New `archive/MAINTENANCE-lap-3-drift-history.md`.
- **Research re-verified, not re-dated**: R-0007 → 2026-12-18 (endpoint confirmed
  verbatim), R-0037 → 2026-12-18 (enum unchanged; the tree has grown since),
  R-0026 → 2027-01-18 (the undocumented `PackageLocations` half is **still
  single-sourced L1** and still unimplemented, but Microsoft's own page
  corroborates the *impact* premise).

- **CORRECTION (turn 47): S3 was wrongly declared complete at "4 of 4" in turn 46.**
  The contract's S3 section names **seven** CVEs; two were implemented. The count
  came from the coverage rows this project had written, not from the requirement —
  a denominator chosen by the author. `CVE-2025-3462`, `CVE-2025-3463`,
  `CVE-2022-21894` and the unresolved `CVE-2025-47827` were silently dropped, as
  were the WDAC WPBT blocker and WinRE artifacts. New validator check **V-114**
  now derives the CVE list from the contract text and fails if the STATE-INDEX
  omits any; it caught four omissions on the first run. Trap recorded as PB-0108,
  guard G-081, and the S3 status row now carries a per-CVE verdict.
- **S3-05 — dbx revocation CONTENT, not presence (turn 47, R-0049/R-0050).**
  The contract asks to "check dbx currency", and **presence is the useless
  answer**: Microsoft states the certification requirements make a dbx mandatory,
  so *"any dummy value, such as the SHA-256 hash of 0, may be used as a safe
  placeholder"*. A placeholder-only dbx therefore **passes a presence audit,
  revokes nothing**, and is precisely the state in which the CVE-2025-3052 June
  2025 mitigation is absent — a device can look certified and be exactly as
  exposed as one with no dbx at all.
  `Read-EfiSignatureListSummary` walks the `EFI_SIGNATURE_LIST` structure
  (28-byte header, `SignatureListSize` covering the whole list) as a **pure
  function over bytes**, so its arithmetic is proven on Linux against synthetic
  fixtures; `Get-DbxRevocationState` reads dbx, hashes exactly the returned bytes,
  and classifies **HAS-REVOCATIONS / PLACEHOLDER-ONLY / EMPTY / MALFORMED /
  UNREADABLE**. Four states kept apart because they need different actions: an
  empty dbx is a legitimate never-revoked device, a malformed one is a blob a
  human must inspect, an unreadable one proves nothing, and only the placeholder
  is a finding.
  **`Currency` is `UNKNOWN` in every outcome**, including the healthy-looking one
  (a test forbids any other value): answering it needs Microsoft's published list,
  which this tool ships no copy of and never fetches — the list URL is printed so
  a human can act. **No write path exists**: dbx is a firmware root of trust, and
  rewriting it from Windows is a bricking path, not a remediation.
  Coverage row S3-05, guard G-080, trap PB-0107, 20 tests (485 total).
- **S3-04 — Firmware CVE advisory life-cycle: five dated phases, never one word (turn 46, R-0047/R-0048).**
  §4.3 has always required advisory publication, upstream merge, stable release,
  vendor delivery and exploitation status to be recorded *separately*. Until now
  they existed only as prose in one CVE's header — no structure a test could
  constrain, and nothing a future turn could reuse.
  The phases are not merely distinct, they run **out of order**: CVE-2026-97631's
  fix was merged **2026-10-15**, a week *before* the advisory published
  **2026-10-22**, and that advisory still read *"Not patched currently"* while the
  fix was already in the tree — stale on the day it shipped. A reader trusting the
  advisory text concluded no fix existed; a reader trusting the merge date
  concluded devices were covered while nothing had shipped. Both were wrong, and a
  single boolean cannot say why.
  `Get-FirmwareCveLifecycleState` renders `$script:CveLifecycle`, a **data table
  with six fields per CVE and no boolean**. Four refusals hold it honest:
  **the schema has no `Patched` field at all**, so the collapsing mistake is not
  expressible; **`FirmwareState` is `UNKNOWN` for every row** and is never derived
  from any date, because TianoCore → silicon vendor → BIOS supplier → OEM → device
  is a long relay and a distro `edk2` package does not replace physical firmware;
  **exploitation status is a separate field read from data**, never asserted in
  code and never inferred from a 9.5 CVSS score (CVE-2026-97631 is absent from
  CISA KEV as of catalog 2026.11.30); and **a blank phase is recorded as a data
  gap**, never rendered as "not applicable". Dates ship as constants because the
  artifact makes no network call — a test asserts no HTTP client exists.
  Coverage row S3-04, guard G-079, trap PB-0106, 14 tests (465 total).
  **Closes S3 Lap 3 at 4 of 4 artifacts.**
- **S3-03 — CVE-2025-4275 "Hydroph0bia" SecureFlash certificate shadow, read-only (turn 45, R-0045/R-0046).**
  During a firmware update Insyde H2O creates `SecureFlashSetupMode` and
  `SecureFlashCertData` to carry its signing certificate, and normal code creates
  them **volatile** so they vanish on reset. Insyde's `SecurityStubDxe` reads them
  back without checking that attribute. An attacker who already has local admin
  pre-creates the same two names **non-volatile** under
  `{382AF2BB-FFFF-ABCD-AAEE-CCE099338877}`, and the firmware then trusts any image
  the attacker's certificate signs — Secure Boot is bypassed before any OS code runs.
  The design turn is that **the exploitation precondition is an attribute, not a
  presence**: a volatile carrier is what a legitimate update looks like, so the
  `VARIABLE_ATTRIBUTE_NON_VOLATILE` bit (`0x1`) is the only thing separating benign
  from forged — and the natural call, `GetFirmwareEnvironmentVariableW`, cannot read
  attributes at all. `Get-SecureFlashExposureState` therefore reads both names through
  `GetFirmwareEnvironmentVariableExW`, records the raw bitmask and value length (the
  bytes are never retained), and reports `FORGED-SHADOW-PRESENT` /
  `VOLATILE-TRANSIENT` / `NOT-OBSERVED` / `NOT-APPLICABLE` / `UNKNOWN`.
  Three refusals hold it honest. `PatchState` is `UNKNOWN` by construction: the fix
  registers a `VariablePolicy` that **blocks** OS-level creation of both names, so a
  missing variable and a vulnerable-but-never-attacked build are indistinguishable
  from user mode — absence is reported as **not observed**, never "patched". The flaw
  is one OEM's implementation, so a non-Insyde vendor yields `NOT-APPLICABLE`
  (CERT/CC records AMI, ASUS, Google and Microsoft as *not affected*), which is a
  statement about the vendor and not about the device's patch level. And unreadable
  firmware or an unavailable SMBIOS yields `UNKNOWN`, never "not affected".
  **Read-only, absolutely**: no Set and no Delete binding exists in the file, because
  deleting a shadow would destroy the only evidence of compromise and would not
  remove the vulnerable code path — the fix is an OEM firmware update.
  Coverage row S3-03, guard G-078, trap PB-0105, 20 tests (449 total).
- **S3-02 — CVE-2026-97631 PXE exposure window, read-only (turn 44, R-0043/R-0044).**
  The flaw is an overflow of the fixed 504-byte `Mode.IcmpError` field in EDK II's
  `NetworkPkg/UefiPxeBcDxe`, reachable by an unauthenticated attacker sending a
  unicast ICMP error **only while the machine is PXE-booting** — before Secure
  Boot or measured boot has verified anything.
  The design turn is that this function **refuses to answer the question it cannot
  see**. Whether the installed firmware contains the fix is not knowable from
  inside Windows: the advisory scopes the flaw to an *upstream* revision and no
  complete public vendor-affected list exists. So `PatchState` is `UNKNOWN` **by
  construction**, with a test forbidding any other assignment. A build date is not
  a patch statement.
  What *is* answerable locally is whether the window opens on this endpoint:
  - firmware identity from `Win32_BIOS` — which carries identity fields only, and
    **no boot-order property**; a test forbids inventing one.
  - the boot order from `bcdedit /enum {fwbootmgr}`, whose `displayorder` is
    Windows' copy of the UEFI `BootOrder` variable. Read only: no `bcdedit /set`.
  - exposure ranked by **position**, not presence. A network entry that follows
    the disk entry does not open the window on a normal boot, and a network entry
    seen *alone* cannot claim "first" because no competing entry was observed.
  Three negatives stay distinct: an unreadable boot order is `UNKNOWN` (not "no
  network boot"), a missing `displayorder` is a coverage gap (not an empty list),
  and a hint miss is a **non-detection** because entry descriptions are vendor free
  text — the render says to confirm in the firmware setup screen.
  Life-cycle dates are kept separate per §4.3: advisory 2026-10-22 still reads
  "Not patched currently", upstream fix merged 2026-10-15, shipped in
  `edk2-stable202611` on 2026-11-23, OEM delivery separate again.
  11 tests (429 total), coverage row S3-02, guard G-077, PB-0104.
  **Mutation: 11/11 on the first pass** — second turn running.
- **S3-01 — WPBT forensics, read-only (turn 43, R-0041/R-0042).** The first S3
  artifact, and the right one to start with: WPBT is the only S3 persistence a
  disk wipe does not touch. Firmware publishes a signed PE image in physical
  memory; Windows writes it to `System32\wpbbin.exe` and Session Manager
  launches it **every boot, before security software initialises**. Re-imaging
  the OS does not remove it.
  `Get-WpbtState` enumerates ACPI tables through `EnumSystemFirmwareTables`, and
  the design turns on four traps that each produce a confident false negative:
  - **`EnumSystemFirmwareTables(NULL, 0)` returns the REQUIRED SIZE.** It is a
    size probe, not a failure, and not an empty list. `rc == 0` resolves to
    UNKNOWN, never to NOT-SEEN.
  - **`GetSystemFirmwareTable` returns only the FIRST table per signature**, so
    it can never produce a count. The count comes from the enumeration; the
    get-call supplies bytes only.
  - **NOT-SEEN is not absent.** The Windows loader finds WPBT by scanning low
    memory for the signature plus a valid length and checksum — a *wider* view
    than the enumerable ACPI list. A table the loader accepts can be missing
    from it.
  - **An absent `wpbbin.exe` proves nothing.** The file is rewritten every boot
    it executes and sources report it can delete itself. The render says so, and
    a test forbids the phrase "no WPBT" in that branch.
  The only known local blocker, `DisableWpbtExecution`, is **undocumented in
  every source that documents it**, so it is L1 and is **read and reported but
  never set** — and setting it now could not clean the current boot anyway, as
  the binary has already run. The real levers are firmware (vendor option or
  update) or DFCI, which is the controlling tenant's setting, not the owner's.
  10 tests (419 total), coverage row S3-01, guard G-076, PB-0103.
  **Mutation: 10/10 on the first pass** — the first time this lap — because the
  assertions were written against live branches and predicates *before* the
  mutation ran, rather than repaired after a survivor appeared.
  `docs/S3-COVERAGE.md` records the honest position: **1 of S3's 4 artifacts**
  implemented, the other three NOT IMPLEMENTED, and the cursor does not advance.
- **S2 EXIT clause 4 — read-only Secure Boot key-store audit (turn 42, R-0040).**
  The S2 wrap audited each of the five §8 S2 EXIT clauses against the source
  instead of assuming detector coverage exhausted them. Clause 4 was **unmet**:
  `PK/KEK/db/dbx` occurred three times in the PoC and every hit was a *comment*.
  The nearest detector read the servicing **registry** — the OS's account of key
  rotation — which a hostile tenant does not have to tell the truth in.
  `Get-SecureBootKeyStoreState` reads all four across the **two** namespaces they
  occupy (PK/KEK `{8be4df61-…}`, db/dbx `{d719b2cb-…}`; probing db under the
  global GUID reports a confident false absence on a healthy device), and reports
  presence / length / SHA-256 **over exactly the bytes returned** — not over the
  zero-padded 64 KiB buffer, which would make two different key stores hash
  alike. Two refusals are load-bearing: an **absent `dbx` is LEGITIMATE** (it is
  "typically zero or more" entries, and calling it a finding invites a firmware
  write that bricks the device), and **revocation currency is `UNKNOWN` by
  construction** because no UEFI Forum list ships and no network call is made.
  8 tests (409 total), coverage row S2-05, guard G-075, PB-0102.
  **Mutation: 5/10 on first pass.** K-06…K-09 all survived because the new tests
  asserted a string *existed* rather than that a live branch *decided* — K-08
  wrapped the call in `if ($false)` and passed. Repaired to 10/10 with **zero
  edits to the PoC**.
- **S10 — Secure Boot trust-chain audit, read-only, and two contract errors
  corrected (R-0037).** `Get-SecureBootTrustChainState` reads the servicing
  values and derives rotation state from `UEFICA2023Status` **only**:
  - Microsoft labels `WindowsUEFICA2023Capable` *"For reference only — do not use
    this key when getting status."* Its value **1 means the 2023 certificate IS in
    the DB**, so a detector branching on it reports a partially-rotated device as
    untouched — a false negative on the exact question S10 asks. It is read,
    printed, and labelled, but never drives a verdict.
  - `UEFICA2023Status` is a **string with three values and no failure member**. On
    failure it *stays* `InProgress` with a non-zero `UEFICA2023Error` and an
    `UEFICA2023ErrorEvent` naming the event to open. A detector looking for a
    "Failed" status never matches and calls a blocked device "in progress, wait".
  Absent keys and unreadable keys resolve to `UNKNOWN`, never to a green verdict —
  VMs and Secure-Boot-disabled devices lack them legitimately. The phase is
  `Implemented = $true` and **has no write path**: a test asserts every cmdlet in
  the function is a pure read (§2.4, anti-pattern 6).
  16 tests (378 total). **Mutation found four survivors on the first pass** —
  every one the same shape: a guard asserting the string I expected near the
  change rather than the field that decides the outcome. Fixed to 12/12.
- **S2-04 — DFCI presence probe, with per-variable namespaces.** R-0036 binds all
  seven DFCI variable names to their **five distinct** namespace GUIDs, confirmed
  independently by an OEM engineer's C header and an oss-security firmware dump.
  The contract lists the names and the GUIDs as separate flat lists, which invites
  the worst available mistake: probing all seven names against **one** namespace.
  That returns `ERROR_ENVVAR_NOT_FOUND` on a fully DFCI-managed device, so the
  probe would report a confident, **permanent false absence** on the
  highest-consequence surface in the PoC. Therefore:
  - each name carries its own sourced GUID, and the exact name→GUID mapping is
    pinned by test — asserting that *a* namespace field exists was not enough, and
    the mutant that pointed one name at the wrong GUID survived the first pass;
  - `_SPP`/`_IPCVN` are probed but labelled **SPP storage, not a DFCI control**,
    so their presence cannot render as `DFCI-MANAGED`;
  - the verdict is three-valued — `DFCI-MANAGED` / `UNKNOWN` /
    `NO-KNOWN-DFCI-VARIABLE-PRESENT` — and the settings XML is deliberately
    **not parsed** (boot order, USB-boot and camera state are not needed to act);
  - when DFCI is present the report prints the supported unlock path and what
    **not** to do, because deleting the profile is the intuitive cleanup and it
    bricks recovery.
  An IBV report that erasing these variables by firmware reflash triggers
  **unenrolment** is printed as a warning, not asserted (single reporter).
  13 tests (362 total), 10/10 mutants killed. **G-009 is tightened, not newly
  earned** — it was already PASSING via V-076 (the unconditional firmware-phase
  banner); this turn extends it to fire on *actual* DFCI presence with the
  verified unlock text. I wrote "PLANNED → PASSING" first and V-060 caught the
  duplicate guard id that claim came with.
- **S2-02B — the forensic read now reaches the operator, and a false claim was
  removed.** Turn 34 built `Read-DeviceLinkAssociationToken` and stored its result
  on an object field that **nothing consumed**: the report printed a bare verdict
  and the journal kept writing a hardcoded `sig_status = 'NOT-PARSED'`. Adding
  the parser had turned that literal into a *false statement about work that did
  happen*, and a test was pinning it. Now:
  - the S2 phase renders length, slice SHA-256, encoding verdict, `alg`, segment
    count, documented claim **names** and an unexpected-claim **count**, behind an
    explicit `UNVERIFIED EVIDENCE … NOT signature-checked` banner;
  - the journal carries the reader's real `sig_status`, its slice hash and length
    (§8 S2 step 3 *requires* length + SHA-256 — a hash discloses no claim and is
    not reversible, so the previous `$null`-only rule was stricter than the
    contract and made "not read" look like "read and empty");
  - `present but NOT READ` is now its own state, so a coverage gap cannot render
    as clean absence.
  8 new tests (349 total), 10/10 mutants killed. Mutation found one survivor
  first: a redaction guard that allowlisted bare `$at.Name` forms let dynamic
  claim indexing print the **tenant ID, device ID and TPM key ID** to scrollback
  with every test green (PB-0090, PB-0091).
- **S2-02 — the pre-removal forensic read of `DeviceLinkJwtCompressed`.**
  `Read-DeviceLinkAssociationToken` now sits behind `Get-DeviceLinkState` and
  reports, for the compressed association: presence, the *sliced* byte length, the
  SHA-256 of that slice, an encoding verdict, the JWT header `alg`, the segment
  count, which **documented claim names** are present, and how many are
  unrecognised — **as a count, never a list**. It returns no token, no decompressed
  text and no claim value, and `SigStatus` is always `NOT-VALIDATED` with its
  reason travelling alongside, because no issuer key ships and the tool makes no
  network calls. Two corrections came from evidence rather than design:
  - **The slice is load-bearing.** `GetFirmwareEnvironmentVariableW` returns the
    value's *byte length* into a caller-allocated array that is a fixed 8192 bytes.
    Hashing or decompressing the whole array digests ~6,800 bytes of zero padding —
    and gzip **ignores trailing bytes**, so the decompression would still succeed
    and the wrong digest would look perfectly plausible. Nothing would have thrown.
  - **gzip is not the only encoding.** R-0035 shows an independent implementation
    also tries plain UTF-8 and Deflate. Treating "not gzip" as one verdict would
    report a readable association as unreadable, so
    `PLAINTEXT-UNSUPPORTED` and `DEFLATE-UNSUPPORTED` are now distinct. Neither
    decode path is implemented; both are recorded as *unsupported*.
  14 tests (45 in the Device Link suite), 10/10 mutants killed. Mutation found a
  real gap in the tests first: `MT-05` survived because the redaction assertion
  checked the field's safe *initialiser* (`= 0`) and never the assignment, so
  swapping `.Count` for the raw name array left the suite green (PB-0089).
- **S2 begins — `Get-DeviceLinkState`, a read-only UEFI Device Link detector
  (surface advance out of S1).** Device Link is the only *local* proof of tenant
  affiliation and the only artifact that survives a wipe, a reinstall and an
  unenroll (R-0032), so it is the first thing S2 must get right. Three findings
  shaped the implementation:
  - **The published variable lists disagree, and none is complete.** Microsoft
    names four (`DeviceLinkId`, `DeviceLinkJwtCompressed`,
    `DeviceLinkJwtLastWrite`, `DeviceLinkCreationTimeUtc`), widely-circulated
    community guidance names three that share only *one* name with that set
    (`DeviceLinkId`, `DeviceLinkBlob`, `DeviceLinkUtc`), and field tooling uses
    five and was observed leaving `DeviceLinkCreationTimeUtc` behind — cleared
    only by a separate call, *after* the tool reported success (R-0031). The
    detector therefore probes the **six-name union** and tags each name with the
    sources that publish it. Any single-list probe reports "no association" on an
    associated device.
  - **Absence is not health.** A clean result is reported as
    `NO-KNOWN-VARIABLE-PRESENT`, never "clean", because the incompleteness of the
    name set is already proven. Absent is Win32 **203** and nothing else; every
    other error is `Unreadable`, and `UNKNOWN` is a distinct verdict for both
    "no firmware API" and "every probe failed".
  - **A firmware read still needs `SeSystemEnvironmentPrivilege`.** V-026 failed
    the build for its absence, correctly: without the privilege every probe
    errors, so an unprivileged run reports `UNKNOWN` on a *clean* device — the
    failure presents as a finding. The privilege is enabled, the prior state is
    **recorded before** being changed, restore sits in a `finally` block, and
    `1300 ERROR_NOT_ALL_ASSIGNED` is treated as failure even though
    `AdjustTokenPrivileges` returns TRUE.
- `docs/s2-coverage.json` — four rows with the same discipline as S1: detected /
  PARTIAL / deliberately-NONE stated rather than hidden.

### Not implemented, on purpose
- **Autopilot OOBE marker namespace** (`{616e2ea6-…}` / `FORCED_NETWORK_FLAG` /
  `Autopilot_Marker`). The contract names it; the two sources that mention it
  disagree about the variable name, and both are non-Microsoft (R-0033, **L1**).
  Shipping it would mean asserting a firmware location from one blog. A test
  asserts the namespace is absent from executable code, so it cannot come back
  without a new source.
- **DFCI variable probing** — irreversible and the highest-consequence surface in
  the PoC; remains unprobed, with only the unconditional hazard banner.
- **JWT claim extraction** — deferred to S2-02. The token is a signed credential:
  printing or journalling it is exfiltration (§17.2), and quoting unvalidated
  claims invites a report to state UNVERIFIED evidence as fact.

### Added
- **S2-03: the OOBE network guard — and a contract error it exposed (R-0039).**
  The contract's S2 section writes `Autopilot_Marker (FORCED_NETWORK_FLAG)` as
  though those were one artifact. They are two, and conflating them would have
  produced a false positive on the single question the compliance claim rests on:
  - **`FORCED_NETWORK_FLAG`** is the firmware carrier of the TenantLockdown CSP
    (`./Vendor/MSFT/TenantLockdown/RequireNetworkInOOBE`). A four-byte value with
    `byte[0] = 1` forces a network connection at OOBE, and because it lives in
    firmware it survives a re-image. Dell — a first-party OEM — documents reading
    and writing it in its own BIOS tooling, noting it is *"part of the operating
    system and not part of the managed BIOS"*.
  - **`AUTOPILOT_MARKER`** is a separate device-identity marker, and a
    Microsoft-hosted answer states it *"cannot be used to identify whether a
    device is enrolled in Autopilot"* because firmware creates it only **after**
    registration.

  So a set flag proves OOBE will demand a network — which on a hostile-tenant
  device is exactly what blocks offline recovery — and it proves **nothing** about
  enrollment. `Get-OobeNetworkGuardState` reads it three-valued
  (`FORCED`/`NOT-FORCED`/`UNKNOWN`) from byte 0, requires the value to be at least
  four bytes before testing that byte, and treats any first byte other than 0 or 1
  as `UNKNOWN` rather than guessing vendor semantics. It cross-checks the claimed
  GUID against the S2 enumeration and reports any *other* variable found in that
  namespace.

  The pre-existing guard **banned** this GUID outright on L1 evidence. It was
  replaced rather than deleted, by a narrower and stronger rule: the flag may be
  probed, but the enrollment marker may never decide enrollment. Banning the flag
  now would ban a sourced detector.

  Mutation: **7/10** first pass. The one that mattered was `O-09` — disabling the
  `UNKNOWN` branch with `elseif ($false)` left the honest disclaimer *text* in the
  source, and every assertion on that text still passed. Presence of the sentence
  is not the branch. Now **10/10**.

### Added
- **S2-05b: the enumeration now reaches the operator (PB-0090, second
  occurrence).** Turn 39 computed `EnumerationStatus` and
  `UnknownNamespaceVariables` and wired them to nothing — the S2 report branch
  never mentioned either name, so a HIGH finding existed as an unread object
  field. That is exactly PB-0090, recurring two turns after the same defect was
  fixed for the forensic read. The branch now renders:
  - the enumeration status and its reason on their own line, so coverage is
    never a footnote to a verdict;
  - unlisted namespace variables as a **HIGH** finding — names only, since the
    values were never read;
  - an explicit **COVERAGE GAP** when enumeration is unavailable, naming the
    EFI-shell review as the only complete alternative;
  - a "complete" claim **only** inside the final `else`, nested in it.

  The journal carries `enumeration_status`, `enumeration_records` and
  `unknown_namespace_variables`, bound to the live values.

  Mutation found **5/8** first pass, and the survivor predicted in advance was
  real: changing the trailing `else {` to `if ($true) {` made "enumeration
  complete" render **unconditionally** while every ordering assertion still
  passed, so a partial enumeration would print a clean claim next to its own
  coverage gap. Position in a file is not control flow — the claim must be the
  `else` **body**. Two further survivors were journal keys that were present but
  not populated (`''` and a literal `'AVAILABLE'` both satisfied an `assertIn`
  on the key). Now **8/8**.

### Added
- **S2: the full-namespace enumeration attempt the contract requires (§8 S2
  step 2/3).** The documented firmware API takes a name *and* a GUID, so no
  documented call can answer "what exists in this namespace" — which meant the
  detector's `NO-KNOWN-VARIABLE-PRESENT` verdict was an assertion it had not
  earned. `Get-UefiNamespaceEnumeration` now attempts enumeration through the
  undocumented ntdll `NtEnumerateSystemEnvironmentValuesEx` and reports one of
  three outcomes:
  - `AVAILABLE` — the list was read, and any variable in the Device Link
    namespace that no published list names becomes a HIGH finding. This is the
    only path that can *falsify* the six-name union rather than merely suspect
    it is incomplete (R-0038).
  - `UNAVAILABLE` — the export is missing or refused. Coverage is stated as
    partial; it must never collapse into "namespace is clean" (PB-0079).
  - `FAILED` — the call errored or returned an untrustworthy buffer, with the
    reason carried forward.

  A pure parser handles the class-2 record layout, where the name sits at
  **+24** (after `NextEntryOffset`/`VendorGuid`/`Attributes`), not the +20 of the
  name-only class. Parsing class-2 bytes at +20 reads `Attributes` as the first
  characters of every name — no exception, no error, every variable wrong. A
  corrupt `NextEntryOffset` chain is rejected rather than followed.

  Mutation found **7/10** on the first pass, with all three survivors in the
  predicate and branch logic: a non-zero return mapped to `AVAILABLE`, the
  namespace clause of the unknown-variable filter dropped, and `-notcontains`
  flipped to `-contains`. Both of the latter are silent and preserve every
  asserted literal — PB-0096's lesson failing in code written the turn after its
  guard landed. Now **10/10**; the repairs assert the whole predicate and the
  absence of each negation.

### Fixed
- **Function-body extraction in the tests was unbounded (PB-0097).** Five test
  `setUp` methods sliced a function body up to a *named* later function. Adding
  two functions between `Get-DfciState` and `Get-DeviceLinkState` silently
  widened the DFCI probe test's "body" to include both — it failed only because
  the new code happened to contain a banned token, and a differently-worded
  insertion would have widened it invisibly and stayed green. All 13 such sites
  now go through `function_body()`, which ends at the next function of *any*
  name and raises on a rename; `BodyExtractionHygieneTest` scans the test file to
  keep it that way.
- **`HANDOFF.md` had been corrupted by the previous turn's own editing** —
  a duplicated `next action (single):` prefix and the `metrics:` line spliced
  into `start command`. Rewritten whole from live state; the file is rewritten,
  never patched (§5.2), and a character-window assertion that truncated the very
  text it was written for was replaced with statement-anchored windows.

- **Three guards asserted that a literal was present, not that it decided
  anything (PB-0096, `§6.10` calibration).** A six-mutant harness was built that
  keeps each test's asserted *literal* intact while breaking the logic that
  literal is supposed to pin. Only **3/6** died:
  - `if ($lastErr -eq 1300)` → `if ($false -and $lastErr -eq 1300)`. The entire
    partial-privilege repair of an earlier turn could be short-circuited into dead
    code and its test stayed green, because the test asserted `1300` appeared in
    the source. **This was the worst result of the lap.**
  - `$isGzip = (...)` left in place beside `if ($false)` — the magic is still
    *computed*, so a regex for the assignment still matches, but nothing *decides*
    on it.
  - The all-failed branch re-pointed at `NO-KNOWN-DFCI-VARIABLE-PRESENT` while
    `'UNKNOWN'` stayed elsewhere in the file.

  All three tests now assert the **condition**: the `if (...)` clause is regexed
  out and `$false -and` / `$true -or` short-circuits are rejected, or the
  assigning statement is anchored with `index(...)` and the verdict is asserted
  inside a bounded window with `assertNotIn` for the wrong one. Harness now
  **6/6**. New static check **V-113** guards the three tokens involved (`1300`,
  `$isGzip`, `$dfciTotal`) — deliberately narrow, because a sweep for the same
  shape flagged **20** tests of which only **3** were real, and a rule that fires
  on 17 false positives is one a future maintainer learns to suppress.

### Fixed
- **The S2 firmware read could never have worked.** `GetFirmwareEnvironmentVariableW`
  was declared with `IntPtr pBuffer` while the call site passed a managed `byte[]`.
  PowerShell has no `byte[]`→`IntPtr` conversion, so **every** probe would have
  thrown before reaching the native function; the `catch` recorded `Unreadable`
  for all six variables and the detector would have reported `UNKNOWN` on every
  device forever. It was honest and useless at the same time — and `UNKNOWN` is
  precisely the verdict that sounds defensible enough never to be investigated.
  The parameter is now `[Out] byte[]` (LPArray). Two further defects of the same
  class were found while fixing it:
  - **Both privilege paths wrote through a value-type struct field**
    (`$tp.Privilege.Luid = $luid`). PowerShell returns a *copy* when reading a
    value-type field, so the write is discarded and `AdjustTokenPrivileges`
    receives `Luid = 0` — while still returning `TRUE`. A success-shaped failure;
    in the disable path it leaks `SeSystemEnvironmentPrivilege` for the life of
    the process. Both paths now build the inner struct separately and assign the
    whole field.
  - **A false claim in a comment**: an oversized buffer was said to "raise 122".
    The API returns 0 with `ERROR_INSUFFICIENT_BUFFER`; the comment now says so.
  Guarded by `FirmwareMarshallingTest` (4 tests, mutation **4/4**), which asserts
  the declaration/call-site contract — parameter count, parameter *types* versus
  the argument expressions — because with no `pwsh` in the sandbox a signature
  mismatch is a permanently dead branch that no test can observe at runtime.

- **A mutation harness reverted a committed fix (PB-0075, recurring).** After the
  privilege work was added, `run.py` restored a snapshot taken *before* it, so
  V-026 failed again on code that had been correct. The harness now snapshots at
  run time, asserts `count == 1` per pattern, and verifies the restored file
  equals the file it captured.

- **S1-04: two defects in the per-GUID EnterpriseMgmt task probe, neither of them
  the one the coverage row named.** Writing the missing test found (a) the task
  path written as a **literal** while `$script:EnterpriseMgmtTaskRoot` (SRC
  R-0015) sat 1,100 lines above — a traceability break at the call site that
  mattered, invisible to a test that only asserted *some* correct `-TaskPath`
  existed; and (b) `-ErrorAction SilentlyContinue` **inside** the `try`, which
  made the `catch` unreachable, so a **failed** enumeration produced an empty
  array, then `$false`, and the report said "no task installed" about a task
  store it never read. The probe is now three-valued — present, absent, and
  **UNKNOWN** (`$null`), with `-ErrorAction Stop` so the failure is catchable.
  The coverage `test` cell is `EnrollmentTaskProbeTest` (4 tests), mutation-tested
  4/4.
- **`Get-MmpcChannelState` mislabelled a registry check as a task folder.**
  `MmpcTaskFolderPresent` was assigned from `Test-Path` of
  `HKLM:\SOFTWARE\Microsoft\Enrollments\{linkedId}` — a registry key, not a
  scheduled-task folder. Renamed `LinkedGuidKeyPresent`, because a field whose
  name disagrees with its value makes a correct computation read as a wrong fact.

### Changed
- **S1-07 Declared Configuration widened, and left PARTIAL on purpose.** R-0029
  establishes first-party that WinDC requires a separate linked OMA-DM enrollment,
  that the refresh task runs **every 4 hours by default**, and that the cadence is
  controllable through
  `./Device/Vendor/MSFT/DeclaredConfiguration/ManagementServiceConfiguration/RefreshInterval`.
  The detector therefore reports **configuration intent** (the URI, the default)
  and leaves `DcRefreshAppliedValue` **`$null`** with `IsPartialRead = $true`: no
  primary source publishes where the device stores the *effective* interval, or
  the DCv1/DCv2 cache paths. The applied cadence is observable only through the
  MDM Bridge Policy surface (S1-10). `DeclaredConfigurationTest` (4 tests) pins
  that the documented default is never promoted to a measured value.

### Coverage
- **§8 S1 EXIT criterion MET.** 19 rows: **0 without a detector, 0 without a
  test** (was 0 / 2). S1-07's PARTIAL status is a *sourcing* limit recorded in its
  `unsourced` list, not an untested row.

### Added
- **S1-17 rogue-device / device-code artifacts — the last S1 row without a
  detector.** `Get-RogueDeviceArtifactSurface` matches **first-party tool default
  filenames**, not the contract's file extensions: `.roadtools_auth`, `roadtx.prt`
  and `devicename.pem/.key` (R-0027), plus GraphSpy's `~/.gspy/databases` state
  directory (R-0028). `.pem/.key/.json/.pfx` are shared with certificate stores,
  SSH keys and app settings, so an extension scan returns a list nobody can act
  on — and a detector that cries wolf is ignored when it matters; `.json`/`.pfx`
  are **not** implemented and a test asserts their absence. The coverage limit is
  **named, not hidden**: both tools write relative to their working directory, so
  the location is unbounded by design, `IsPartialRead` stays `$true`
  unconditionally, and a clean result reads *"NOT IN THE ROOTS SEARCHED, which is
  not the same as no artifacts"*. **Content is never read** — these files *are*
  credential stores, so the detector records path/size/mtime/SHA-256 only, sets
  `ContentRead = $false`, and a test forbids `Get-Content`/`ConvertFrom-Json`/
  `sqlite`/`Select-String`. Unsourced device names (`iAuthFlow-Device`, `^MH-`,
  `^DESKTOP-`) are deliberately **not shipped** (§7.4). `RogueDeviceArtifactTest`
  (9 tests), mutation-tested **15/15**.
  **Every one of the 19 S1 rows now has a detector.**

- **S1-16 provisioning packages and the MDM diagnostic channel.**
  `Get-ProvisioningSurface` inventories the **four documented** `.ppkg` engine
  folders and reads the `DeviceManagement-Enterprise-Diagnostic-Provider/Admin`
  channel as **metadata only**. A package in `C:\Recovery\Customizations` is
  re-applied at every boot and one in `%ProgramData%\Microsoft\Provisioning` keeps
  being processed past OOBE, so both are persistence surfaces rather than
  leftovers (R-0024). Only event IDs **75/76** carry a Microsoft-published
  meaning; every other ID is counted `UNRECOGNISED` rather than glossed from the
  widely-copied 404/813/814/900 table that no retrieved Microsoft page confirms.
  No 75 and no 76 is Microsoft's documented third state — autoenrollment never
  *triggered* — and stays three-valued. Event **messages** are never read (§17.2).
  Deliberately **not** implemented: `HKLM\SOFTWARE\Microsoft\Provisioning\
  PackageLocations`, the undocumented tree that wires the folders together and
  rests on a single non-Microsoft source that says so itself (R-0026) — a test
  asserts the absence, because guessing at a persistence surface is worse than
  naming where you stopped. `ProvisioningSurfaceTest` (15 tests),
  mutation-tested **18/18**.
- **S1-10 MDM Bridge policy surface.** `Get-MdmPolicySurface` inventories
  `root\cimv2\mdm\dmmap`, separating `./Vendor/MSFT/Policy/Config` (what the
  server **requested**) from `./Vendor/MSFT/Policy/Result` (what was **applied**)
  into two counts that are never summed, and recording property *names* only — a
  value can carry a tenant id, URL, thumbprint or path (§17.2). The design argues
  against its own output: an unreachable namespace is `UNKNOWN`, zero instances
  is a **partial** read, and both say *not an unmanaged device* in words.
  `IsPartialRead` defaults to `$true` and is cleared only by a read that actually
  produced instances. `MdmPolicySurfaceTest` (9 tests), mutation-tested **14/14**.
- **`Test-IsSystemContext`** — one shared derivation of the "which partition am I"
  question, now used by both S1-15 and S1-10. Two copies would drift and the
  detectors would disagree about which partition they sampled.
- **S1-19 MDM/MENROLL/MREGISTER error-code table.** `Get-MdmTaskResultClass` now
  recognises **four** facilities, not two: `0x8018xxxx` MENROLL (*enrollment*),
  `0x8019xxxx` MREGISTER (*registration*), `0x82ACxxxx` OMA-DM and `0x0004xxxx`
  Task Scheduler, plus the action's own exit code. Microsoft documents
  `MREGISTER_E_*` only to `0x8019000E`, so `0x80190190` — a code the contract
  itself cites — is reported `MREGISTER-UNRECOGNISED` rather than given a name.
  An unknown **high-bit** code is now `HRESULT-UNRECOGNISED`, never
  `ACTION-NONZERO`: `LastTaskResult` cannot distinguish an API failure inside the
  action from the action's own exit code, so calling it the latter sends a reader
  to the wrong documentation (R-0019). Mutation-tested **7/7**.
- **S1-05 MDM push channel.** `Get-MdmPushTaskState` + `Get-MdmTaskResultClass`
  inventory `PushLaunch`/`PushRenewal` per EnterpriseMgmt enrollment folder, the
  `EnterpriseMgmtNonCritical` retry queue, and `dmwappushservice`. Result codes are
  classified **by value against sourced tables**, never by zero-ness: `0x82AC0204`
  is `QUEUED-NOT-FAILED`, arrives **signed** as `-2102656508` (Int32) and is masked
  before comparison. Every undocumented `0x82ACxxxx` code is `OMADM-UNRECOGNISED`
  for a human to look up; only the published `MENROLL` family sets
  `FailurePerSourcedTable`. An absent task gets a **named cause**
  (`SERVICE-DISABLED` / `SERVICE-MISSING` / `NO-ENROLLMENT-FOLDER`) or is left
  explicitly unexplained, and is stated in the output to be *not evidence of a
  working channel*. No task started, registered or deleted; no service started or
  stopped; no sync triggered. `MdmPushTaskTest` (14 tests), mutation-tested
  **17/17**.
- **V-110** — every playbook entry must carry a §6.2 status. `playbook.py apply
  ADD` now defaults to `ACTIVE`.
- **S1-15 Windows Hello for Business credential surface.** `Get-NgcKeyState`
  inventories the PassportForWork policy (CSP and GPO), the per-user Hello state
  (`NgcSet`, `KeySignTest`, `CanReset`, `AzureAdPrt`) from an already-parsed
  `dsregcmd` result, and service state **split by expected resting state** —
  `NgcCtnrSvc` and `WbioSrvc` are trigger-started, so `Stopped` is normal for them
  and a fault only for `NgcSvc`/`KeyIso`. No key export, no container deletion, no
  policy write-back, no `dsregcmd` invocation. `NgcKeyStateTest` (15 tests),
  mutation-tested **16/16**.

### Fixed
- **A mutation harness silently reverted committed work (V-111).** The S1-16
  harness snapshotted the PoC to `/tmp` before the live-S1 wiring was added, and
  its final restore wrote that stale copy back over the file. Nothing failed —
  the tests exercised the earlier function and `records.json` matched the file as
  it then was — so the only signal was an unexplained dirty file after the
  verification loop. `check_no_post_run_revert` now fails when a digest-pinned
  file reproduces an **earlier commit's** blob, which is the revert signature;
  merely differing from HEAD is ordinary uncommitted work and must not trip it.
  Mutation-tested both ways.
- **A false claim in S1-05's push-channel note.** It said a `Stopped`-but-not-
  `Disabled` service *"is trigger-started, so stopped at rest is normal"* — an
  inference drawn from the **absence of `Disabled`**, with no `TriggerInfo` read
  anywhere in the file. Trigger start is not observable through `Get-Service` at
  all, so the sentence asserted a fact the detector never measured. The branch
  now requires `PushCanRest = $true` from a registry read, with a third branch
  reporting `UNKNOWN` when the trigger state cannot be read. Both new fields are
  three-valued: `[bool]$null` would have turned "unreadable" into the positive
  claim "not trigger started".
- **A guard that asserts a token EXISTS has not tested the behaviour.**
  Four mutants survived the first matrix for S1-10 and every one was the same
  defect: `$isResult = $true` (a *request* counted as an *applied record*), the
  partition interpolation replaced by a constant while the word "partition"
  stayed in the note, the two node-path constants swapped with both strings still
  present, and `return $true` prefixed before the identity read so the SID checks
  remained but were unreachable. Fifth appearance of this family here (PB-0068).
- **Seven hand-escaped regexes over PowerShell text, none of which matched.**
  Raw-string `\\$` is an escaped backslash plus an end anchor. Caught only
  because each test's *first* assertion happened to be positive — a silent
  zero-match is invisible under `assertNotIn`/`assertFalse`, which is most guard
  text in this repo. Literal `assertIn` or `re.escape()` from now on (PB-0065,
  repeated within one session).
- **A defect shipped last turn: `0x80190190` was reported as a program exit code.**
  Facility `0x19` is the *registration* family, and the classifier had no branch
  for it, so the contract's own cited code fell through to `ACTION-NONZERO`. The
  turn that shipped it was headlined "classify by value, never by sign" and no
  test named an unknown facility — the guard existed, the coverage did not.
- **The contract's error-code list contains two arithmetic/logic defects.**
  `2149056522 == 0x8018000a` exactly, so §8 S1 lists **one** code twice under two
  different meanings ("already-enrolled-elsewhere" and "stale enrollment blocks
  the autoenroll task"). And `0x80180014` is glossed "Device Association Tag is
  not valid" when Microsoft defines it as `MENROLL_E_DEVICENOTSUPPORTED`
  ("platform or version is not supported — upgrade the device"). Surfaced per
  §5.1 and **pinned by test** so neither reading can be re-imported.
- **A false claim in a comment is invisible to every scan that strips comments.**
  Mutation N7 put the contract's invented `0x80180014` meaning in a comment and
  survived all `code_only()`-based scans — prose is exactly where claims live.
  The first fix then passed the mutant because its retraction allowance matched
  the word "not" inside "is *not* valid" (PB-0066).
- **The contract's "queued, not failed" warning invites the bug it warns about.**
  `0x82AC0204` is not a Task Scheduler constant: every `SCHED_S_` success code
  begins `0x0004` and the scheduler's queued code is `0x00041325`. It is an OMA-DM
  client code surfacing as the task exit code, and being error-**shaped** it cannot
  be told from a failure by sign or by a non-zero test — the two shortest
  implementations both misreport every healthy, throttled device. Recorded as
  R-0017 and PB-0063.
- **`playbook.py ADD` wrote entries with no `status`, and nothing noticed.**
  `state.py` happily printed `62 ACTIVE/65`; the three entries were counted in the
  total and invisible to every ACTIVE-filtered view. Field checked only when
  present ⇒ an entry that never had it passes. V-110 now enforces the enum.
- **The contract is wrong about where NGC keys live, and now says so out loud.**
  §8 S1 names `HKLM\SOFTWARE\Microsoft\Cryptography\Ngc\*`; Microsoft states
  *"There are no physical containers on disk, in the registry, or elsewhere."*
  Implementing the path literally would probe a non-container and report **"no
  Hello keys" on every healthy device** — a false negative that reads as a clean
  result. `Get-NgcKeyState` still probes the contract path and reports its absence
  as **EXPECTED** with the source cited in the operator-facing text. Per §5.1 the
  conflict is surfaced, not silently resolved: **Q-4** in `MAINTENANCE.md` asks a
  human to either correct the contract or demonstrate a build where the path
  exists. PB-0062 records the general rule — a path written into the contract is a
  *claim*, not an evidence record.
- `_PsFunctionAssertions.code_strings_stripped()` strips comments **and string
  literals** before forbidden-API scans. A detector that puts its warnings in
  strings — "certutil -DeleteHelloContainer is a gated human action" — contains
  every forbidden name in text the operator is meant to read. Fourth sighting of
  the same trap (PB-0054/PB-0060).
- A SYSTEM-context read now **downgrades** the per-user Hello state to UNKNOWN
  instead of returning a value that describes the SYSTEM context.
- Coverage matrix: no-detector **6 → 5**, no-test **8 → 7**.

### Added
- **S1-14 PRT / WAM sign-in cache inventory.** `Get-PrtWamState` enumerates the
  WAM/TokenBroker cache (`<profile>\AppData\Local\Microsoft\TokenBroker\Cache`),
  the CloudAP cache, TPM protection (`Win32_Tpm`) and the `AzureAdPrt` field from an
  already-parsed `dsregcmd` result — file **counts and timestamps only**. It reads
  no cache contents, calls no crypto or token API (`CryptUnprotectData`, the
  ProofOfPossession COM interface), never invokes `dsregcmd` and makes no network
  call. `PrtWamStateTest` (12 tests), mutation-tested **17/17**.
- **R-0013 records that both halves of the naive verdict are wrong**, which is why
  this detector is an inventory rather than a reader. Microsoft states a PRT is
  *"an opaque blob … whose contents aren't known to any client components"*, and
  it is useless without a session key that a working TPM never releases — so
  **presence is not usable remote access**. And a signed-in user's live PRT sits in
  LSASS, not in a readable file — so **absence of a cache file is not absence of a
  PRT**. Both negatives are asserted in the operator-facing `Note`, not just the
  docstring, and both have their own test.
- `_PsFunctionAssertions.code_only()` strips `<# #>` blocks and `#` lines before
  any forbidden-API scan. A detector that documents what it *refuses* to do
  contains every forbidden name in that prose, and three tests failed on the
  prohibition before this existed (PB-0060).
- Coverage matrix: no-detector **7 → 6**, no-test **9 → 8**. Remediation is **GATED
  and not implemented** — cloud-side session revocation is the only action that
  actually settles a PRT, and local code cannot perform it.

### Fixed
- **The substrate was lying while the validator was GREEN.** A stabilization turn
  found five false statements that no check covered: `HANDOFF.md` carried two
  `last green:` lines, the older naming a commit five turns stale, and ran 24/20
  lines; `MAINTENANCE.md` claimed 14 row-gaps (actually 9), 187 tests (198), an
  empty `RESEARCH.jsonl` (12 claims) and a DRIFT history ending at turn 3 (21);
  `validation/records.json` claimed 41 checks, 187 tests, a stale PoC digest, and
  a `guards_summary` disagreeing with `GUARDS.json`. Four checks now make each
  class machine-caught, mutation-tested **16/16**:
  - **V-106** — a claim may not carry `status: VALID` past its `expires_on`.
    `R-0004` had been expired since 2026-03-04 and still read VALID.
  - **V-107** — STATE-INDEX numbers must match the repository (gap count, test
    count, "RESEARCH empty", DRIFT currency), with a required line for the gap
    count rather than a silent pass.
  - **V-108** — `HANDOFF.md` single-valued per key, ≤20 lines, and the named head
    must be an **ancestor of HEAD within one commit** — resolve-only was not
    enough, a real-but-stale SHA walked straight past it.
  - **V-109** — `records.json` digests, check count, split, test count and guard
    summary must describe *this* repository; the only check that accounts for
    itself, so it compares against the tally that holds **if it passes**.
- `R-0004` status corrected `VALID` → `EXPIRED` (it backs no `# SRC:` constant).

### Changed
- `MAINTENANCE.md` rewritten from live state: STATE-INDEX, PLAN-THIS-LAP,
  IMPLEMENTED-VS-CLAIMED, DRIFT (all 22 turns regenerated from the ledger),
  RESEARCH-SNAPSHOT and LAB-READINESS now describe the repository that exists.
- `HANDOFF.md` rebuilt whole from the §5.4 template rather than patched.

### Added
- **S1-09 MDM management certificates.** `Get-MdmCertificateInventory` opens
  `LocalMachine\My` **ReadOnly** and matches **both** issuing CAs - the classic
  `Microsoft Intune MDM Device CA` and the MMP-C
  `Microsoft Intune Device Management Device CA`. A single-issuer matcher is a
  **false negative** on the second management channel, and a device can hold both
  (`BothChannelsConfig`). Per certificate it records SHA-256 of the thumbprint and
  subject, `NotAfter`, `Expired` and `HasPrivateKey` - a certificate without a usable
  private key authenticates nothing, so presence alone is never "healthy". No key
  material is read or exported and no raw thumbprint is emitted. The enrollment key
  is cross-referenced via `DMPCertThumbPrint` / `SslClientCertReference`, so a
  certificate that is present while the enrollment points elsewhere surfaces as
  `ThumbprintMismatch`. `MS-Organization-Access` is counted and skipped **before**
  matching: deleting it breaks Entra device authentication. An unopenable store
  reports UNKNOWN, never "no certificates"; an empty match never means "unmanaged".
  `MdmCertificateTest` (10 tests) plus `probe_literal_rhs` for fields computed inside
  the return literal; mutation-tested **13/13**. Matrix: no-detector **8 -> 7**,
  no-test **10 -> 9**. Remediation is **GATED and not implemented** - deleting an MDM
  certificate is a re-enrollment with duplicate device records, not a repair.
- R-0012 records the issuer split, the `LocalMachine\My` / `CurrentUser\My` store
  placement, the enrollment-record wiring, and the `MS-Organization-Access` warning.
  **Known limit:** the two issuer CNs rest on community write-ups plus the CSP node
  structure; no Microsoft page retrieved states the CN literals, and if they are wrong
  the detector silently matches nothing. Still **L0 on behaviour** - `X509Store` has
  never been opened on Windows.
- **S1-08 Intune Management Extension detected.** `Get-ImeChannelState` probes four
  independent witnesses - service name/status/start type, install dir plus agent exe, log
  dir plus log-file inventory, and the `HKLM` config key - plus the `\Microsoft\Intune`
  health task. Log **contents are never read** (`AgentExecutor.log` records PowerShell
  executions); files are hashed and sized only. `ImeChannelTest` plus a shared
  `_PsFunctionAssertions` probe helper; mutation-tested 11/11. Matrix: no-detector
  9 → **8**, no-test 11 → **10**.
- R-0011 records that Microsoft **removes** the IME when the device is no longer
  managed, so a running IME contradicts a claim that management ended. The detector
  says so explicitly, and a test binds that branch to the real status check.
- **S1-12 multi-account work/school bindings.** `Get-WorkplaceJoinInventory`
  enumerates the machine `WorkplaceJoin` and `CloudDomainJoin\JoinInfo` scopes and,
  optionally, the per-user `JoinInfo` / `TenantInfo` / `AAD\Storage` scopes; hashes
  every subkey name; and reports a tenant-hive mismatch when the two hives share no
  tenant. Read-only: R-0010 notes a blind delete forces re-registration and can
  strand authentication. `WorkplaceJoinInventoryTest` (8 tests), mutation-tested 10/10.
  Coverage matrix: CONST-only 3 → **2**, no-test 12 → **11**.
- R-0010 records two facts that shaped the design rather than decorating it. Windows
  caps Entra accounts at 3 per user session, so a binding **count is not a verdict** —
  1 does not prove single-account. And MS-Organization-Access certificates are issued
  to all join types with a 10-year lifetime, so deleting one forces re-registration.
- **S1-13 `dsregcmd /status` parsed from saved output.** `ConvertFrom-DsregStatus`
 reads the 14 contract identity fields, classifies the join state, hashes `TenantId` /
  `TenantName` instead of emitting them, flags SYSTEM-context captures as untrusted,
  and reports absent fields as absent rather than healthy. The command is **never
  invoked**: R-0009 records that `DeviceAuthStatus` "requires network connectivity to
  Microsoft Entra ID under the system context", so running it can dial the hostile
  tenant. New `V-105` fails the build on any invocation. `DsregStatusTest` (8 tests).
- R-0009 also records that a present `MdmUrl` appears whenever the tenant has
  auto-enrollment configured "even if the device itself isn't managed", so it is read
  as tenant configuration and never as proof of management. Coverage matrix:
  no-detector 10 → **9**, no-test 13 → **12**.
- **S1-06 MMP-C second channel detected.** `Get-MmpcChannelState` reads the
  `LinkedEnrollment` subkey on each classic enrollment (`EnrollStatus`, `LastError`,
  `MMPCLocked`, `LinkedEnrollmentId`, `DiscoveryEndpoint`), classifies the linked
  discovery host, and checks the linked GUID is a real enrollment key. Registry
  records gain `MmpcLinked` / `MmpcEvidence`. A linked enrollment that survives the
  classic one being cleared is an active management channel, which S1-A1 could not
  see at all. New claim **R-0008** (INFERENCE, L2) records that the registry value
  names and the 4-hour cadence are community-reverse-engineered, not
  Microsoft-published, so `LastError` is recorded verbatim and never compared.
  `MmpcChannelTest` (6 tests) plus a dual-enrollment fixture record. Coverage
  matrix: no-detector 12 → **10**, no-test 14 → **13**.
- **S5 emission implemented** (`Implemented = $true`): `Read-BlockRules`,
  `Get-NrptPlan`, `Write-CollateralChecklist` and the `'S5'` phase body. Emits
  NRPT rules from `data/block-rules.json` only for rules that are `emittable`,
  not `WITHDRAWN`, and carry a namespace. Journals **before** the write with the
  prior value, verifies by read-back, and reports a failed read-back as failure.
- `-BlockRulePath` and `-PlanOnly` wiring so the rule set is a parameter, not a
  hardcoded path, and `-PlanOnly` enumerates without writing.
- `V-101`: implemented phases must have switch branches, and the PoC must contain
  **no** outbound-capable call — enforced mechanically, not trusted.
- `tests/test_emit.py` (13 tests): disposition logic mirrored in Python, plus
  source assertions for read-back, journal-order, and the network ban.

### Added
- **`docs/S1-COVERAGE.md`** — the §8 S1 EXIT coverage matrix, as a projection of
  `docs/s1-coverage.json` rendered by `tools/s1_coverage.py`. 18 rows: 12 with no
  detector at all, 2 holding a path string never queried, 14 without a test. The
  EXIT condition is **not met**; the document exists to make that auditable
  instead of arguable.
- `V-104`: the matrix is current against its data source, every named test
  resolves to a real file and function, no row claims evidence above L0 while
  `lab_attestation` is null, and a `NONE` detector may not borrow a test.
  Mutation-tested 5/5 with regeneration between mutation and validation.
- `tests/test_enrollment_fixture.py::CoverageMatrixTest` (4 tests): matrix
  non-trivial, named EXIT artifacts all present, projection current, no evidence
  claim without attestation.

### Fixed
- **`assertIn("FieldName", fn)` is vacuous** when the function initialises every
  result field in a `[pscustomobject]` literal - three mutations escaped. Fifth instance
  of the class, so the fix is a shared `probe_rhs` helper that matches the producing
  expression and rejects initialisers (PB-0054). The helper itself had a defect
  (accepted `= 0`), found by mutating it.
- **A test searched the whole function for a hash call that must hold at two
  sites**, so de-hashing the machine loop still passed while the user loop satisfied
  the regex (PB-0053). Now bound per accumulator; each site mutated independently.
- **Pre-existing runtime bug**: `Get-RedactedUpnFingerprint` called
  `Get-StringSha256 -Value`, but the parameter is `-Text` — a StrictMode error that no
  source-reading test could catch.
- **V-105 caught five real invocations but missed a quoted exe path** behind a call
  operator, then fired on its own docstring once split into two rules; both comment
  forms are now stripped and it is mutation-tested 8/8 including three true negatives.
- **Three of eight parser mutations escaped** because `DsregStatusTest` asserted
  vocabulary (field names, string literals) rather than the assignment carrying the
  behaviour. Each is now bound to its expression (PB-0052).
- **HANDOFF.md was 22 lines against the §5.4 cap of 20** and carried two
  `open blocker:` lines where the schema allows one. Two traps merged, blockers
  combined; the earlier note recording it at the cap was wrong.
- **A negative test that grepped four forbidden phrasings let a fifth through.** The
  `LastError` guard is now an allowlist - the token may appear only as a bare read or
  a comment (PB-0049). Mutation-tested 7/7.
- **The matrix's own first draft borrowed a test it had no right to.** S1-17
  (rogue-device artifacts) was listed with `tests/test_secret_matrix.py`, which
  guards output *redaction*, not artifact *detection* — a detection row cannot
  borrow a hygiene test. V-104 caught it while the row still claimed
  `detector: NONE`. Corrected to no test.
- **A mutation matrix that tested one rule five times.** All five V-104 mutations
  also made the generated markdown stale, so the staleness rule fired first and
  the four semantic rules never ran (PB-0048). Re-run with regeneration between
  mutation and validation: each rule then fired on its own message.

### Added
- `V-103`: every return path of a function must yield the same `[pscustomobject]`
  shape, and every `$var.Field` a caller reads must be produced by the function
  that last assigned `$var` (source-ordered walk). Mutation-tested 5/5, including
  the original bug reverted three independent ways.
- `tests/test_enrollment_fixture.py::ReturnShapeTest` (3 tests): object shape
  matches consumer access; S1 cannot report `NOT RUN` and then `OK`.

### Fixed
- **S1's fixture replay path threw on every use.** `Read-EnrollmentFixture`
  returned `Ok`/`Reason`/`Records` while the S1 branch read `$src.RootPresent`
  and `$src.Note`. Under `Set-StrictMode -Version Latest` a missing property is a
  terminating error, so `-EnrollmentFixturePath` failed at the status line
  immediately after a successful parse. No test saw it: the tests inspect the
  fixture *file*, which carries both fields correctly (PB-0044). All four return
  paths now carry the same shape.
- **S1 reported two verdicts for one phase.** With the enrollment root absent it
  printed `NOT RUN` and then fell through to an unconditional `OK`, because the
  success path did not know the inventory had failed (PB-0045). The failure
  branch now returns.
- **`V-103` needed four corrections before it could catch the bug it was written
  for** (PB-0046): an indent-sensitive key regex examined 1 of 6 candidate
  functions; `[^}]*` truncated on a string containing `}`; a majority-shape
  comparison missed the case where the corrupted returns were the majority; and
  shape parity alone cannot see a uniformly wrong shape. Each intermediate
  version looked reasonable and passed on the exact mutation it existed to catch.

### Added
- **`docs/RUNBOOK-LAB.md`** — §11.4 as a human-executable procedure: T0
  authorization hash, T1 baseline capture, T2 network isolation, T3 `-WhatIf`
  with a mutation check, T4 audit, T5 apply with independent verification,
  T6 reboot re-verify, T7 containment proof, T8 the ten-line functional
  regression checklist, T9 evidence bundle, T10 **rollback rehearsal**, T11
  residual state. This is the only path from L0 to L4 that does not depend on
  the agent, and it raises no evidence level until a human runs it.
- `V-102`: the runbook must name every emittable and every withdrawn rule, carry
  the reversal command, acknowledge the `NOT RUN` collateral lines, and check
  `Get-DnsClientNrptPolicy -Effective`. Labelled `HEURISTIC` in its own output —
  it proves identifiers are mentioned, never that the procedure is correct.

### Fixed
- **A mutation harness that lied about the check it was testing.**
  `.replace(old, new, 1)` on a token occurring six times removed one and
  reported five escapes; five of six "failures" were the harness, not the check
  (PB-0042). Separately, one real escape licensed *deleting* a vacuous `T10`
  token test rather than adding a stricter grep — renaming a section heading is
  not a defect (PB-0043). V-102 mutation-tested 7/7 after both corrections.

### Added
- `V-101` assertions for the S5 mutating path: exactly one `$PSCmdlet.ShouldProcess`
  gate may exist in the file, `S5` must stay `Mutating = $true`, every optional
  field `Get-NrptPlan` reads must be property-guarded, and `Read-BlockRules` must
  refuse an emittable rule with no collateral budget. Mutation-tested 8/8.
- `tests/test_block_rules.py::PlanEmittabilityTest` (4 tests): emittability and
  describability must be the same predicate.

### Fixed
- **A phantom confirmation gate.** `Invoke-Phase` called
  `$PSCmdlet.ShouldProcess`. It has `[Parameter()]` attributes, so it *is* an
  advanced function and `$PSCmdlet` is non-null, so the call looked valid — but
  `ShouldProcess` is only wired when the function's own `CmdletBinding` declares
  `SupportsShouldProcess`, which it does not. `S5` is `Mutating = $true`, so the
  driver had already gated the whole phase at `ConfirmImpact = 'High'`; the inner
  gate would at best prompt twice and let an operator decline half a plan (PB-0038).
- **StrictMode-terminating property reads.** `Get-NrptPlan` read `$r.purpose`,
  `$r.breaks_if_wrong`, `$r.rollback` and `$r.collateral` bare under
  `Set-StrictMode -Version Latest`, while `Read-BlockRules -BlockRulePath` accepted
  a hand-written rule set omitting any of them — so a rule set with no collateral
  budget would crash the run at the moment it tried to describe the block's blast
  radius. All four reads are now guarded, and `Read-BlockRules` refuses such a rule
  outright (PB-0039).
- **Two unsound checks inside the fix for unsound checks.** The new
  collateral-budget assertion tested for the identifier `missingBudget` rather than
  `if ($missingBudget.Count -gt 0) {` — PB-0035 repeated one day later; and the
  `ShouldProcess` assertion sliced the file on a token that also matched the
  slice's own delimiter, producing an empty region that could never contain the
  fault, so it passed every mutation. Both replaced with whole-file counts and
  literal conditions, then mutation-tested 8/8 (PB-0040).

### Fixed
- **A validator that matched a keyword instead of a guard.** V-101's first
  version searched `Read-BlockRules` for the string `emittable`; the mutation
  matrix replaced `if ($withdrawn) {` with `if ($false) {` and it still passed
  (PB-0035). V-101 now asserts the guard conditions themselves.
- **Unreachable phase body.** The `S5` registry edit silently matched nothing, so
  the body existed, parsed, and would never have run (PB-0037). Caught only by an
  explicit registry assertion; V-101 now checks the pairing.

### Added
- `R-0005`–`R-0007`: sourced endpoint claims (Intune endpoint sets 56 and 163,
  device-code verification URI) with URLs, quotes, and expiry.
- `BR-004`: wildcard block of `*.dm.microsoft.com` — the documented MDM channel —
  with five collateral assertions including a certificate-revocation check.
- `docs/COMPANION-ACTIONS.md`: the §17.3 matrix plus item 10, the Conditional
  Access control that is the *only* thing that stops device-code phishing
  locally-inexpressible by design.

### Changed
- `BR-001` (`login.microsoftonline.com`) is now `emittable: true`, sourced to
  R-0005, with its collateral rewritten to state that it blocks **every** tenant
  including the owner's own.

### Fixed
- **`BR-002` was wrong, not just unsourced.** It blocked
  `enrollment.manage.microsoft.com`, which is not a row in Microsoft's endpoint
  table at all — the documented MDM channel is the wildcards
  `*.manage.microsoft.com` and `*.dm.microsoft.com` (set ID 163). The rule would
  have measured as applied while leaving enrollment, check-in and reporting wide
  open (PB-0033). Withdrawn and replaced by `BR-004`.
- **`BR-003` is inexpressible, not merely unverified.** `microsoft.com/devicelogin`
  is a *path* on `microsoft.com`; NRPT resolves names, not paths. Blocking the
  host would destroy the Microsoft web estate and still not stop the flow
  (PB-0034). Withdrawn.
- Withdrawn rules now must be *inert*: `WITHDRAWN`, no namespace, never
  emittable, with a reason citing the R- id that caused it (PB-0032). V-100 and
  `test_block_rules.py` both reject the half-state.
- V-100 escape found by mutation: an emittable rule with **no namespace** passed.

### Added
- `data/block-rules.json` (S5): containment rule schema with four layers ranked
  NRPT-first, and every rule carrying `purpose`, `breaks_if_wrong`, `scope_claim`,
  `rollback` and a collateral budget. **All 3 rules are `emittable: false`** —
  no research entry supports any endpoint hostname, so the set is a tested schema,
  not a shippable denylist.
- `tests/test_block_rules.py` (21 tests): field presence *and* specificity,
  required `allowed` collateral assertion, layer discipline, granularity defects,
  and provenance that must actually support the claim.
- `V-100`: structural floor for block rules, so a hand-added rule cannot skip the
  test suite.

### Fixed
- **Provenance that resolved an id and called it support.** The first version of
  the provenance test only checked that cited ids existed and were `VALID`; all
  three rules cited `R-0001`/`R-0002` — real entries about Graph enrollment typing
  and registry numbering that never mention an endpoint hostname — and every rule
  passed (PB-0030).
- **A collateral test that asserted only BLOCKED.** Proving a rule fires says
  nothing about what it destroyed; every rule now needs at least one `allowed`
  assertion (PB-0031).

### Added
- `Invoke-JournalReverse` + `Write-ReversalPlan` (S7/G-007): reverses a verified
  journal newest-first, refuses irreversible and non-restorable entries **by
  name with a reason**, and prints REVERSIBLE / NOT REVERSIBLE as two separate
  blocks (CI-6). `-Mode Rollback` now emits this plan instead of "NOT IMPLEMENTED",
  and states plainly that no store-level write exists yet.
- `V-099`: the journal model's transcribed field list must match the fields the
  PoC actually builds, **in order** — renames and reorderings both fail.
- `tests/test_poc_schema.py` (14 tests): byte-exact PoC-format journals,
  insertion-order canonicalisation, chain tamper detection, reversal ordering.

### Fixed
- **The reference model shared no schema with the real journal.** `tools/journal.py`
  used `prior`/`reversible` and key-sorted JSON; the PoC writes
  `prior_value`/`prior_value_restorable` and hashes `[ordered]` insertion order,
  so neither could verify the other's journals. Its tests passed because they
  only ever exercised itself (PB-0027 — PB-0025 repeated at the schema layer).
- `plan_reversal` ignored the `irreversible` flag and gave refusal reasons that
  did not explain why the entry could not be undone.

### Fixed
- **The rollback promise was false.** `Write-MutationPlan` printed
  "reverse-apply from journal" for every reversible phase, but `Add-JournalEntry`
  stored only `value_sha256` of the value *written* and no prior value — and a
  hash cannot be inverted. The journal now carries `prior_value`,
  `prior_value_kind` and `prior_value_restorable`; a secret stays hash-only
  (§17.2) and is therefore irreversible by construction, which the plan now
  says instead of promising a rollback.

### Added
- `tools/journal.py` — reference implementation of the journal (hash chain,
  prior-value capture, reversible apply/reverse, read-only plan).
- `tests/test_whatif.py` (G-006, PASSING) and `tests/test_rollback.py`
  (9 tests; the PoC-schema assertion is what exposed the defect).
- `PB-0026`: hash-chain verification cannot detect truncation of its own tail —
  every remaining link stays valid when the final entry is removed.

### Fixed (earlier)
- Drift could never reach 0: `state.py` inherited the previous turn's per-turn
  components, so one `false_claims` taxed every later turn and the §16.3
  completion condition was unreachable. Components are now classified
  `PER_TURN` vs `CUMULATIVE`; only balances carry forward.
- `V-062` reported §6.11 learning debt with an unconditional `PASS` — a gate
  that could not close. It now FAILS above the threshold.
- The first `V-075` read its pass condition from the module it was testing and
  passed with the cap raised to 500. The contract's 12 is now a literal in the
  checker, with synthetic over-cap, under-cap, and mixed-status data.

### Added
- `state.retrieve()` — §6.6 four-tier bounded retrieval (cap 12, status
  exclusion, deterministic tie-break), which previously existed only as prose.
  9 tests; 4 mutations caught.

### Fixed (earlier)
- `V-061` reported "every guard resolves" while four guards named test files that
  did not exist, including `G-005` which had been reported `FAILING` for several
  turns against a file never created. `V-078` now resolves every `PASSING` /
  `FAILING` guard target on disk; `PLANNED` guards must use a `pending:` prefix.
- `G-005` status corrected to `PASSING` (`V-080` was green all along); the
  unbuilt part split out as `G-005b` and implemented as an 18-test two-sided
  secret matrix that fails if a rule is dropped *or* if the deleted generic
  base64 rule returns.

### Fixed (earlier)
- Drift score was hand-typed and wrong: T04 recorded `4` where the §6.9 formula
  over its own components gives `6`, with `advisory_debt: 3` against a true
  PLANNED-guard count of `8`. `tools/state.py` now owns the formula and `V-097`
  re-derives every recorded total, so a hand-typed metric fails the build.
- The PoC referenced DFCI three times but never carried the §8 S2 non-unlock
  hazard warning. A plan-only listing can now not print without it.

### Changed
- **Retracted a seed claim that would have shipped as a wrong constant.**
  "DeviceEnrollmentType 14 = app-initiated account-add" is not supported
  (RESEARCH R-0003). Microsoft Graph's `deviceEnrollmentType` enum maps **7 =
  `windowsAutoEnrollment`** ("Add work account") and **14 =
  `azureAdJoinUsingAzureVmExtension`**. The registry value
  `HKLM:\SOFTWARE\Microsoft\Enrollments\{GUID}\EnrollmentType` is a **separate,
  unpublished numbering scheme** that Windows reads at runtime to select an
  enrollment — so a wrong constant does not mislabel a report, it aims a later
  mutating phase at the wrong enrollment. The refutation is now recorded in the
  PoC at the table itself, with `R-0003` as provenance.

### Added
- S1-A1 detector, audit-only: enumerates `HKLM:\SOFTWARE\Microsoft\Enrollments\{GUID}`,
  reports raw `EnrollmentType`/`EnrollmentState` verbatim, ProviderID, discovery
  **host only**, UPN as SHA-256 + length + domain (never the value), sibling-scope
  blast radius across 7 per-GUID paths, `EnterpriseMgmt` task correlation, and a
  `StaleCandidate` flag that carries its reasons rather than a verdict. Value 14 is
  labelled `UNRESOLVED`/`UNVERIFIED`. No mutation verb exists in the branch, and a
  test asserts that.
- `V-031` — independent PowerShell parse via `tree-sitter-powershell`. `pwsh` is
  absent here, so 830 lines of PoC previously had **no** syntax verification.
  Mutation-tested: unclosed brace / stray quote / dropped paren / broken
  here-string yield 1 / 1 / 3 / 7 error nodes. Degrades to `NOT RUN`, never `PASS`,
  when the parser is missing.
- `tests/fixtures/enrollment-inventory.synthetic.json` — 8 synthetic records
  (types 0/6/12/14/26/77/absent/`0x1a`), GUIDs obviously fake by construction.
- 12 more tests (30 total) covering fixture coherence, the hex-value path, and the
  absence of any mutation verb in the S1 audit branch.
- Playbook entries PB-0013 (refute a retracted claim where the code would encode
  it), PB-0014 (an oracle must be shown able to fail before its PASS counts),
  PB-0015 (a refused delta left on disk breaks every later replay). Guards
  G-021…G-023.
- `tools/validate.py` — canonical Linux validator, 25 checks, PASS/FAIL/NOT RUN,
  contract-clause mapping, honest oracle tiering (no `pwsh` → parse is NOT RUN).
- Learning substrate scaffolding: `agent/PLAYBOOK.jsonl` (6 entries),
  `agent/deltas/20261204T000000.json`, `agent/GUARDS.json` (15 guards),
  `agent/CONTRACT.sha256`, `agent/RESEARCH.jsonl`, `agent/TURNLOG.jsonl`.
- `validation/records.json` schema with all Windows/VM/UEFI domains `NOT RUN`.

- `tools/playbook.py` — deterministic, idempotent delta merger (ADD/BUMP/CONTEST/
  SUPERSEDE/RETIRE) with refusals for HIGH-unguarded retire, oracle/SRC removal,
  duplicate sig, unknown pid, and partial-batch atomicity. 12 entries rebuilt by
  replaying 3 deltas; the playbook was hand-seeded in earlier turns in violation
  of §5.5 and is now derived from its deltas.
- `tests/test_playbook.py` — 18 unittest tests (pytest is absent in the sandbox).

### Changed
- Generic base64-shape secret detection removed after it produced a false
  positive on camelCase identifiers; see PB-0001. Blob detection is not claimed.

### Fixed
- Silent-success write bug in the merger: `A if cond else B != C` parsed as
  `A if cond else (B != C)`, so an empty playbook was never written while the
  merger still reported success (PB-0010).
- `V-090` re-applied deltas against the live playbook, rewriting tracked state as
  a side effect of validation (PB-0011). Now replays in a temp copy.
- `V-096` compared the tree to git HEAD, so legitimate uncommitted edits looked
  like test damage. Now compares before/after the suite (PB-0011).
- The real-repo test rewrote `agent/PLAYBOOK.jsonl`; it now copies to a temp root.

`[Unreleased]` stays open: no S1 detector exists yet.
