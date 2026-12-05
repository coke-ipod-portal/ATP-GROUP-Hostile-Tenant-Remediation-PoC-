# MAINTENANCE archive & DRIFT roll — Lap 6 (turns 64–69, rolled at turn 70, S9 rollover to Lap 7)

Rolled from `MAINTENANCE.md` at Lap 6 → Lap 7 rollover (§5, §8 S9; `*drift*.md`
filename scanned by `V-107`).

## LAP 6 OUTCOMES (turns 64–69)

- **Turn 64 [DONE · S9 Lap 5 Wrap & Lap 6 Rollover]:** Archived Lap 5 in
  `archive/MAINTENANCE-lap-5.md` & rolled turns 59–63 DRIFT; synced `README.md`
  with `KB5132953` (`R-0075`); seeded Lap 6 (`L6-01`..`L6-05`); added
  `Lap5WrapParityTest` (+6 -> 735 tests OK, 6/6 mutation); `PB-0141`, `G-115`.
- **L6-01 [DONE · turn 65 · S7 / §8 S7 EXIT READY]:** Added
  `Test-JournalInstallationBinding` wired into `Rollback`/`Resume` (fail-closed
  `REFUSED` + `exit 4` on foreign machine/tool/version/tenant),
  `verify_installation_binding` & `reverse_journal_bound` in `tools/journal.py`,
  and `tests/test_s7_rollback.py` (+16 -> 751, 8/8 mutation) proving 4-axis
  foreign-journal refusal, multi-store newest-first byte-identical rollback
  symmetry, mixed irreversible/secret refusal, and `-WhatIf` split; ran Turn-65
  §6.10 falsifiability calibration on `PB-0024`; `PB-0142`, `G-116`.
- **L6-02 [DONE · turn 66 · S8 / Playbook `STABLE` Compaction]:** Added
  fail-closed `STABILIZE` (single `pid` or batch `pids`, refusing empty/pending
  guards or non-`ACTIVE`), `REACTIVATE`, and `active_bytes` to
  `tools/playbook.py`; extended `V-110` in `tools/validate.py` with §6.5
  `STABLE`/`REJECTED`; merged `agent/deltas/20261204Tao0000.json` stabilizing
  112 guarded Lap 1–3 entries (reducing `ACTIVE` 219.8 KB -> 43.4 KB <= 64 KB
  cap, 0 deleted); added `StableCompactionTest` (+10 -> 761, 8/8 mutation);
  `PB-0143`, `G-117`.
- **L6-03 [DONE · turn 67 · S8 / CI & Machine-Derived SITREP]:** Added
  `tools/sitrep.py` (§13.0 6-line SITREP + `--ci-gate` zero-step/zero-check
  runner-blocker detector), `.github/workflows/ci.yml` (`fetch-depth: 0`,
  `state.py` + `sitrep.py` + `validate.py`, `if: always()` `--ci-gate`), and
  `SitrepAndLinuxCiTest` (+7 -> 768 tests, 6/6 mutation); synced `HANDOFF.md`
  `head` to `c127a2e` resolving `V-108`; `PB-0144`, `G-118`.
- **L6-04 [DONE · turn 68 · R-Cycle / Lap 6]:** Rotated 5/8 `2027-01-03` claims
  (`R-0076`..`R-0080` -> `R-0043`, `R-0047`, `R-0048`, `R-0060`, `R-0071`),
  corroborated `468`-device ROADtools/GraphSpy campaign (`R-0080` L2), recorded
  `MC1509780` `2027-01-15` CNAME retirement (`R-0081`) and Intune push endpoint
  `*.trouter.communications.svc.cloud.microsoft` (`R-0082`, candidate `BR-009`),
  queued `R-0061`/`R-0067`/`R-0075` for pre-expiry rotation (`5/5` searches);
  added `docs/COMPANION-ACTIONS.md` §13 & `Lap6RCycleCurrencyTest` (+6 -> 774
  tests, 5/5 mutation); `PB-0145`, `G-119`.
- **L6-05 [CARRIED TO LAP 7 AS L7-04 · Human]:** Resolve `Q-4` (NGC container
  path) and execute `docs/RUNBOOK-LAB.md` on isolated physical hardware
  (`L4-HW`, human-only; never agent-run).
- **L6-06 [DONE · turn 69 · S5 / `BR-009` Trouter Push Containment]:** Verified
  Endpoint Set ID 181 & Nov 17 2026 Intune push channel
  `*.trouter.communications.svc.cloud.microsoft` (`R-0082`); added emittable L2
  NRPT rule `BR-009` with Teams/Remote Help collateral disclosure to
  `data/block-rules.json` and `docs/RUNBOOK-LAB.md` plus
  `Br009TrouterPushRuleTest` (+5 -> 779 tests, 5/5 mutation); `PB-0146`,
  `G-120`.

## DRIFT ROLL (turns 64–69)

- turn 69 (2026-12-05T020000, ADOPT / S5): **drift 0** — all components zero
  (`L6-06` S5 `BR-009`: added emittable L2 NRPT wildcard `BR-009`
  `*.trouter.communications.svc.cloud.microsoft` `R-0082` to
  `data/block-rules.json` & `docs/RUNBOOK-LAB.md` with Teams/Remote Help
  collateral disclosure, `Br009TrouterPushRuleTest` +5 -> 779 tests, 5/5
  mutation; `PB-0146`, `G-120`)
- turn 68 (2026-12-05T010000, ADOPT / S8): **drift 0** — all components zero
  (`L6-04` Lap 6 R-Cycle: rotated 5/8 `2027-01-03` cohort claims `R-0076`–`R-0080`,
  corroborated L2 `468`-device ROADtools/GraphSpy campaign, recorded `MC1509780`
  `2027-01-15` CNAME retirement `R-0081` & `*.trouter.communications.svc.cloud.microsoft`
  S5 candidate `R-0082`, updated `docs/COMPANION-ACTIONS.md` §13 &
  `Lap6RCycleCurrencyTest` +6 -> 774 tests, 5/5 mutation; `PB-0145`, `G-119`)
- turn 67 (2026-12-05T000000, ADOPT / S8): **drift 0** — all components zero
  (`L6-03` S8 Linux CI & `tools/sitrep.py`: added `tools/sitrep.py`,
  `.github/workflows/ci.yml` with `fetch-depth: 0` & `--ci-gate` zero-step
  guard, `SitrepAndLinuxCiTest` +7 -> 768 tests, 6/6 mutation; synced
  `HANDOFF.md` `head: c127a2e`; `PB-0144`, `G-118`)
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
