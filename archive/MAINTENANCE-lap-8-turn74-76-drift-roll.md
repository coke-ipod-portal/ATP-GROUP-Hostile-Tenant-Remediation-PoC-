# DRIFT roll — Lap 8, turns 74–76

Rolled out of `MAINTENANCE.md` on turn 85 to respect the §5 250-line cap.
V-107 counts `archive/*drift*.md` entries as covered.

- turn 76 (2026-12-05T090000, ADOPT / R): **drift 0** — all components zero
  (`L8-02` Jan-04 R-Cycle Cohort Rotation & Watchlist: rotated all 7
  `2027-01-04` claims `R-0076`/`R-0077`/`R-0079`/`R-0080`/`R-0082`/`R-0085`/
  `R-0086` -> `L2` `R-0087`–`R-0093` (`2027-01-05`) within `5/5` budget, checked
  firmware/UEFI & Windows servicing/Secure Boot watchlists, updated
  `docs/COMPANION-ACTIONS.md` §16, fixed transitive supersession in
  `unrotated_expiring_claims`, added `Lap8RCycleCurrencyTest` +5 -> 816 tests,
  5/5 mutation; `PB-0153`, `G-127`)
- turn 75 (2026-12-05T080000, ADOPT / S8): **drift 0** — all components zero
  (`L8-01` Turn-75 §6.10 `PB-0144` Calibration: fixed `.github/workflows/ci.yml`
  `set -euo pipefail` validate step-log masking bug, hardened
  `tools/sitrep.py::evaluate_ci_gate` against `[ FAIL  ]`/`VERDICT: RED`/
  duplicate `RESULT:`/arithmetic mismatches, added `Pb0144CalibrationTest`
  +5 -> 811 tests, 5/5 mutation; bumped `PB-0144`, added `PB-0152`, `G-126`)
