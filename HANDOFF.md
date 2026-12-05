cursor: S7 / Lap 6 (S9 Lap 5 wrap DONE turn 64; 0 stubs across all 8 PoC phases; S1/S3/S10/S4/S9 EXIT MET; S2/S5/S6 EXIT READY)
last green: python3 tools/validate.py (55 checks, 53/0/2 GREEN) && python3 -m unittest discover -s tests (735 OK) | head: d149a4e (pre-commit lag of 1 after this turn commits)
next action (single): L6-01 (S7 / §8 S7 EXIT) — add tests/test_s7_rollback.py verifying Rollback/Resume mode gates, foreign-installation journal refusal, reversible-vs-irreversible -WhatIf split across S1-S6, and byte-identical disposable rollback symmetry.
start command: python3 tools/state.py && python3 tools/validate.py
trap: Never hand-edit PLAYBOOK.jsonl or let MAINTENANCE.md first '\d+ tests' token drift from unittest count (V-107); keep validation/records.json mechanically regenerated (V-109) with docs/s1-coverage.json sha256.
do not: Touch Secure Boot PK/KEK/db/dbx; claim Windows runtime pass from Linux sandbox (L0 only); weaken any existing guard to make S7 tests pass.
open blocker: Q-4 (NGC container path) and L6-05 physical lab attestation (human-only).
