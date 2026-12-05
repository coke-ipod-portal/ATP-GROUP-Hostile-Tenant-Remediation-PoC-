cursor: S8 / Lap 6 (L6-04 Lap 6 R-Cycle turn 68 [775 tests, 120 guards, 32 ACTIVE]; L6-03 S8 Linux CI & SITREP turn 67; L6-02 S8 Playbook STABLE Compaction turn 66; L6-01 S7 EXIT READY turn 65; S9 Lap 5 wrap turn 64; 0 stubs across all 8 PoC phases; S1/S3/S10/S4/S9 EXIT MET; S2/S5/S6/S7 EXIT READY)
last green: python3 tools/validate.py (55 checks, 53/0/2 GREEN) && python3 -m unittest discover -s tests (775 OK) | head: 8f8d304 (pre-commit lag of 1 after this turn commits)
next action (single): L6-05 (S9 Lap 6 Wrap & Lap 7 Rollover) — synchronize MAINTENANCE.md, CHANGELOG.md, README.md, archive Lap 6 if needed, and seed Lap 7.
start command: python3 tools/sitrep.py && python3 tools/state.py && python3 tools/validate.py
trap: Never hand-edit PLAYBOOK.jsonl or stabilize an entry with an empty/pending guard; keep V-107 first '\d+ tests' token in MAINTENANCE.md synced and validation/records.json mechanically regenerated (V-109).
do not: Delete any playbook entry, weaken any guard, or claim Windows runtime pass from Linux sandbox (L0 only).
open blocker: Q-4 (NGC container path) and L6-05 physical lab attestation (human-only).
