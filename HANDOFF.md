cursor: S8 / Lap 6 (L6-01 S7 EXIT READY turn 65; S9 Lap 5 wrap turn 64; 0 stubs across all 8 PoC phases; S1/S3/S10/S4/S9 EXIT MET; S2/S5/S6/S7 EXIT READY)
last green: python3 tools/validate.py (55 checks, 53/0/2 GREEN) && python3 -m unittest discover -s tests (751 OK) | head: f1358a9 (pre-commit lag of 1 after this turn commits)
next action (single): L6-02 (S8 / Playbook STABLE Compaction) — add §6.5 STABLE lifecycle op to tools/playbook.py, compact guarded 3-lap-green ACTIVE entries via delta, and add compaction/retrieval tests in tests/test_playbook.py.
start command: python3 tools/state.py && python3 tools/validate.py
trap: Never hand-edit PLAYBOOK.jsonl or break V-099 16-field journal parity / V-107 first '\d+ tests' token in MAINTENANCE.md; keep validation/records.json mechanically regenerated (V-109) with docs/s1-coverage.json sha256.
do not: Delete any playbook entry or weaken any guard during STABLE compaction (§6.5: STABLE is excluded from retrieval while its guard keeps running); claim Windows runtime pass from Linux sandbox (L0 only).
open blocker: Q-4 (NGC container path) and L6-05 physical lab attestation (human-only).
