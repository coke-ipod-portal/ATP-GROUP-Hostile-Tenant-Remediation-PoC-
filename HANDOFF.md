cursor: S8 / Lap 6 (L6-02 S8 Playbook STABLE Compaction turn 66 [ACTIVE 43.4 KB <= 64 KB, 112 STABLE]; L6-01 S7 EXIT READY turn 65; S9 Lap 5 wrap turn 64; 0 stubs across all 8 PoC phases; S1/S3/S10/S4/S9 EXIT MET; S2/S5/S6/S7 EXIT READY)
last green: python3 tools/validate.py (55 checks, 53/0/2 GREEN) && python3 -m unittest discover -s tests (761 OK) | head: d50f584 (pre-commit lag of 1 after this turn commits)
next action (single): L6-03 (S8 / Linux CI & Machine-Derived SITREP) — audit/add Linux CI workflow running tools/state.py + tools/validate.py with zero-step detection (§8 S8) and add tools/sitrep.py (§13.0) with unit tests.
start command: python3 tools/state.py && python3 tools/validate.py
trap: Never hand-edit PLAYBOOK.jsonl or stabilize an entry with an empty/pending guard (must be guarded both live and on clean-room delta replay); keep V-107 first '\d+ tests' token in MAINTENANCE.md synced and validation/records.json mechanically regenerated (V-109).
do not: Delete any playbook entry, weaken any guard, or claim Windows runtime pass from Linux sandbox (L0 only).
open blocker: Q-4 (NGC container path) and L6-05 physical lab attestation (human-only).
