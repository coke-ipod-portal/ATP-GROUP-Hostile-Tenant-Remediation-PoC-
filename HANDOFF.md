cursor: R / Lap 7 (L7-01 Complete Jan-03 R-Cycle rotation & GhostCode Intune-persistence watchlist turn 71 [790 tests OK, 123 guards PASSING, 0 unrotated <=29d claims]; Turn 70 S9 Lap 6 wrap; 0 stubs across all 8 PoC phases)
last green: python3 tools/validate.py (55 checks, 53/0/2 GREEN) && python3 -m unittest discover -s tests (790 OK) | head: d075a64 (pre-commit lag of 1 after this turn commits)
next action (single): Execute L7-02 (evaluate eligible Lap 4/5 guarded playbook entries for STABILIZE compaction via tools/playbook.py, plus readiness notes for Turn-75 calibration) or await L7-04 human lab.
start command: python3 tools/sitrep.py && python3 tools/state.py && python3 tools/validate.py
trap: Never hand-edit PLAYBOOK.jsonl or stabilize an entry with an empty/pending guard (must be guarded both live and on clean-room delta replay); keep V-107 first '\d+ tests' token in MAINTENANCE.md synced and validation/records.json mechanically regenerated (V-109).
do not: Delete any playbook entry, weaken any guard, or claim Windows runtime pass from Linux sandbox (L0 only).
open blocker: Q-4 (NGC container path) and L7-04 physical lab attestation (human-only).
