cursor: S9 / Lap 7 (Turn 70 S9 Lap 6 wrap & §6.10 PB-0132 calibration [785 tests OK, 122 guards PASSING, README synced, Lap 6 archived]; 0 stubs across all 8 PoC phases)
last green: python3 tools/validate.py (55 checks, 53/0/2 GREEN) && python3 -m unittest discover -s tests (785 OK) | head: b994b54 (pre-commit lag of 1 after this turn commits)
next action (single): Execute L7-01 (rotate remaining Jan-03 R-0061, R-0067, R-0075 + Lap 7 §7.4 watchlist check) or await L7-04 human lab.
start command: python3 tools/sitrep.py && python3 tools/state.py && python3 tools/validate.py
trap: Never hand-edit PLAYBOOK.jsonl or stabilize an entry with an empty/pending guard (must be guarded both live and on clean-room delta replay); keep V-107 first '\d+ tests' token in MAINTENANCE.md synced and validation/records.json mechanically regenerated (V-109).
do not: Delete any playbook entry, weaken any guard, or claim Windows runtime pass from Linux sandbox (L0 only).
open blocker: Q-4 (NGC container path) and L7-04 physical lab attestation (human-only).
