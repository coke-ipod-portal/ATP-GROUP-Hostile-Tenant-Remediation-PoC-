cursor: R / Lap 8 (L8-02 Jan-04 R-Cycle rotation turn 76 [816 tests OK, 128 guards PASSING, 0 unrotated <=30d claims, 0 pending: ACTIVE guards]; L8-01 Turn-75 §6.10 PB-0144 calibration turn 75; 0 stubs across all 8 PoC phases)
last green: python3 tools/validate.py (55 checks, 53/0/2 GREEN) && python3 -m unittest discover -s tests (816 OK) | head: 1d806e7 (pre-commit lag of 1 after this turn commits)
next action (single): Execute L8-03 (evaluate Lap 5 guarded entries PB-0132 through PB-0140 for tools/playbook.py STABILIZE compaction without disturbing >=3-lap or replay invariants).
start command: python3 tools/sitrep.py && python3 tools/state.py && python3 tools/validate.py
trap: Never drop a rolled archive pointer from MAINTENANCE.md or let Lap 8 README/HANDOFF parity drift; keep V-107 first '\d+ tests' token in MAINTENANCE.md synced and validation/records.json regenerated (V-109).
do not: Delete any playbook entry, weaken any guard, or claim Windows runtime pass from Linux sandbox (L0 only).
open blocker: Q-4 (NGC container path) and L8-04 physical lab attestation (human-only).
