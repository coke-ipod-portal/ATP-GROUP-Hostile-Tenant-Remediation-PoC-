cursor: R / Lap 8 (S9 Lap 7 wrap & Lap 8 rollover turn 74 [806 tests OK, 126 guards PASSING, 0 unrotated <=29d claims, 0 pending: ACTIVE guards]; L7-03 MC1509780/BR-009 audit turn 73; 0 stubs across all 8 PoC phases)
last green: python3 tools/validate.py (55 checks, 53/0/2 GREEN) && python3 -m unittest discover -s tests (806 OK) | head: 17c6b59 (pre-commit lag of 1 after this turn commits)
next action (single): Execute L8-01 (Turn-75 §6.10 falsifiability calibration on PB-0144, PB-0145, or PB-0146 with an executable falsification fixture) or await L8-04 human lab.
start command: python3 tools/sitrep.py && python3 tools/state.py && python3 tools/validate.py
trap: Never drop a rolled archive pointer from MAINTENANCE.md or let Lap 8 README/HANDOFF parity drift; keep V-107 first '\d+ tests' token in MAINTENANCE.md synced and validation/records.json regenerated (V-109).
do not: Delete any playbook entry, weaken any guard, or claim Windows runtime pass from Linux sandbox (L0 only).
open blocker: Q-4 (NGC container path) and L8-04 physical lab attestation (human-only).
