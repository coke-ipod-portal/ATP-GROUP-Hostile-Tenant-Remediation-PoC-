cursor: R / Lap 8 (L8-01 Turn-75 §6.10 PB-0144 calibration turn 75 [811 tests OK, 127 guards PASSING, 0 unrotated <=29d claims, 0 pending: ACTIVE guards]; S9 Lap 7 wrap turn 74; 0 stubs across all 8 PoC phases)
last green: python3 tools/validate.py (55 checks, 53/0/2 GREEN) && python3 -m unittest discover -s tests (811 OK) | head: f7e505a (pre-commit lag of 1 after this turn commits)
next action (single): Execute L8-02 (rotate the 7-claim 2027-01-04 expiring cohort R-0076, R-0077, R-0079, R-0080, R-0082, R-0085, R-0086 to L2 within <=5 search cap + run Lap 8 watchlist checks in agent/RESEARCH.jsonl and docs/COMPANION-ACTIONS.md).
start command: python3 tools/sitrep.py && python3 tools/state.py && python3 tools/validate.py
trap: Never drop a rolled archive pointer from MAINTENANCE.md or let Lap 8 README/HANDOFF parity drift; keep V-107 first '\d+ tests' token in MAINTENANCE.md synced and validation/records.json regenerated (V-109).
do not: Delete any playbook entry, weaken any guard, or claim Windows runtime pass from Linux sandbox (L0 only).
open blocker: Q-4 (NGC container path) and L8-04 physical lab attestation (human-only).
