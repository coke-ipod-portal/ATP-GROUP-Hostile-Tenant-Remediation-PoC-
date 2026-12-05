cursor: S9 / Lap 7 (L7-01 Lab-Readiness & Runbook Parity turn 70 [777 tests, 121 guards, 33 ACTIVE]; Lap 6 L6-01..L6-05 DONE; 0 stubs across all 8 PoC phases; S1/S3/S10/S4/S9 EXIT MET; S2/S5/S6/S7 EXIT READY)
last green: python3 tools/validate.py (55 checks, 53/0/2 GREEN) && python3 -m unittest discover -s tests (777 OK) | head: 2899d22 (pre-commit lag of 1 after this turn commits)
next action (single): L7-02 (Companion Actions Parity) — verify docs/COMPANION-ACTIONS.md against §17.3 matrix and add executable guard.
start command: python3 tools/sitrep.py && python3 tools/state.py && python3 tools/validate.py
trap: Never hand-edit PLAYBOOK.jsonl or stabilize an entry with an empty/pending guard; keep V-107 first '\d+ tests' token in MAINTENANCE.md synced and validation/records.json mechanically regenerated (V-109).
do not: Delete any playbook entry, weaken any guard, or claim Windows runtime pass from Linux sandbox (L0 only).
open blocker: Q-4 (NGC container path) and physical lab attestation (human-only).
