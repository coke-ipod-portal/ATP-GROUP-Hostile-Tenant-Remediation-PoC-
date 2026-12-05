cursor: S8 / Lap 6 (L6-03 S8 Linux CI & Machine-Derived SITREP turn 67 [773 tests, 119 guards, 31 ACTIVE / 44.8 KB <= 64 KB]; L6-02 S8 Playbook STABLE Compaction turn 66; L6-01 S7 EXIT READY turn 65; S9 Lap 5 wrap turn 64; 0 stubs across all 8 PoC phases; S1/S3/S10/S4/S9 EXIT MET; S2/S5/S6/S7 EXIT READY)
last green: python3 tools/validate.py (55 checks, 53/0/2 GREEN) && python3 -m unittest discover -s tests (773 OK) | head: c127a2e (pre-commit lag of 1 after this turn commits)
next action (single): L6-04 (R-Cycle / Lap 6) — rotate the 2027-01-03 30-day cohort (R-0043, R-0047, R-0048, R-0060, R-0061, R-0067, R-0071, R-0075) and check §7.4 Entra/Intune management-plane abuse + MC1509780 (2027-01-15 CNAME deprecation) + S5 denylist currency.
start command: python3 tools/sitrep.py && python3 tools/state.py && python3 tools/validate.py
trap: Never hand-edit PLAYBOOK.jsonl or stabilize an entry with an empty/pending guard (must be guarded both live and on clean-room delta replay); keep V-107 first '\d+ tests' token in MAINTENANCE.md synced and validation/records.json mechanically regenerated (V-109).
do not: Delete any playbook entry, weaken any guard, or claim Windows runtime pass from Linux sandbox (L0 only).
open blocker: Q-4 (NGC container path) and L6-05 physical lab attestation (human-only).
