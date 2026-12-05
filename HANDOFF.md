cursor: S6 / Lap 5 (L5-01 S5 EXIT READY turn 60; L5-02 S6-01 DONE turn 61 — 0 stub phases; S1/S3/S10/S4/S9 EXIT MET; S2 EXIT READY)
last green: python3 tools/validate.py (55 checks, 53/0/2 GREEN) && python3 -m unittest discover -s tests (707 OK) | head: ff3bff3 (pre-commit lag of 1 after this turn commits)
next action (single): L5-03 (S6-02 / S6 EXIT) — add disposable fixture harness verifying S6 baseline-vs-post-reboot journal diff, watch-task install/remove symmetry, and re-enrollment recurrence detection (plus L2 claim verification) to close §8 S6 EXIT.
start command: python3 tools/state.py && python3 tools/validate.py
trap: Keep volatile campaign hostnames (MH-[0-9A-F]{16}) and generic DESKTOP- prefixes out of hardcoded PoC constants (PB-0135 / RogueDeviceArtifactTest); pass via -ExtraPatterns; keep S6 arm after S4; keep README.md synced with $script:PhaseRegistry (G-106).
do not: Hand-edit PLAYBOOK.jsonl; auto-register scheduled tasks in Audit; claim Windows runtime pass from Linux sandbox (L0 only); leave validation/records.json stale (V-109).
open blocker: Q-4 (NGC container path) and L5-05 physical lab attestation (human-only).
