cursor: R / Lap 7 (L7-03 Pre-2027-01-15 MC1509780 & BR-009 Readiness Audit turn 73 [800 tests OK, 125 guards PASSING, RUNBOOK-LAB.md T3/T6/T7/T8/T10 synced to all 7 emittable rules]; L7-02 compaction turn 72; L7-01 R-Cycle turn 71; 0 stubs across all 8 PoC phases)
last green: python3 tools/validate.py (55 checks, 53/0/2 GREEN) && python3 -m unittest discover -s tests (800 OK) | head: 37a65b7 (pre-commit lag of 1 after this turn commits)
next action (single): Execute S9 Lap 7 wrap & Lap 8 rollover (with README.md & archive/MAINTENANCE-lap-7-turn70-73-drift-roll.md; Turn-75 §6.10 calibration scheduled on PB-0144/PB-0145/PB-0146 at turn 75) or await L7-04 human lab.
start command: python3 tools/sitrep.py && python3 tools/state.py && python3 tools/validate.py
trap: Never probe wildcard *.trouter.communications.svc.cloud.microsoft directly in Resolve-DnsName (inspect NotificationInfra.log for concrete host) or omit BR-005..BR-009 from T10 Remove-DnsClientNrptRule; keep V-107 first '\d+ tests' token in MAINTENANCE.md synced.
do not: Delete any playbook entry, weaken any guard, or claim Windows runtime pass from Linux sandbox (L0 only).
open blocker: Q-4 (NGC container path) and L7-04 physical lab attestation (human-only).
