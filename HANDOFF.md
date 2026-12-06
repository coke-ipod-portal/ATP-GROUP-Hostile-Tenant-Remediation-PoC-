cursor: R / Lap 8 (L8-02b Baseline Restore turn 77; L8-02 turn 76; L8-01 turn 75) | contract: 3.1.0 paste (repo copy 3.0.0 at STANDING-CONTRACT-v3.md, hash match 3ba5da65…; human must commit v3.1.0 copy+hash per §5.1.2 — agent never edits it)
as-of hints (re-derive, never trust): branch: arena/0645e460-atp-group-hostile-tenant-remed | base: 6c2d70b | prior-session SHAs may be absent (depth-1 shallow clone)
last green: python3 tools/validate.py (55 checks, 53/0/2 GREEN) && python3 -m unittest discover -s tests (816 OK) | head: 6c2d70b (pre-commit lag of 1 after this turn commits)
next action (single): Execute L8-03 — evaluate Lap 5 guarded entries PB-0132..PB-0140 for tools/playbook.py STABILIZE compaction without disturbing >=3-lap or replay invariants (agent/BACKLOG.jsonl BL-001).
start command: python3 tools/sitrep.py && python3 tools/state.py && python3 tools/validate.py
trap: Naming any prior session's commit SHA as head — it will not resolve in this shallow clone and V-108 goes RED; regenerate every hint from live commands (PB-0002).
do not: Edit STANDING-CONTRACT-v3.md or agent/CONTRACT.sha256 (human-only bump), touch PR #4 (concurrent session), or delete/weaken any playbook entry or guard.
open blocker: Q-4 (NGC container path) + L8-04 lab attestation (human-only); 2 unmerged prior arena branches await human merge decision (PC-021); contract v3.1.0 copy uncommitted (Q-6).
