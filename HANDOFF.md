cursor: S1/Lap 1 (skeleton landed, S1 detector not started) | contract: 3.0.0 (match) | branch: arena/c9505a96-atp-group-hostile-tenant-remed
last green: python3 tools/validate.py (run it - do not trust a count written here; PB-0009)
next action (single): write tools/playbook.py - deterministic delta merger (ADD/BUMP/CONTEST/SUPERSEDE/RETIRE, idempotent, refuse HIGH/oracle removal) so V-090 leaves NOT RUN
start command: python3 tools/validate.py; echo EXIT=$?
trap: believing Invoke-AdversarialTenantIR.ps1 works - pwsh is absent, so it has never been parsed or run. Every behavioural claim about it is UNVERIFIED
do not: hand-edit agent/PLAYBOOK.jsonl; add a firmware-mutating phase without SeSystemEnvironmentPrivilege enable/restore (V-026 will fail, correctly)
open blocker: no PS parser in the sandbox; the PoC's gates and chain logic can only be verified by a human on Windows
