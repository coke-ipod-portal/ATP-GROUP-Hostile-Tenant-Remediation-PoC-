cursor: Lap 1/S1 (not started) | contract: 3.0.0 (match) | branch: arena/c9505a96-atp-group-hostile-tenant-remed
last green: python3 tools/validate.py -> 6 pass / 0 fail / 19 NOT RUN (not a build)
next action (single): create `Invoke-AdversarialTenantIR.ps1` skeleton (header, StrictMode, SupportsShouldProcess, -Mode Audit default, fail-closed gate, IRREVERSIBLE journal stub) so V-020..V-025 stop being NOT RUN
start command: python3 tools/validate.py; echo EXIT=$?
trap: treating the 19 NOT RUN lines as progress — the PoC does not exist yet, so every PowerShell claim is unverified (PB-0005)
do not: hand-edit agent/PLAYBOOK.jsonl, and do not reintroduce a generic base64 regex (PB-0001)
open blocker: tools/playbook.py absent, so deltas cannot be merged and V-090 stays NOT RUN
