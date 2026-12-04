cursor: S5/Lap 2 | contract: 3.0.0 (match) | branch: arena/c9505a96-atp-group-hostile-tenant-remed
last green: python3 tools/validate.py && python3 -m unittest discover -s tests (run them - never trust a count written here; PB-0009)
next action (single): EMIT THE RULES. data/block-rules.json now has 2 emittable rules (BR-001 login.microsoftonline.com, BR-004 *.dm.microsoft.com) with L2 provenance and 5 collateral assertions each. Write the S5 emission body in Invoke-AdversarialTenantIR.ps1: read the JSON, build Add-DnsClientNrptRule commands -Name 'AntiTenant-<id>', gate them behind the existing Test-Gates stack, journal each as a reversible mutation with prior_value captured, and refuse to emit anything with emittable=false.
start command: python3 tools/state.py && /tmp/tsvenv/bin/python tools/validate.py; python3 -m unittest discover -s tests
metrics: python3 tools/state.py drift  -- never hand-type a number (PB-0016, V-097). Per-turn components are NOT inherited (PB-0021).
PS syntax: V-031 via tree-sitter-powershell. Without it V-031 is NOT RUN, never PASS. V-030 needs real pwsh.
trap: the documented MDM channel is the WILDCARD *.dm.microsoft.com, not enrollment.manage.microsoft.com (PB-0033). A single-host block of a wildcard service measures as applied and contains nothing.
trap: NRPT resolves NAMES not PATHS. Any requirement phrased as a URL path is INEXPRESSIBLE locally - move it to docs/COMPANION-ACTIONS.md (PB-0034). microsoft.com/devicelogin is a path on microsoft.com.
trap: never delete a disproven rule and never silently edit it. Mark WITHDRAWN, null the namespace, force emittable=false, cite the R- id in withdrawn_reason (PB-0032). V-100 and test_block_rules both enforce the half-state.
trap: a provenance check that only confirms the cited id EXISTS is a false green (PB-0030). Compare the target token against the cited claim text.
do not: mutate agent/ or validation/ from a check or test (V-096); leave a refused delta in agent/deltas/ (PB-0015); emit a rule marked emittable=false
open blocker: no Windows host. No rule here has ever been applied to a live NRPT. S1-A1 registry reads have also never executed.
