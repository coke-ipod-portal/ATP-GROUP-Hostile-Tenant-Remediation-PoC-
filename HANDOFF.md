cursor: S5/Lap 2 | contract: 3.0.0 (match) | branch: arena/c9505a96-atp-group-hostile-tenant-remed
last green: python3 tools/validate.py && python3 -m unittest discover -s tests (run them - never trust a count written here; PB-0009)
next action (single): S5 IS IMPLEMENTED BUT HAS NEVER RUN. Before adding anything else, review Read-BlockRules/Get-NrptPlan/Invoke-Phase'['S5'] for PowerShell 5.1 faults a parser cannot catch - StrictMode property access on blocks where $r.namespace is nulled, if-expressions used as statement values, ShouldProcess inside a non-advanced function context. Then write docs/RUNBOOK-LAB.md so a human can execute it.
start command: python3 tools/state.py && /tmp/tsvenv/bin/python tools/validate.py; python3 -m unittest discover -s tests
metrics: python3 tools/state.py drift  -- never hand-type a number (PB-0016, V-097). Per-turn components are NOT inherited (PB-0021).
PS syntax: V-031 via tree-sitter-powershell. Without it V-031 is NOT RUN, never PASS. V-030 needs real pwsh.
trap: a validator that greps for a KEYWORD proves only that the word exists - a mutation replacing `if ($guard) {` with `if ($false) {` leaves it (PB-0035). Assert the guard CONDITION.
trap: the registry entry and the switch branch are two separate edits; landing one without the other gives unreachable code that parses, tests green, and never runs (PB-0037). V-101 asserts the pairing.
trap: NEVER add a network call to verify collateral. The zero-outbound guarantee is the artifact's core promise and V-101 fails the build on Resolve-DnsName/Invoke-WebRequest/etc (PB-0036). Collateral is emitted NOT RUN for human execution.
trap: the documented MDM channel is the WILDCARD *.dm.microsoft.com, not enrollment.manage.microsoft.com (PB-0033). NRPT resolves NAMES not PATHS (PB-0034).
do not: mutate agent/ or validation/ from a check or test (V-096); leave a refused delta in agent/deltas/ (PB-0015); call a phase verified because it parses
open blocker: no Windows host. Add-DnsClientNrptRule has NEVER executed. S1-A1 registry reads have never executed either.
