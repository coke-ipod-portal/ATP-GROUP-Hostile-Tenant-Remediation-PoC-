cursor: S5/Lap 2 | contract: 3.0.0 (match) | branch: arena/c9505a96-atp-group-hostile-tenant-remed
last green: python3 tools/validate.py && python3 -m unittest discover -s tests (run them - never trust a count written here; PB-0009)
next action (single): implement the highest-severity gap in docs/s1-coverage.json - S1-06, the MMP-C second channel, which the contract calls a first-class persistence. Add the enumeration to Get-EnrollmentInventory or a sibling function, flip the row's detector to LOGIC, give it a real test, and re-run tools/s1_coverage.py. Change the row LAST: a row that says LOGIC before the code exists is the lie V-104 exists to catch.
start command: python3 tools/state.py && /tmp/tsvenv/bin/python tools/validate.py; python3 -m unittest discover -s tests
metrics: python3 tools/state.py drift  -- never hand-type a number (PB-0016, V-097). Per-turn components are NOT inherited (PB-0021).
PS syntax: V-031 via tree-sitter-powershell. Without it V-031 is NOT RUN, never PASS. V-030 needs real pwsh.
trap: a validator that greps for a KEYWORD proves only that the word exists - a mutation replacing `if ($guard) {` with `if ($false) {` leaves it (PB-0035). Assert the guard CONDITION.
trap: shape is asserted where data is STORED, not where it is CONSUMED. Read-EnrollmentFixture returned Ok/Reason/Records while its caller read $src.RootPresent - StrictMode terminated on every fixture run and every test was green because the tests inspect the fixture FILE, which was correct (PB-0044). V-103 now walks producer->consumer in source order.
trap: a check with several independent rules can be mutation-tested 5/5 while four rules never execute, if one dominant precondition (here: a stale generated file) fires first every time. Regenerate derived artifacts between mutation and validation, and read the failure MESSAGE not just the FAIL status (PB-0048).
trap: a check written to catch a specific bug must be run against that bug, REVERTED, before it is believed. V-103 needed four corrections and each intermediate version passed on the exact mutation it existed to catch (PB-0046).
trap: a mutation harness that uses .replace(old,new,1) on a token appearing N times removes 1 and reports N-1 fake escapes (PB-0042). Count occurrences and print them before concluding a check is weak.
trap: a slice-based check can be VACUOUS - splitting the file on "\\n        'S" also matched the `'S5' {` line itself, so the region searched was empty and every mutation passed (2026-12-04T16). Count occurrences over the whole file, or assert the slice is non-empty first.
trap: a textual check can prove a guard is SHAPED right, never that it FIRES (PB-0040). State the ceiling; do not chase it with more greps.
trap: Invoke-Phase is an ADVANCED function (it has [Parameter()] attributes) but declares no SupportsShouldProcess, so $PSCmdlet.ShouldProcess there is not a gate. Exactly one gate exists, in the driver; V-101 counts it (PB-0038).
trap: the registry entry and the switch branch are two separate edits; landing one without the other gives unreachable code that parses, tests green, and never runs (PB-0037). V-101 asserts the pairing.
trap: NEVER add a network call to verify collateral. The zero-outbound guarantee is the artifact's core promise and V-101 fails the build on Resolve-DnsName/Invoke-WebRequest/etc (PB-0036). Collateral is emitted NOT RUN for human execution.
trap: the documented MDM channel is the WILDCARD *.dm.microsoft.com, not enrollment.manage.microsoft.com (PB-0033). NRPT resolves NAMES not PATHS (PB-0034).
do not: mutate agent/ or validation/ from a check or test (V-096); leave a refused delta in agent/deltas/ (PB-0015); call a phase verified because it parses
open blocker: no Windows host. Add-DnsClientNrptRule has NEVER executed. S1-A1 registry reads have never executed either.
open blocker: S5 is L3 at best on structure and L0 on behaviour. Every S5 claim in this repository is a claim about source text.
