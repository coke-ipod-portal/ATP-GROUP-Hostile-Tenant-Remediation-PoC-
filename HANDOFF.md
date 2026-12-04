cursor: S1/Lap 2 | contract: 3.0.0 (match) | branch: arena/c9505a96-atp-group-hostile-tenant-remed
last green: python3 tools/validate.py && python3 -m unittest discover -s tests (run them - never trust a count written here; PB-0009)
next action (single): STILL STABILIZATION (drift 5 >= 4) - one more paid guard takes drift to 4, two takes it under. Pay G-006 + G-007 together: build tools/journal.py in pure Python (append entry, hash-chain, verify chain, reversible apply/reverse on a temp fixture) and add tests/test_whatif.py + tests/test_rollback.py. That is S7's exit criterion and needs no Windows host.
start command: python3 tools/state.py && python3 tools/validate.py; python3 -m unittest discover -s tests
metrics: python3 tools/state.py drift  -- NEVER hand-type a number (PB-0016, V-097). Per-turn components are NOT inherited (PB-0021); only advisory_debt/unsourced_constants carry.
PS syntax: V-031 via tree-sitter-powershell. Without it V-031 is NOT RUN, never PASS. V-030 needs real pwsh.
trap: never let a check read its pass condition from the module under test (PB-0022). V-075 passed with the cap raised to 500 until the contract's 12 was transcribed into the checker.
trap: a guard may NOT name an implementation that does not exist unless PLANNED with a 'pending:' prefix (V-078). A gate that cannot FAIL is not a gate (V-062, PB-0023).
trap: do NOT encode "DeviceEnrollmentType 14 = app-initiated account-add". RETRACTED (R-0003). Graph 7 = windowsAutoEnrollment, 14 = azureAdJoinUsingAzureVmExtension; registry EnrollmentType is a separate undocumented scheme read at runtime.
do not: mutate agent/ or validation/ from a check or test (V-096); add a firmware phase without SeSystemEnvironmentPrivilege handling (V-026); leave a refused delta in agent/deltas/ (PB-0015); shrink real data to fit a check (PB-0017)
open blocker: no Windows host. S1-A1's registry reads and Get-ScheduledTask correlation have NEVER executed. V-031 proves the file parses, not that it works.
