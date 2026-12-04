cursor: S1/Lap 2 | contract: 3.0.0 (match) | branch: arena/c9505a96-atp-group-hostile-tenant-remed
last green: python3 tools/validate.py && python3 -m unittest discover -s tests (run them - never trust a count written here; PB-0009)
next action (single): STILL STABILIZATION (drift 9 >= 4, §6.9) - no S1-A2 yet. Remaining debt is 6 PLANNED guards. Best value next: G-006 + G-007 (WhatIf mutates nothing / rollback symmetry). Build tools/journal.py as pure Python (journal chain + reversible apply/reverse over a disposable temp fixture) so both guards become real unittest files without a Windows host; then wire V-079 to assert their existence.
start command: python3 tools/state.py && python3 tools/validate.py; python3 -m unittest discover -s tests
metrics: python3 tools/state.py drift  -- NEVER hand-type a drift/debt number (PB-0016, V-097)
PS syntax: V-031 via tree-sitter-powershell. Without it V-031 is NOT RUN, never PASS. V-030 needs real pwsh and stays NOT RUN.
trap: a guard may NOT name an implementation that does not exist unless it is PLANNED with a 'pending:' prefix (V-078, PB-0019). Do not mark a guard FAILING against a file you have not written.
trap: do NOT encode "DeviceEnrollmentType 14 = app-initiated account-add". RETRACTED (R-0003). Graph 7 = windowsAutoEnrollment, 14 = azureAdJoinUsingAzureVmExtension; registry EnrollmentType is a separate undocumented scheme read at runtime.
do not: mutate agent/ or validation/ from a check or test (V-096); add a firmware phase without SeSystemEnvironmentPrivilege handling (V-026); leave a refused delta in agent/deltas/ (PB-0015); shrink real data to fit a check (PB-0017); plant a secret in a test without a fixture marker (PB-0020)
open blocker: no Windows host. S1-A1's registry reads and Get-ScheduledTask correlation have NEVER executed. V-031 proves the file parses, not that it works.
