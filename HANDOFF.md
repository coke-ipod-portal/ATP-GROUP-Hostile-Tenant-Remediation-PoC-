cursor: S1/Lap 2 | contract: 3.0.0 (match) | branch: arena/c9505a96-atp-group-hostile-tenant-remed
last green: python3 tools/validate.py && python3 -m unittest discover -s tests (run them - never trust a count written here; PB-0009)
next action (single): STILL STABILIZATION (drift 10 >= 4, §6.9) - do NOT start S1-A2. Pay the remaining 7 PLANNED guards. Read tools/state.py drift first. Highest value: G-001 (validator refuses an unsourced constant) is already green via V-025/V-042, so take G-006/G-007 (WhatIf mutates nothing / rollback symmetry) by building a disposable-fixture harness for the journal, which is pure Python testable and needs no Windows host.
start command: python3 tools/state.py && python3 tools/validate.py; python3 -m unittest discover -s tests
metrics: python3 tools/state.py drift   -- NEVER hand-type a drift or debt number (PB-0016, V-097 enforces it)
PS syntax: V-031 via tree-sitter-powershell (pip install tree-sitter tree-sitter-powershell). Without it V-031 is NOT RUN, never PASS. V-030 needs real pwsh and stays NOT RUN.
trap: do NOT encode "DeviceEnrollmentType 14 = app-initiated account-add". RETRACTED (RESEARCH R-0003). Graph 7 = windowsAutoEnrollment, 14 = azureAdJoinUsingAzureVmExtension; the registry EnrollmentType is a separate undocumented scheme read at runtime to select an enrollment.
trap: a text check scoped to the whole file is satisfied by a comment. Scope V-076-style checks to printed output only (PB-0018).
do not: mutate agent/ or validation/ from a check or test (V-096); add a firmware phase without SeSystemEnvironmentPrivilege handling (V-026); leave a refused delta in agent/deltas/ (PB-0015); shrink real data to make a check pass (PB-0017)
open blocker: no Windows host. S1-A1's registry reads and Get-ScheduledTask correlation have NEVER executed. V-031 proves the file parses, not that it works.
