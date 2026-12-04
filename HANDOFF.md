cursor: S1/Lap 2 | contract: 3.0.0 (match) | branch: arena/c9505a96-atp-group-hostile-tenant-remed
last green: python3 tools/validate.py && python3 -m unittest discover -s tests (run them - never trust a count written here; PB-0009)
next action (single): STABILIZATION (drift 4 = threshold). Pay G-007 by adding the reversal body: a Python reverse_journal exists in tools/journal.py, so mirror it in the PoC as Invoke-JournalReverse, then assert in tests/test_rollback.py that a reversible phase round-trips through the REAL journal schema. Do not mark G-007 PASSING on the strength of the reference model alone (PB-0025).
start command: python3 tools/state.py && python3 tools/validate.py; python3 -m unittest discover -s tests
metrics: python3 tools/state.py drift  -- never hand-type a number (PB-0016, V-097). Per-turn components are NOT inherited (PB-0021).
PS syntax: V-031 via tree-sitter-powershell. Without it V-031 is NOT RUN, never PASS. V-030 needs real pwsh.
trap: the journal now stores prior_value, but a hash cannot be inverted - a SECRET is irreversible by construction (PB-0024). Never print a rollback promise for an operation with prior_value_restorable = false.
trap: hash-chain verification does NOT detect truncation of its own tail (PB-0026). Compare entry count against an external record.
trap: a test green against tools/journal.py says nothing about Invoke-AdversarialTenantIR.ps1 (PB-0025). Every model test needs a sibling assertion against the real artefact.
trap: do NOT encode "DeviceEnrollmentType 14 = app-initiated account-add". RETRACTED (R-0003). Graph 7 = windowsAutoEnrollment, 14 = azureAdJoinUsingAzureVmExtension.
do not: mutate agent/ or validation/ from a check or test (V-096); add a firmware phase without SeSystemEnvironmentPrivilege handling (V-026); leave a refused delta in agent/deltas/ (PB-0015); call G-007 paid without a PoC reversal body
open blocker: no Windows host. S1-A1's registry reads and Get-ScheduledTask correlation have NEVER executed. V-031 proves the file parses, not that it works.
