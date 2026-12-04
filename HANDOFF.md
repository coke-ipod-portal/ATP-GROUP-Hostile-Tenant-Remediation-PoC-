cursor: S1/Lap 1 (tooling complete; S1 detector not started) | contract: 3.0.0 (match) | branch: arena/c9505a96-atp-group-hostile-tenant-remed
last green: python3 tools/validate.py && python3 -m unittest discover -s tests (run them - do not trust a count written here; PB-0009)
next action (single): implement S1-A1 in Invoke-AdversarialTenantIR.ps1 - audit-only classic-enrollment detector reading HKLM:\SOFTWARE\Microsoft\Enrollments\* (GUIDs, DeviceEnrollmentType, flag Type 14), never mutating, with a JSON fixture
start command: python3 tools/validate.py; python3 -m unittest discover -s tests
trap: writing detection logic you cannot test - pwsh is absent, so PS behaviour stays UNVERIFIED; put the decision logic in a pure function with a fixture-backed table so a future runnable harness can exercise it
do not: mutate agent/ or validation/ from a check or test (V-096 enforces it); add a firmware phase without SeSystemEnvironmentPrivilege handling (V-026)
open blocker: no PowerShell parser or Windows host in the sandbox - PS code can only be verified by a human on Windows
