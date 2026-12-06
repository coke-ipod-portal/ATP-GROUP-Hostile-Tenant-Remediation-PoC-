cursor: S5/Lap 8 | L8-01 calibration, L8-02 R-cycle, L8-03 Audit safety | contract: 3.0.0 | branches: arena/430e3eba-atp-group-hostile-tenant-remed
last green: turn 83 python3 tools/validate.py → 819 tests; validator 53/0/2 GREEN | head: 6c2d70b
next action (single, after §3.1 permits source work): Add before/after NRPT and DNS-policy snapshots to tests/test_audit_safety.py for default Audit and explicit S5 Audit; preserve the existing writer mock.
start command: python3 tools/sitrep.py && python3 tools/state.py && python3 tools/validate.py
trap: Lab testing is deferred; mocked/Linux results do not prove Windows, VM, firmware, hardware, reboot, or WinRE behavior.
do not: Run lab/physical-host tests or live remediation; preserve existing dirty changes.
open blocker: GitHub connector lookup returned unsupported; this turn is RESEARCH-ONLY. Current checkout is dirty at 6c2d70b; do not edit source/tests until mode permits.
