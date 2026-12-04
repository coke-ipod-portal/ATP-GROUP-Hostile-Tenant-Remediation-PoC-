cursor: S1 / Lap 3 | contract: 3.0.0 (match) | branch: arena/c9505a96-atp-group-hostile-tenant-remed
last green: python3 tools/validate.py && python3 -m unittest discover -s tests | head: 73c0c62
next action (single): S1-17 (rogue-device / device-code artifacts) in docs/s1-coverage.json — data-driven name and path patterns with # SRC: on every pattern, HASHES AND PATHS ONLY (never key material or token bytes). It is the last S1 row with no detector; then widen S1-05/10/11 rather than opening new files.
start command: python3 tools/state.py && /tmp/tsvenv/bin/python tools/validate.py; python3 -m unittest discover -s tests
metrics: python3 tools/state.py drift -- never hand-type a number (PB-0016, V-097, V-107). V-109 fails if validation/records.json digests go stale.
PS syntax: V-031 via tree-sitter-powershell. Without it V-031 is NOT RUN, never PASS. V-030 needs real pwsh.
trap: a concrete path or GUID in the CONTRACT is a CLAIM, not evidence — §8 S1's Cryptography\Ngc path does not exist per Microsoft, and implementing it literally is a false negative on every healthy device (PB-0062). Read Q-4 before touching S1-15.
trap: strip comments AND string literals before scanning for forbidden APIs — this detector's own warnings say 'certutil -DeleteHelloContainer is a gated human action' (PB-0054/PB-0060, four sightings).
trap: when two declarations of the same thing exist, PowerShell uses the LAST — a test that reads the first passes while the running code is wrong.
trap: probe_rhs takes the LAST assignment, so a fail-closed catch `= $null` shadows the real probe; assert the value read is among the assignments (PB-0056).
trap: an unasserted field is an unguarded field — mutations that only change unconsumed counters SURVIVE (S1-14: 3 of 17).
trap: sha256-pin the scratch copy before a mutation matrix, take a baseline failure set, and print NO-OP when a mutation does not apply (PB-0055, PB-0059).
do not: export a key, delete a Hello container, write PassportForWork policy back, or invoke dsregcmd — all four are asserted negative by tests. Remediation stays GATED.
open blocker: no Windows host. Nothing has run on Windows — every detector is L0 on behaviour. Plus Q-4: a human must settle the contract-vs-Microsoft NGC path conflict.
