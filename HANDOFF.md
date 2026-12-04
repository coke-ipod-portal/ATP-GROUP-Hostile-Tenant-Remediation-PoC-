cursor: S1 / Lap 3 | contract: 3.0.0 (match) | branch: arena/c9505a96-atp-group-hostile-tenant-remed
last green: python3 tools/validate.py && python3 -m unittest discover -s tests | head: b40c8cb
next action (single): S1-11 (dmwappushservice) in docs/s1-coverage.json — its service half is ALREADY measured by Get-MdmPushTaskState (PushServicePresent/Status/StartType/Disabled, plus the three-valued guard), so wiring that into the S1-11 row and asserting it is the cheap half; only the dmwappushservice registry/presence widening is new. Do NOT start S1-17: its artifact list is file extensions only with no Microsoft source, so §7.4 makes it L1 — it needs a sourced pattern table FIRST, not a filename glob. After S1-11: S1-10 (root\cimv2\mdm\dmmap), then S1-16, then S1-17 with research.
start command: python3 tools/state.py && /tmp/tsvenv/bin/python tools/validate.py; python3 -m unittest discover -s tests
metrics: python3 tools/state.py drift -- never hand-type a number (PB-0016, V-097, V-107). V-109 fails if validation/records.json digests go stale.
PS syntax: V-031 via tree-sitter-powershell. Without it V-031 is NOT RUN, never PASS. V-030 needs real pwsh.
trap: a status code is not a verdict — classify BY VALUE against a citable table, mask to 32 bits (LastTaskResult is Int32, so 0x82AC0204 arrives as -2102656508), and give every uncovered code UNRECOGNISED. `-ne 0` and `-ne 0x82AC0204` are the SAME bug twice (R-0017, PB-0063).
trap: assert a branch is REACHABLE and a probe's RESULT IS USED, not that they exist — else-guards with a `$true` condition, and probes whose field is separately assignable, both survive (M7/M9/M10, PB-0064).
trap: in a Python RAW string `\\$` is an escaped backslash plus an END ANCHOR, not a dollar — such a pattern matches nothing forever, and every negative assertion then passes vacuously (PB-0065).
trap: a concrete path or GUID in the CONTRACT is a CLAIM, not evidence — §8 S1's Cryptography\Ngc path does not exist per Microsoft, and implementing it literally is a false negative on every healthy device (PB-0062). Read Q-4 before touching S1-15.
trap: strip comments AND string literals before scanning for forbidden APIs — this detector's own warnings say 'certutil -DeleteHelloContainer is a gated human action' (PB-0054/PB-0060, four sightings).
trap: when two declarations of the same thing exist, PowerShell uses the LAST — a test that reads the first passes while the running code is wrong.
trap: probe_rhs takes the LAST assignment, so a fail-closed catch `= $null` shadows the real probe; assert the value read is among the assignments (PB-0056).
trap: an unasserted field is an unguarded field — mutations that only change unconsumed counters SURVIVE (S1-14: 3 of 17).
trap: sha256-pin the scratch copy before a mutation matrix, take a baseline failure set, and print NO-OP when a mutation does not apply (PB-0055, PB-0059).
do not: start/register/delete a scheduled task, start or stop dmwappushservice, or trigger a sync — an audit reads the push channel, it does not pull it. Nor: export a key, delete a Hello container, write PassportForWork policy back, or invoke dsregcmd — all four are asserted negative by tests. Remediation stays GATED.
open blocker: no Windows host. Nothing has run on Windows — every detector is L0 on behaviour. Plus Q-4: a human must settle the contract-vs-Microsoft NGC path conflict.
