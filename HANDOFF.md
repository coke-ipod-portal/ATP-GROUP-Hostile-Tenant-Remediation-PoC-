cursor: S1 / Lap 3 | contract: 3.0.0 (match) | branch: arena/c9505a96-atp-group-hostile-tenant-remed
last green: python3 tools/validate.py && python3 -m unittest discover -s tests | head: 93d35e1
next action (single): S1-15 (NGC/WHfB) in docs/s1-coverage.json — research the NGC key hierarchy FIRST; a WHfB key is TPM-bound and enumeration must stay read-only (no key export, ever), so expect another inventory-plus-negatives deliverable. Then implement, test, and flip the row LAST.
start command: python3 tools/state.py && /tmp/tsvenv/bin/python tools/validate.py; python3 -m unittest discover -s tests
metrics: python3 tools/state.py drift -- never hand-type a number (PB-0016, V-097, V-107). V-109 fails if validation/records.json digests go stale.
PS syntax: V-031 via tree-sitter-powershell. Without it V-031 is NOT RUN, never PASS. V-030 needs real pwsh.
trap: strip comments before scanning for forbidden APIs — a detector that documents what it REFUSES to do contains every forbidden name in that prose, and the test fails on the prohibition (PB-0060). Use _PsFunctionAssertions.code_only().
trap: your test's token may be an initialiser, a comment, OR a docstring — deleting the SslClientCertReference read left the name in a comment and assertIn passed (PB-0054, four sightings). Assert the assignment RHS or the operator-facing string.
trap: probe_rhs takes the LAST assignment, so in a try/catch a fail-closed `= $null` shadows the real probe; assert the CIM/value read is among the assignments, not the last one (PB-0056).
trap: an unasserted field is an unguarded field, and a mutation that changes a counter nothing consumes will SURVIVE — 3 of 17 S1-14 mutations escaped on exactly this.
trap: a mutation matrix in a scratch copy reports false survivors when the copy is stale — sha256-pin the copy, take a baseline failure set, and score only NEW failures (PB-0055, PB-0059).
trap: a check must be able to PASS. V-107's first DRIFT rule demanded a lexicographic turn id no honest document could contain (PB-0058).
trap: NEVER add a network call — V-101 and V-105 fail the build. A PRT is opaque, so no local code can prove a token is unusable; only cloud revocation settles it, and that is a companion action.
do not: read a cache file's contents, decrypt a session key, or instantiate the ProofOfPossession COM interface — that turns an IR tool into a credential tool (§2.4, §17.2). No key export, ever.
open blocker: no Windows host. Nothing here has run on Windows — every detector is L0 on behaviour. Get-PrtWamState, X509Store, Get-Service, Get-CimInstance and Get-ScheduledTask are all unexercised.
