cursor: S1 / Lap 3 | contract: 3.0.0 (match) | branch: arena/c9505a96-atp-group-hostile-tenant-remed
last green: python3 tools/validate.py && python3 -m unittest discover -s tests | head: eba9e05
next action (single): S1-14 (PRT / WAM) in docs/s1-coverage.json — research FIRST whether the PRT is observable without SSPI calls; if it is not, the deliverable is a documented negative and the row says so, not a fake reader. Then implement read-only, test, and flip the row LAST.
start command: python3 tools/state.py && /tmp/tsvenv/bin/python tools/validate.py; python3 -m unittest discover -s tests
metrics: python3 tools/state.py drift -- never hand-type a number (PB-0016, V-097, V-107). V-109 fails if validation/records.json digests go stale.
PS syntax: V-031 via tree-sitter-powershell. Without it V-031 is NOT RUN, never PASS. V-030 needs real pwsh.
trap: your test's token may be a COMMENT, not code — deleting the SslClientCertReference read left the name in my own comment and assertIn passed (PB-0054). Assert the assignment RHS.
trap: probe_rhs cannot see fields computed inside the [pscustomobject]@{} return literal; use probe_literal_rhs, never downgrade to assertIn (PB-0056).
trap: a mutation matrix in a scratch copy missing docs/agent/contract reports EVERY mutation KILLED by the same two ERRORs — take a baseline failure set and score only NEW failures (PB-0055).
trap: a check must be able to pass. V-107's first DRIFT rule demanded a lexicographic turn id that no honest document could contain. Run every new check against a REPAIRED repo before believing it.
trap: a STARTING FACT IS NOT A GUARD. The sandbox can reset git objects while keeping the worktree; compare `git archive origin/<branch>` against the worktree, never assume a reset lost work (PC-019).
trap: shape is asserted where data is CONSUMED, not where it is stored. Read-EnrollmentFixture returned Ok/Reason/Records while its caller read $src.RootPresent and StrictMode killed every run (PB-0044).
trap: a negative test built as a list of forbidden phrasings tests your imagination (PB-0049). Allowlist X and fail everything else.
trap: a check written to catch a bug must be run against that bug, REVERTED, before it is believed (PB-0046).
trap: NEVER add a network call to verify collateral — V-101 fails the build on Resolve-DnsName/Invoke-WebRequest (PB-0036). V-105 forbids INVOKING dsregcmd for the same reason.
trap: the documented MDM channel is the WILDCARD *.dm.microsoft.com, not enrollment.manage.microsoft.com (PB-0033). NRPT resolves NAMES not PATHS (PB-0034).
do not: touch agent/ or validation/ from a check or test (V-096); leave a refused delta in agent/deltas/ (PB-0015); delete an MDM or MS-Organization-Access certificate — remediation stays GATED, it forces re-enrollment.
open blocker: no Windows host. Nothing in this PoC has ever run on Windows — every detector is L0 on behaviour. X509Store, Get-Service, Get-FileHash and Get-ScheduledTask are all untested there.
