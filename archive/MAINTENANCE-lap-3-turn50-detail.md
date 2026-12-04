# MAINTENANCE lap-3 — TURN 50 detail (S3-07 Baton Drop revocation)

Rolled out of `MAINTENANCE.md` at turn 51 to keep the file under its §5 cap.


- **the scope finding IS the deliverable.** The naive plan was a bootkit scanner.
  R-0053 says a user-mode tool cannot see it: BlackLotus writes a malicious
  bootloader to the ESP and **locks the files**, and by the time Windows is up the
  bootmgr it replaced has already run. What IS decidable locally is whether the
  device has completed the **dbx revocation of the Windows Production PCA 2011**
  chain, which is what closes the rollback path Baton Drop abuses. Shipped that.
- **five states, never collapsed**: `REVOKED` (dbx contains 'Microsoft Windows
  Production PCA 2011'; the only state meaning the path is closed) ·
  `REVOCATION-DECLINED` (marker absent, 0x80 clear - **the default on a fully
  patched machine**) · `REVOCATION-PENDING` (asked, not delivered) ·
  `UNKNOWN` (dbx unreadable) · `UNREADABLE` (probe failed after Secure Boot was
  confirmed on). **dbx CONTENT outranks the registry flag both ways**: OEM and
  firmware dbx delivery bypasses `AvailableUpdates` entirely.
- **three claims deliberately NOT code.** (1) No bootkit detection - locked ESP
  files and event 1037 are corroboration, never a verdict. (2) **Certificate
  expiry is never a verdict input**: PCA 2011 expired 2026-10-19 and firmware
  validates at signing time, so an expired signer does not stop a vulnerable
  bootmgr from loading unless it is blocklisted. (3) No remediation action: the
  opt-in is irreversible while Secure Boot is on, survives a disk reformat, and
  breaks PXE boot - so the prerequisite is a BitLocker recovery key and a built
  recovery drive, not a command this script types.
- **mutation 16/18 -> 18/18.** Both survivors had to be diagnosed rather than
  "fixed". One was a BAD mutant (a ban-string on a rendered `Write-Status` line,
  which no static test can reach); one was a real gap in the per-flag output
  (unobserved vs explicit-0 rendered identically) and took FOUR test revisions
  because the first three each failed on correct code - PB-0114.
- **a five-turn-old staleness found and removed**: `tools/s3_coverage.py`
  hard-coded the §8 S3 EXIT table from turn 44 and kept claiming S3-03..S3-06 were
  NOT IMPLEMENTED while they shipped; V-112 passed throughout because it compares
  the file to the renderer. The table is now `exit_status` DATA in
  `docs/s3-coverage.json` (PB-0115, G-089).
- **next**: the WDAC WPBT blocking policy - the last unshipped S3 countermeasure.

## TURN 51 — S3-08 App Control coverage: installed is not enforcing
- **the queue item said "ship a WDAC policy that blocks WPBT". That was the wrong
  artifact**, and the research is what showed it. Microsoft's rule-option table
  (R-0055) says option 0 `Enabled:UMCI` is ABSENT by default - "by default, only
  kernel-mode binaries are restricted" - and option 3 `Enabled:Audit Mode` is
  PRESENT by default, logging what "would have been blocked". wpbbin.exe is a
  user-mode native binary. **So the default configuration cannot block it, and a
  device can show a deployed .cip plus a 3099 "policy loaded" event and still be
  wide open.** The deliverable is therefore a COVERAGE AUDIT, not a deployment.
- **four postures, and audit outranks UMCI**: a policy may set BOTH 0 and 3, and
  that combination blocks nothing, so `AUDIT-MODE` wins over `ENFORCED-UMCI`.
  Only `ENFORCED-UMCI` renders OK; a loaded audit policy - which LOOKS configured
  - renders NOT RUN.
- **three observables kept apart** (R-0056): the policy binary on disk (weakest),
  the 3099 load events, and the 3076/3077 would-have-blocked vs blocked split.
  Rule options are not text-readable from a .p7b/.cip without CiTool, so coverage
  stays **UNKNOWN rather than defaulting to the reassuring answer**, and the
  limitation is printed.
- **nothing is deployed, and that is pinned by test**: no `ConvertFrom-CIPolicy`,
  no CiTool, no `PS_UpdateAndCompareCIPolicy`, no file copy, no service control.
  A wrongly deployed WDAC policy can prevent boot.
- **a source disagreement is carried, not flattened** (R-0057): Microsoft's WPBT
  spec shows Code Integrity DOES gate the binary (execution status 3 on CI
  failure), while the operator write-ups present `DisableWpbtExecution` as the
  universal switch - and both note it is undocumented. That value is L1, read
  only, and already reported by S3-01.
- **mutation 13/20 -> 20/20.** Six survivors were real and all the same shape -
  a presence assertion satisfied by a switch LABEL whose arm wrote something else
  (PB-0117); one was a bad mutant. The fix was to assert the MAPPING.
- **next**: WinRE/recovery artifacts, the single open S3 artifact, then S3 WRAP.

