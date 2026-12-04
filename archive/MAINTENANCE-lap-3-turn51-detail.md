# MAINTENANCE lap-3 — TURN 51 detail (S3-08 WDAC WPBT coverage)

Rolled out of `MAINTENANCE.md` at turn 52 to keep the file under its §5 cap.


- **the queue item said "ship a WDAC policy that blocks WPBT". That was the wrong
  artifact**, and the research is what showed it. Microsoft's rule-option table
  (R-0055): option 0 `Enabled:UMCI` is ABSENT by default - "by default, only
  kernel-mode binaries are restricted" - and option 3 `Enabled:Audit Mode` is
  PRESENT by default, logging what "would have been blocked". wpbbin.exe is a
  user-mode native binary. **The default configuration cannot block it, and a
  device can show a deployed .cip plus a 3099 "policy loaded" event and still be
  wide open.** The deliverable is a COVERAGE AUDIT, not a deployment.
- **four postures, and audit outranks UMCI**: a policy may set BOTH 0 and 3, and
  that blocks nothing, so `AUDIT-MODE` wins. Only `ENFORCED-UMCI` renders OK; a
  loaded audit policy - which LOOKS configured - renders NOT RUN.
- **three observables kept apart** (R-0056): policy binary on disk (weakest), the
  3099 load events, and the 3076/3077 would-have-blocked vs blocked split. Rule
  options are not text-readable from a .p7b/.cip without CiTool, so coverage
  stays **UNKNOWN rather than defaulting to the reassuring answer**.
- **nothing is deployed, pinned by test**: no `ConvertFrom-CIPolicy`, no CiTool,
  no `PS_UpdateAndCompareCIPolicy`, no file copy, no service control.
- **a source disagreement carried, not flattened** (R-0057): Microsoft's WPBT spec
  shows Code Integrity DOES gate the binary (status 3 on CI failure), while the
  operator write-ups present `DisableWpbtExecution` as the universal switch - and
  both note it is undocumented (L1, read-only, already reported by S3-01).
- **mutation 13/20 -> 20/20.** Six survivors were real and all one shape - a
  presence assertion satisfied by a switch LABEL whose arm wrote something else
  (PB-0117); one was a bad mutant. The fix was to assert the MAPPING.
- **next**: WinRE/recovery artifacts, the single open S3 artifact, then S3 WRAP.

