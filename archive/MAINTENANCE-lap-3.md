# MAINTENANCE archive — Lap 3 wrap (rolled at turn 54, S9 rollover to Lap 4)

Rolled from `MAINTENANCE.md` at Lap 3 → Lap 4 rollover (§5, §8 S9).

## TURN 53 — S3 WRAP: the EXIT clause had five parts and had never been read

- **the verdict was prose; it is now derived**. `tools/s3_exit.py` splits the
  §8 S3 EXIT sentence into the five things it actually asserts and decides each
  over the repo: X-1 CVE coverage, X-2 research-driven (not vendor assertion),
  X-3 every detector reaches a VALID entry (body -> constant -> caller),
  X-4 graceful SMBIOS failure on EVERY try path, X-5 life-cycle dates separate
  with no boolean. Result **5/5 PASS, S3 EXIT MET**, recorded as data in
  `docs/s3-coverage.json` and re-derived by **V-115** so a stale verdict fails
  the build. 10/10 mutations to these checks are caught.
- **the auditor was wrong seven times before it was right** (PB-0120): a regex
  literal with an unbalanced brace cut a function 20 lines short; a `<#` block
  comment swallowed another; an optional regex group matched empty instead of
  the tag on the same line (25 false "untagged"); line-above inheritance hid a
  real missing tag; "any one good catch" passed a lying second path; a catch
  that recorded the error AND set `SmbiosAvailable=$true` passed entirely. Each
  one produced a plausible verdict, which is worse than a crash.
- **four real source fixes**, not check relaxations: `DriverHubProbePaths`,
  `DriverHubUninstallKeys`, `SecureBootBits`, `ProductionPca2011DbxMarker`,
  `CveLifecycle`, `SecureBootKeyStoreNames` gained the `# SRC:` tags their prose
  implied. `S3ExitAuditorTest` (5 tests) pins the scanner bugs; suite 607 -> 612.

## PLAN-THIS-LAP (Lap 3 completed entries 0a13–0a16)

0a16. **S3's artifacts are complete; its EXIT is not, and those are different
   sentences.** Four artifacts ship as read-only audits. The §8 S3 EXIT clause is
   "every CVE represented as a parameterized check driven by live research
   entries, each degrading gracefully when SMBIOS is unavailable, with
   advisory-lifecycle dates stored separately" - audited and MET at turn 53.
0a15. **S3-08 changed the artifact, and the research is why.** "Ship a WDAC
   policy" became "audit whether any deployed policy could block anything",
   because UMCI and enforcement both default OFF.
0a14. **S3-07 answered a narrower question than asked, and that was the work.**
   The plan said "BlackLotus ESP scan". A user-mode tool cannot do it (R-0053), so
   the shipped detector audits the **dbx revocation state** instead - the only
   locally decidable fact that changes the outcome.
0a13. **S3 Lap 3's CVE life-cycle is five dated phases, not one word** (turn 46).
   `Get-FirmwareCveLifecycleState` renders a DATA table with six fields per CVE
   and NO boolean; `FirmwareState` is UNKNOWN for every row and is never derived.
