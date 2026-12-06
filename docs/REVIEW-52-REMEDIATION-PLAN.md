# Review-52 remediation plan

**Intake date:** 2026-12-05\
**Source:** user-provided code review in this conversation.\
**Status:** incremental triage as of 2026-12-05. Findings #1, #4, and #42 received static review against the current working tree in turn 81: #1 has a partial Audit guard but lacks the requested state snapshots; #4 shows the non-recursive task query and GUID/task-name mismatch; #42 has no `LibraryOnly` path. The remaining 49 findings have not been reconciled. No row is closed; static inspection is not Windows runtime evidence.

## Execution rules

- Follow the standing one-deliverable/one-verified-fix-per-turn budget. Reconcile each claim against the live code and tests before changing it.
- Do not perform remediation or test against a live host. Use disposable fixtures, mocks, and isolated Windows PowerShell 5.1 CI where available.
- User direction (turn 82): defer lab testing. Do not run physical, VM, firmware, hardware, reboot, or WinRE tests; keep those domains `NOT RUN`. This does not waive automated Linux/static/unit checks or mock-based regressions when implementation is permitted.
- Audit must remain read-only. For existing NRPT-name collisions, fail closed unless full prior state is captured and restoration is proven; do not blindly remove and re-add a rule.
- Keep zero-outbound behavior. Any filesystem scan must exclude network paths unless an explicitly permitted, local-only design is proven.
- This turn's GitHub connector lookup was `unsupported`; the contract therefore restricts this turn to planning. No source/test edits or fixes are claimed here.

## Work queue

| # | Acceptance target and guard/oracle | State |
|---:|---|---|
| 1 | Re-verify the recorded Audit/S5 plan-only latch. Prove default and explicit S5 Audit do not invoke writers; satisfy the stronger before/after NRPT and DNS-policy snapshot requested in #34 using isolated mocks. | Partial: latch/order guard present in current worktree; snapshots and Windows run remain open |
| 2 | Render the detailed S5 plan before `ShouldProcess`. For an existing rule name, use a safe update only if the complete prior state can be restored and that rollback is tested; otherwise refuse. Keep the journal aligned with actual writes and prior-state evidence; test refusal leaves both rule and journal unchanged. | Pending |
| 3 | Verify the WPBT signature and ACPI header layout from a raw-table fixture; correct the signature/Length offsets and assert both positive detection and malformed/not-seen behavior. | Pending |
| 4 | Enumerate EnterpriseMgmt tasks recursively and associate `PushLaunch`/`PushRenewal` with the GUID folder, not task name. Mock nested paths and empty/error cases. | Source pattern confirmed statically; Windows task enumeration unverified |
| 5 | Replace the invalid `Get-Sha256Hex -Path` call or add a tested path parameter set; hash a temporary policy file and assert S3-08 does not silently degrade. | Pending |
| 6 | Read the journal's actual `utc` field. Make malformed/missing records return `ChainValid = $false`, not throw; test valid, malformed, and truncated journals under strict mode. | Pending |
| 7 | Add reachability coverage for detectors. Wire them into S1 with fixtures or mark unsupported registry entries `Implemented = $false`; test the registry/body correspondence. | Pending |
| 8 | Initialize and populate `$script:LastDsregStatus` from the dsreg parser before dependent detectors run; test missing, valid, and malformed status under strict mode. | Pending |
| 9 | Reject unknown journal keys before serialization; assert all intended enumeration-evidence fields survive a round trip. | Pending |
| 10 | Read GPT recovery identity from `GptType` and attributes from the partition API; retain the MBR id-27 fallback. Test GPT, MBR, unavailable, and unrelated partition fixtures. | Pending |
| 11 | Close every token handle on success, failure, and early return; mock the API and assert one close per successful open. | Pending |
| 12 | Track prior privilege state as known/unknown; attempt best-effort restore when unknown and report restore failure. Test prior-enabled, prior-disabled, and missing-previous-state cases. | Pending |
| 13 | Hoist and guard token API `Add-Type` like the firmware API; invoke the enable path repeatedly in an isolated PowerShell test without duplicate-type failure. | Pending |
| 14 | Put X509 store closure in `finally`; inject a certificate-enumeration exception and assert closure still occurs. | Pending |
| 15 | Consolidate dbx reading and normalization so consumers share one read/hash and consistent absent/unreadable semantics; test empty, present, and access-denied cases. | Pending |
| 16 | Query provisioning event IDs with an explicit, bounded window and disclose that window; test old events outside the window are not called “never ran.” | Pending |
| 17 | Make rogue-artifact scanning explicit opt-in and local-only; exclude mapped/network roots, record each walked drive, and reject filter metacharacters `*?[]{}`. Test with a network-drive mock and adversarial filenames. | Pending |
| 18 | Create journals with collision-resistant names and exclusive creation; test two runs with the same frozen clock do not overwrite either journal. | Pending |
| 19 | Align Audit journaling with Audit-is-read-only. Prefer no mutation/no rollback-needed Audit records; test mode dispatch and binding behavior so Audit cannot create an unrollbackable mutation. | Pending |
| 20 | Replace stale skeleton/status/version and blanket rollback claims with verified capabilities; test documentation against the phase registry and actual reversal support. | Pending |
| 21 | Either use an explicit ordinal-ignore-case comparison or correct the comment to match ordinal comparison; add case-variant fixtures for the marker. | Pending |
| 22 | Record the intended safe LastError value or correct the “recorded verbatim” claim; test presence/absence and ensure no sensitive value reaches output. | Pending |
| 23 | Verify the correct research record for the WinRE servicing event before changing its `# SRC:` tag; make the validator prove the reference resolves and is unexpired. | Pending |
| 24 | Add comment-based help for `-EnrollmentFixturePath` and `-BlockRulePath`, including fixture/rule shapes; assert help contains both parameters. | Pending |
| 25 | Give Resume distinct behavior from Rollback; unsupported or unapplied operations must fail nonzero. Test interrupted-run continuation separately from reversal. | Pending |
| 26 | Document the exit-code table and test gate refusal, invalid phase, journal failure, and mutation failure mappings. | Pending |
| 27 | Surface stale source rows at runtime or report source retrieval-date bounds; test valid and expired rows without silently trusting expired provenance. | Pending |
| 28 | Define the identifier/redaction boundary in §17.2 and apply hashing consistently to identifiers; add positive and negative output/journal redaction tests. | Pending |
| 29 | Resolve `$script:DriverHubDefaultPort`, `$result.RpcPortConfigured`, `$script:EfiCertX509Sha256Guid`, and `$script:WinReGptAttributes` (see #10); keep `SetFirmwareEnvironmentVariableW` only if its declared-only role is explicit. Add a structural/use test. | Pending |
| 30 | Consolidate duplicated channel/event/name constants into one source of truth; add parity assertions where consumers need aliases. | Pending |
| 31 | Remove the constant-predicate WDAC filter or make the predicate genuinely per-element; prove output behavior with mixed parse results. | Pending |
| 32 | Remove the overwritten WPBT buffer allocation; add a structural guard against the dead allocation returning. | Pending |
| 33 | Count JoinInfo and TenantInfo independently rather than comparing their sum to one account cap; test one account with both surfaces. | Pending |
| 34 | Snapshot NRPT rules and the DNS policy key before/after default and explicit S5 Audit in an isolated child-process test; assert byte/value equality and zero writer calls. | Pending |
| 35 | Add a Windows PowerShell 5.1 journal round-trip test with 20 records containing quotes, pipes, angle brackets, and non-ASCII text; verify the hash chain. | Pending |
| 36 | Add a reachability test for `Get-*`/`ConvertFrom-*` functions, with an explicit allowlist for library-only helpers and registered phase entry points. | Pending |
| 37 | Add an unknown-key journal test that proves the record is refused or surfaced before chain/write success. | Pending |
| 38 | Validate required enrollment-fixture properties at parse time; malformed fixtures must return `Ok = $false` before rendering any partial findings. | Pending |
| 39 | Replace tautological watch-task assertions with an isolated behavioral test of generated install/remove commands and their cleanup symmetry. | Pending |
| 40 | Add mocked privilege enable/restore tests covering API success, previous state, restore failure, and handle cleanup. | Pending |
| 41 | Add German and French fixtures for reagentc and bcdedit parsing; distinguish a verified result from an explicit unknown/degraded result. | Pending |
| 42 | Add a `-LibraryOnly`/equivalent path that loads pure helpers without running main or exiting the caller; test dot-sourcing has no side effects and preserves PS 5.1 compatibility. | Source-confirmed: no `LibraryOnly` path; top-level dispatch/exit remains; PS runtime unverified |
| 43 | Define and implement a stable JSON output mode with one object per phase; test schema, serialization, and no mixed prose on the JSON channel. | Pending |
| 44 | Emit a final phase/status summary and return nonzero if any phase failed; test all-success, partial failure, and all-failed runs. | Pending |
| 45 | Define the status vocabulary and phase-level verdict; assert non-measurements are not labeled `OK` and per-check `OK` cannot imply phase success. | Pending |
| 46 | Add explicit `-JournalFile` selection with path/binding validation; test chosen, missing, and foreign journals. | Pending |
| 47 | Ship a JSON Schema and annotated sample for block rules; test valid, missing-field, withdrawn, and unsafe rules fail closed. | Pending |
| 48 | Add an in-file legend mapping CI/V/PB/G/R/S identifiers to their meaning and repository location; keep it synchronized with tests. | Pending |
| 49 | Derive Windows paths from `$env:WINDIR` or an injected root; test non-`C:` Windows roots and missing environment data. | Pending |
| 50 | Pass the constructed action and trigger to `Register-ScheduledTask`, correct quoting, and behavior-test generated install/remove commands in an isolated scheduler harness. | Pending |
| 51 | Distinguish scheduled-task read errors from true absence; use terminating error handling and recursive task enumeration; test access-denied, corrupt-store, and empty results. | Pending |
| 52 | Cache repeated read-only service/task/UEFI/dbx probes per run without hiding errors; assert call counts and that cached results do not cross runs. | Pending |

## Current turn boundary

This turn’s static source review: (1) `Invoke-AdversarialTenantIR.ps1` latches Audit into plan-only before dispatch and S5 returns before its NRPT writer, while `tests/test_audit_safety.py` checks the mocked writer but does not snapshot NRPT/DNS-policy state; (4) `Get-MdmPushTaskState` queries the non-wildcard EnterpriseMgmt root and `Get-EnrollmentInventory` compares `TaskName` to the enrollment GUID; (42) the parameter block has no `LibraryOnly` switch and the script reaches top-level dispatch/exit. Windows PowerShell behavior remains NOT RUN. The checkout was already dirty at HEAD `6c2d70b`; existing source/test/record changes were preserved. No source/test implementation was done in this RESEARCH-ONLY turn. All 52 rows remain open, with the other 49 unreconciled. User has deferred lab testing for now; keep lab/VM/hardware/firmware/reboot domains `NOT RUN`. Recheck connector/mode before source work; after permission, complete the #1/#34 state-snapshot guard first using isolated mocks, then address #4 and #42 in separate bounded turns.
