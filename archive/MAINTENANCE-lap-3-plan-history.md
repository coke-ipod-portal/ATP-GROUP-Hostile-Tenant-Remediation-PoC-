
## Rolled at turn 46 (MAINTENANCE.md reached 250-cap)
0a12. **Turn 44 shipped S3-02 and refused to answer the question it could not see.**
   CVE-2026-97631 is an EDK II PXE driver overflow reachable ONLY during a PXE
   boot, so the local question is not "is this firmware patched" - the advisory
   scopes the flaw to an upstream revision and no complete public vendor-affected
   list exists - but "is the exposure window open on this endpoint" (R-0043,
   R-0044). `Get-PxeExposureState` reads firmware identity from `Win32_BIOS` (which
   has NO boot-order property - a test forbids inventing one) and the boot order
   from `bcdedit /enum {fwbootmgr}`, then ranks exposure by POSITION: a network
   entry that follows the disk entry does not open the window on a normal boot, and
   a network entry seen alone cannot claim "first" because no competing entry was
   observed. `PatchState` is pinned to `UNKNOWN` with a test forbidding any other
   assignment. Life-cycle dates are kept separate per §4.3. **Mutation 11/11 on the
   first pass** - second turn running. **NEXT TURN: S3-03**, the remaining CVEs as
   ONE more parameterized check (CVE-2025-4275 Hydroph0bia: Insyde H2O detection via
   SMBIOS plus a read-only probe for the SecureFlash variable pair), reusing this
   turn's SMBIOS-with-graceful-degradation pattern rather than rebuilding it.
0a11. **Turn 43 advanced the cursor to S3 and shipped ONE of its four artifacts.**
   WPBT is the right first choice because it is the only S3 persistence a disk
   wipe does not touch: firmware publishes a PE image, Windows rewrites it to
   `System32\wpbbin.exe` and Session Manager launches it every boot, before
   security software (R-0041). `Get-WpbtState` reads the ACPI enumeration, counts
   WPBT from `EnumSystemFirmwareTables` (never from `GetSystemFirmwareTable`,
   which returns only the FIRST table per signature), hashes the table over its
   own header-declared Length, and reports `wpbbin.exe` and `DisableWpbtExecution`
   read-only. The design turns on three negatives that prove nothing: a size
   probe returning 0 is a FAILURE not an empty list, `NOT-SEEN` is not absence
   because the loader scans low memory, and an absent `wpbbin.exe` asserts
   nothing because it is rewritten each boot and can self-delete. The
   `DisableWpbtExecution` blocker is undocumented in every source, so it is
   reported and never set. **Mutation 10/10 on the FIRST PASS** - the first time
   in this lap - because the assertions were written against live branches from
   the outset (PB-0103). **NEXT TURN: S3-02, firmware CVEs as parameterized
   checks** driven by live research entries with graceful SMBIOS degradation;
   do not build all four at once (§10.3.6).
0a6. **Turn 38 ran the §6.10 calibration against PB-0089 and it survived — it is
   real, not folklore.** A six-mutant harness that preserves each test's asserted
   LITERAL while breaking the logic killed only 3/6. The worst survivor: the whole
   1300 partial-privilege check could be rewritten as `if ($false -and $lastErr -eq
   1300)` with its test still green, because the test asserted the literal was
   PRESENT rather than that it DECIDED. Also `$isGzip = (...)` left beside
   `if ($false)` (computed then ignored) and the all-failed branch re-pointed while
   'UNKNOWN' stayed elsewhere in the file. All three repaired (regex the `if`
   clause out and reject `$false -and`/`$true -or`; or anchor with `index(...)` plus
   a bounded window and `assertNotIn` the wrong verdict), now 6/6. New guard V-113
   (`check_guards_assert_decisions`) is scoped to three tokens — 1300, `$isGzip`,
   `$dfciTotal` — because a static sweep for the same shape flagged 20 tests of
   which only 3 were real. **V-113 was self-tested in both directions** (hollow
   test -> FAIL, repaired test -> PASS); a detector nobody can kill is a detector
   nobody should trust. Lesson recorded as PB-0096, G-070.
