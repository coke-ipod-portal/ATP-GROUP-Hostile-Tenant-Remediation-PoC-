# MAINTENANCE archive — Lap 5 wrap (rolled at turn 64, S9 rollover to Lap 6)

Rolled from `MAINTENANCE.md` at Lap 5 → Lap 6 rollover (§5, §8 S9).

## LAP 5 OUTCOMES (turns 59–63)

- **Turn 59 [DONE · S9 Lap 4 Wrap & Lap 5 Rollover]:** Synced `README.md` with
  S10/S4/R-Cycle; archived Lap 4 in `archive/MAINTENANCE-lap-4.md` and rolled
  turns 54–58 DRIFT to `archive/MAINTENANCE-lap-4-turn54-58-drift-roll.md`;
  seeded Lap 5 (`L5-01`..`L5-05`); added `ReadmeSurfaceParityTest` (+5 tests ->
  680, 5/5 mutation); `PB-0132`, `G-106`.
- **L5-01 [DONE · turn 60 · S5-01 / §8 S5 EXIT READY (L0 on Linux)]:** Added L2
  NRPT rules `BR-005` (`*.manage.microsoft.com`), `BR-006`
  (`enterpriseregistration.windows.net`), `BR-007`
  (`certauth.enterpriseregistration.windows.net`), and `BR-008`
  (`device.login.microsoftonline.com`), plus read-only OS/Edge/Chrome DoH &
  TCP/UDP 853 audit and reversible containment plan (`DoHPolicy=1` Prohibit,
  banning `DoHPolicy=3` Require encryption); synced `docs/RUNBOOK-LAB.md` (`NOT
  RUN` L0); ran turn-60 §6.10 calibration (`PB-0030`/`PB-0033`); `R-0069`/`R-0070`;
  `EncryptedDnsAndDrsContainmentTest` (+12 tests -> 692, 8/8 mutation);
  `PB-0133`/`PB-0134`, `G-107`/`G-108`.
- **L5-02 [DONE · turn 61 · S6-01]:** Appended `R-0071` (Huntress + Unit 42
  rogue-device registration fingerprints) and `R-0072` (MDM Diagnostics Event
  75/76 + `Unregister-ScheduledTask` symmetry); implemented
  `Compare-PostRebootEvidence`, `Test-RogueDeviceFingerprint` (`-ExtraPatterns`),
  `Get-WatchTaskPlan`, `Get-PostRebootWatchState`; flipped `S6`
  `Implemented = $true` (`Mutating = $false`, **0 stub phases remaining** across
  all 8 PoC phases); synced `README.md` (`G-106`); `S6PostRebootWatchTest` (+15
  tests -> 707, 8/8 mutation); `PB-0135`/`PB-0136`, `G-109`/`G-110`.
- **L5-03 [DONE · turn 62 · S6-02 / §8 S6 EXIT READY (L0 on Linux)]:** Added
  `Get-S6BaselineFromJournal` (hash-chain-verified S7 baseline loader failing
  closed as `BASELINE-CHAIN-INVALID`), `Test-WatchTaskSymmetry`, and all
  remaining S6 recurrence channels (MDM certs, policy providers, NGC/WHfB keys,
  PRT after reboot, device-code auth success vs blocked); proved byte-identical
  disposable watch install/remove symmetry, `-WhatIf` non-mutation,
  tampered-journal refusal, and runtime-constructed JWT/PRT redaction in
  `S6ExitFixtureHarnessTest` (+14 tests -> 721, 8/8 mutation); synced `README.md`;
  `PB-0137`/`PB-0138`, `G-111`/`G-112`.
- **L5-04 [DONE · turn 63 · Lap 5 R-Cycle & Expiry Rotation]:** Within 5/5 web
  budget, proactively rotated imminent-expiry claims (`2026-12-18`) append-only:
  `R-0073` (`L2`, supersedes `R-0007`, expires `2027-03-04`) and `R-0074` (`L2`,
  supersedes `R-0037`, expires `2027-03-04`); logged §7.4 watchlist check
  `R-0075` (`L2`, expires `2027-01-03`) covering Microsoft `KB5132953`
  (2026-10-22: post-2026-10-19 Windows Production PCA 2011 expiration freezes
  2011 Windows Boot Manager binaries with no future security patches and creates
  a custom-WDAC PCA 2011 pinning hazard) plus `CVE-2026-97631` Dec 2026 status
  (`edk2-stable202611`, non-KEV, uneven OEM delivery -> `PatchState UNKNOWN`);
  updated `docs/COMPANION-ACTIONS.md` §12; added `unrotated_expiring_claims` &
  `Lap5RCycleCurrencyTest` (+8 tests -> 729, 6/6 mutation); `PB-0139`/`PB-0140`,
  `G-113`/`G-114`.
- **L5-05 [CARRIED TO LAP 6 AS L6-05 · Human]:** Resolve `Q-4` (NGC container
  path) and execute `docs/RUNBOOK-LAB.md` on isolated physical hardware
  (`L4-HW`, human-only; never agent-run).
