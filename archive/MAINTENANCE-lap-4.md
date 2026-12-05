# MAINTENANCE archive — Lap 4 wrap (rolled at turn 59, S9 rollover to Lap 5)

Rolled from `MAINTENANCE.md` at Lap 4 → Lap 5 rollover (§5, §8 S9).

## LAP 4 OUTCOMES (turns 55–58)

- **L4-01 [DONE · turn 55 · §8 S10 EXIT MET]:** Read-only `System`/`TPM-WMI`
  event-log signal audit (`1808`/`1801`/`1795`/`1802`/`1803`/`1032`/`1797`) in
  `Get-SecureBootEventLogState` / `Resolve-SecureBootEventSignals` + BitLocker
  recovery-key escrow warning + UI green-checkmark caveat (`R-0060`/`R-0061`);
  `SecureBootEventSignalTest` (+16 tests, 8/8 mutation); `S10-02` added to
  `docs/s2-coverage.json` / `docs/S2-COVERAGE.md` (V-112 PASS); `PB-0124`/`PB-0125`,
  `G-098`/`G-099`.
- **L4-02 [DONE · turn 56 · S4-01]:** Read-only BitLocker-first protector
  inventory (`Resolve-BitLockerSafetyState` / `Get-BitLockerSafetyState`,
  `S4` registered `Implemented = $true`, `Mutating = $false`, `Firmware = $true`,
  placed after `'S7'` in `Invoke-Phase` to preserve legacy `'S5' {` slices);
  6-state classification, immediate 48-digit `RecoveryPassword` redaction
  (`«REDACTED:BitLockerRecoveryPassword:<len>»`), `ProtectionStatus = Off`
  suspended/clear-key separation, CIM fallback without `GetKeyProtectorNumericalPassword`,
  escrow guidance & firmware-change risk warning (`R-0062`/`R-0063`);
  `tests/test_bitlocker_safety.py` (+18 tests, 8/8 mutation); `PB-0126`/`PB-0127`,
  `G-100`/`G-101`.
- **L4-03 [DONE · turn 57 · S4-02 / §8 S4 EXIT MET]:** Read-only TPM ownership
  & state audit (`Resolve-TpmOwnershipState` / `Get-TpmOwnershipState`, 5 verdicts,
  immediate `OwnerAuth` length-only redaction, `Win32_Tpm` `TpmReady` fail-closed
  honesty, cross-coupled TPM-clear BitLocker hazard) + BIOS auth/DFCI menu lock
  (reusing `Get-DfciState` with `G-009` non-unlock guidance) & HP/Lenovo/Dell
  OEM BIOS WMI interface probes + SMBIOS hardware IDs with explicit
  `SmbiosAvailable = $false` + `ProbeErrors` degradation on both catch and empty
  paths (`S3 X-4` / `V-115` 5/5 PASS); `R-0064`/`R-0065`;
  `tests/test_s4_hardware_safety.py` (+15 tests, 8/8 mutation); `PB-0128`/`PB-0129`,
  `G-102`/`G-103`.
- **L4-04 [DONE · turn 58 · R-Cycle]:** Rotated §7.4 watchlist (checked:
  Entra/Intune management-plane abuse, DRS/device-code, S5 denylist currency;
  skipped: firmware/UEFI & Secure Boot servicing, covered turns 55–57);
  superseded expired `R-0004` (`2026-03-04`) with `L2` `R-0066` (Graph `/beta`
  `mobileDeviceManagementPolicy` `isMdmEnrollmentDuringRegistrationDisabled`);
  promoted `AADSTS530036` from L1 to `L2` (`R-0067`, cloud-only Entra CA
  protocol-tracking refresh-token error + DRS `01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9`
  enforcement, documented in `docs/COMPANION-ACTIONS.md` §§10–11); re-verified
  S5 Intune/Entra/DRS endpoints (`R-0068`); added
  `tests/test_research_currency.py` (+9 tests, 5/5 mutation); `PB-0130`/`PB-0131`,
  `G-104`/`G-105`.
- **L4-05 [CARRIED TO LAP 5 AS L5-05 · Human]:** Resolve `Q-4` (NGC container
  path) and execute `docs/RUNBOOK-LAB.md` on isolated physical hardware.
