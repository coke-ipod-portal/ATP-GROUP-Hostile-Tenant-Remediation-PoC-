# MAINTENANCE — Adversarial-Tenant Local IR PoC

Contract: **3.0.0** · hash in `agent/CONTRACT.sha256` · Durable schemas for the
JSONL files live here because JSONL cannot hold comments. Never hand-edit
`agent/PLAYBOOK.jsonl`; emit a delta and let `tools/playbook.py` merge it (§5.5).

**Schemas**
- `agent/RESEARCH.jsonl` — `id, claim, class, confidence, surfaces[], sources[{url,title,retrieved,quote}], verified_on, expires_on, status, affects[]` (§7.3)
- `agent/PLAYBOOK.jsonl` — `pid, sig, kind, scope[], severity, status, trigger, wrong_assumption, root_cause, correction, oracle, guard, src[], helpful, harmful, seen, rrr, created, last_used, supersedes` (§6.2)
- `agent/TURNLOG.jsonl` — `turn, mode, predicted, observed, verdict, retrieved[], drift{}, notes` (§4.5, §6.9)

## STATE-INDEX
- cursor: **R-Cycle DONE / Lap 4** (S1 EXIT MET turn 31; S2 EXIT READY turn 42;
  S3 EXIT MET turn 53; S9 doc sync & Lap 4 rollover turn 54; S10 EXIT MET turn
  55; S4 EXIT MET turn 57; **Lap 4 R-Cycle DONE turn 58**; next: S9 Lap 4 wrap
  & Lap 5 rollover to S5 expansion / S6).
- contract: 3.0.0, hash match (`3ba5da65…`).
- surface status:
  - **S1**: EXIT MET (19 rows, **0 lack a test**, every row has a detector; S1-07
    deliberately PARTIAL; 0 executed on Windows, L0).
  - **S2**: EXIT READY (7 rows in `docs/S2-COVERAGE.md` incl. S10-01 & S10-02,
    0 lacking a detector, all five EXIT clauses evidenced; read-only, L0).
  - **S3**: **EXIT MET** (9 rows, 5/5 sub-clauses PASS via `tools/s3_exit.py` and
    pinned by V-115; all 7 contract-named CVEs accounted for: `CVE-2026-97631`
    PXE window S3-02, `CVE-2025-4275` Hydroph0bia S3-03, `CVE-2025-3052` dbx
    content S3-05, `CVE-2025-3462` + `CVE-2025-3463` ASUS DriverHub version gate
    S3-06, `CVE-2022-21894` BlackLotus/Baton Drop revocation audit S3-07,
    `CVE-2025-47827` UNRESOLVED/uncited; plus WPBT S3-01, lifecycle table S3-04,
    WDAC coverage audit S3-08, WinRE S3-09; all read-only, L0).
  - **S10**: **EXIT MET** (turn 55; read-only servicing registry audit in
    `Get-SecureBootTrustChainState` + read-only `System`/`TPM-WMI` event-log
    audit for `1808`/`1801`/`1795`/`1802`/`1803`/`1032`/`1797` in
    `Get-SecureBootEventLogState` / `Resolve-SecureBootEventSignals` + BitLocker
    recovery-key escrow warning + green-checkmark UI caveat + per-state fixtures
    and 8/8 mutation score; all read-only, L0).
  - **S4**: **EXIT MET** (turn 57; `Implemented = $true`, strictly read-only, L0;
    **S4-01** BitLocker-first protector inventory, 48-digit `RecoveryPassword`
    redaction, escrow guidance, and firmware-change risk warning landed turn 56;
    **S4-02** TPM ownership/state audit with `OwnerAuth` redaction & `Win32_Tpm`
    fallback honesty, DFCI BIOS lock audit reusing `Get-DfciState` with `G-009`
    unlock guidance, HP/Lenovo/Dell BIOS WMI interface probes, and SMBIOS
    hardware IDs with `X-4` degradation landed turn 57 with 8/8 mutation).
  - **S6**: STUBBED (`Implemented = $false`), queued in Lap 5 after S9 rollover.
  - **S5**: NRPT layer 1 implemented (`BR-001`, `BR-004`; `BR-002`/`BR-003`
    withdrawn); R-Cycle currency & `AADSTS530036` cloud-signal boundary verified
    turn 58 (`R-0067`/`R-0068`, `G-104`/`G-105`); DoH/DoT/DoQ + DRS rules queued
    for Lap 5; `docs/RUNBOOK-LAB.md` written, `NOT RUN` (L0).
  - **S7**: Journal creation, hash chain, installation binding, reversible vs
    irreversible plan split implemented (L1); store-level rollback gated.
  - **S8**: Strong (`tools/validate.py` 55 checks; 675 tests OK; 106 guards all
    PASSING; `pwsh` and `tree-sitter-powershell` absent in sandbox).
  - **S9**: Synchronized at turn 54; Lap 4 wrap & Lap 5 rollover due next turn.
- last 3 completed: **Lap 4 R-Cycle (`L4-04`): `R-0004` Superseded (`R-0066`),
  `AADSTS530036` L2 (`R-0067`), S5 Denylist Currency (`R-0068`) & Currency
  Guards** (turn 58; G-104/G-105, PB-0130/PB-0131) · **S4-02 TPM Ownership +
  DFCI BIOS Lock & Vendor Firmware Interface Audit (§8 S4 EXIT MET)** (turn 57;
  R-0064/R-0065, G-102/G-103, PB-0128/PB-0129) · **S4-01 BitLocker-First
  Read-Only Protector Inventory & Safety Audit** (turn 56; R-0062/R-0063,
  G-100/G-101, PB-0126/PB-0127).
- open P1/P2: 0/1 · drift 0 (normal work).
- **continuation bridge: `HANDOFF.md`** — read this file, then `HANDOFF.md`,
  then any failing guard.

## PLAN-THIS-LAP (Lap 4 — S10 EXIT → S4 EXIT → R-Cycle [AGENT WORK COMPLETE])
- **L4-01 [DONE · turn 55 · S10 EXIT MET]**: Read-only `System`/`TPM-WMI`
  event-log audit (`1808`/`1801`/`1795`/`1802`/`1803`/`1032`/`1797`) + BitLocker
  interaction warning + 6-state fixtures (`SecureBootEventSignalTest`, 16 tests,
  8/8 mutation) + `S10-02` in `docs/S2-COVERAGE.md` (V-112 PASS).
- **L4-02 [DONE · turn 56 · S4-01]**: Read-only BitLocker-first protector
  inventory (`Get-BitLockerSafetyState` / `Resolve-BitLockerSafetyState`,
  `Implemented = $true`), 48-digit `RecoveryPassword` redaction, escrow
  verification guidance, firmware-change risk warning, and 6-state fixtures
  (`tests/test_bitlocker_safety.py`, 18 tests, 8/8 mutation).
- **L4-03 [DONE · turn 57 · S4-02 / S4 EXIT MET]**: Read-only TPM ownership &
  state audit (`Resolve-TpmOwnershipState` / `Get-TpmOwnershipState`, 5 verdicts,
  `OwnerAuth` redaction, `Win32_Tpm` `TpmReady` fail-closed honesty, TPM-clear
  BitLocker hazard) + BIOS auth/DFCI lock & OEM BIOS WMI interface audit
  (`Resolve-FirmwareInterfaceState` / `Get-FirmwareInterfaceState`, HP/Lenovo/Dell
  read-only probes, SMBIOS `X-4` degradation, `Get-DfciState` reuse);
  `tests/test_s4_hardware_safety.py` (+15 tests -> 666, 8/8 mutation).
- **L4-04 [DONE · turn 58 · R-Cycle]**: Rotated §7.4 watchlist (checked:
  Entra/Intune abuse, DRS/device-code, S5 denylist; skipped: firmware/UEFI &
  Secure Boot servicing, checked turns 55–57); superseded expired `R-0004` with
  `L2` `R-0066` (`isMdmEnrollmentDuringRegistrationDisabled` Graph beta);
  promoted `AADSTS530036` to `L2` (`R-0067`, cloud-only Conditional Access
  protocol-tracking signal, documented in `docs/COMPANION-ACTIONS.md`);
  re-verified S5 Intune/Entra/DRS endpoints (`R-0068`); added
  `tests/test_research_currency.py` (+9 tests -> 675, 5/5 mutation).
- **L4-05 [P2 · Human]**: Resolve `Q-4` (NGC container path) and execute
  `docs/RUNBOOK-LAB.md` on isolated lab hardware (human-only; never agent-run).

## IMPLEMENTED-VS-CLAIMED (verified against live PoC `$script:Phases`)
- **Implemented (`Implemented = $true`)**: `S1` (read-only enrollment/MDM/MMP-C/
  IME/identity detectors), `S2` (read-only Device Link, OOBE guard, DFCI,
  key-store audit), `S3` (read-only WPBT, firmware CVEs, WDAC coverage, WinRE),
  `S10` (read-only Secure Boot servicing keys + `System`/`TPM-WMI` event-log
  signals + BitLocker interaction warning), `S4` (read-only S4-01 BitLocker-first
  protector inventory, redaction, escrow guidance, firmware-change risk warning;
  S4-02 TPM ownership/state, DFCI BIOS lock, HP/Lenovo/Dell BIOS WMI interfaces
  & SMBIOS hardware IDs; §8 S4 EXIT MET), `S5` (NRPT layer 1 emission for
  `BR-001`/`BR-004`, zero network calls), `S7` (gates, tenant binding,
  hash-chained journal, chain verification, reversible/irreversible plan split).
- **Stubbed (`Implemented = $false`)**: `S6` (persistent watch, post-reboot
  evidence). Store-level rollback in S7 and firmware mutation in S2 remain
  unimplemented/gated (`NOT RUN`).
- **Tooling**: `tools/validate.py` (55 checks), `tools/playbook.py` (131 entries
  from 64 deltas, idempotent), `tools/state.py`, `tools/s3_exit.py`,
  `tools/s{1,2,3}_coverage.py`, `tools/journal.py`.
- **Unverified**: **All PowerShell execution.** `pwsh` is absent in this Linux
  sandbox; every PoC behavior claim is `L0` / `UNVERIFIED` until human-attested
  on Windows.

## OPEN-QUESTIONS
- **Q-4 (NEEDS A HUMAN)**: Contract §8 S1 names
  `HKLM:\SOFTWARE\Microsoft\Cryptography\Ngc\*`; Microsoft states there are no
  physical NGC containers on disk or in registry (R-0014). S1-15 probes the
  contract path and reports absence as EXPECTED; human must resolve.
- **Q-1**: Should `-ConfirmTenantId` require the hostile tenant ID (journaled as
  an IOC, not trusted as authorization)? Leaning yes.
- **Q-2**: Does clearing order between MMP-C and classic MDM affect re-enrollment
  risk? Needs Windows lab evidence before implementing removal order.
- **Q-3**: Is `CVE-2025-47827` real? Contract §15 marks it UNRESOLVED; uncited.

## PLATFORM-CONSTRAINTS
PC-001 … PC-020 as seeded by contract §14. Additions:
- PC-021 (2026-12-04): `pwsh` is absent in this sandbox; PS parsing is `NOT RUN`.
- PC-022 (2026-12-04): Python 3.11 available; `tools/*.py` + `unittest` are the
  executable oracle tier.

## PLAYBOOK-ACTIVE (top 7, ranked)
1. **PB-0002** HIGH · Derive every state field from a command this turn, or `UNKNOWN`.
2. **PB-0122** HIGH · Parse typed ledger fields structurally (never `if m:` over `str(dict)`); verify all recorded digests/phases in V-109.
3. **PB-0120** HIGH · Mutation-test source-scanning auditors before trusting their verdicts.
4. **PB-0011** HIGH · Never inspect an artifact by mutating it; verify on a copy.
5. **PB-0007** HIGH · Never satisfy a check by editing text to match it; fix the logic or split the check.
6. **PB-0008** HIGH · Structural checks over line-oriented data must be line-scoped and mutation-tested both ways.
7. **PB-0003** HIGH · Absent input ⇒ `NOT RUN`, never `PASS`.

## PLAYBOOK-REJECTED
(none)

## DRIFT
- Ledger-derived, one line per TURNLOG entry (§6.9 totals as recorded; source of
  truth is `python3 tools/state.py`).

- turn 58 (2026-12-04Tag0000, ADOPT / R): **drift 0** — all components zero
  (Lap 4 R-Cycle `L4-04`: `R-0004` superseded by `L2` `R-0066`, `AADSTS530036`
  promoted to `L2` `R-0067` as cloud-only CA protocol-tracking signal in
  `docs/COMPANION-ACTIONS.md`, S5 Intune/Entra/DRS denylist currency verified
  `R-0068`; `ResearchCurrencyAndSupersessionTest` +9 tests -> 675, 5/5 mutation;
  PB-0130/PB-0131; G-104/G-105)
- turn 57 (2026-12-04Taf0000, ADOPT / S4): **drift 0** — all components zero
  (S4-02 read-only TPM ownership/state + DFCI BIOS lock & HP/Lenovo/Dell vendor
  BIOS WMI interface + SMBIOS hardware IDs audit, §8 S4 EXIT MET;
  S4HardwareSafetyAuditTest +15 tests -> 666, 8/8 mutation; R-0064/R-0065;
  PB-0128/PB-0129; G-102/G-103; S3 X-4 5/5 PASS)
- turn 56 (2026-12-04Tae0000, ADOPT / S4): **drift 0** — all components zero
  (S4-01 BitLocker-first read-only protector inventory, 48-digit redaction,
  escrow guidance & firmware-change risk warning; `S4` `Implemented=$true`;
  BitLockerSafetyAuditTest +18 tests -> 651, 8/8 mutation; R-0062/R-0063;
  PB-0126/PB-0127; G-100/G-101)
- turn 55 (2026-12-04Tad0000, ADOPT / S10): **drift 0** — all components zero
  (S10-02 Secure Boot System/TPM-WMI event-log signal audit + BitLocker warning,
  §8 S10 EXIT MET; SecureBootEventSignalTest +16 tests -> 633, 8/8 mutation;
  R-0060/R-0061; PB-0124/PB-0125; G-098/G-099; S10-02 in docs/S2-COVERAGE.md)
- turn 54 (2026-12-04Tac0000, ADOPT / S9): **drift 0** — all components zero
  (S9 doc sync, V-109 silent-skip & phase-parity hardening, Lap 3 → Lap 4
  rollover; RecordsParityTest +5 tests -> 617; PB-0122/PB-0123; G-096/G-097)
- turn 53 (2026-12-04Tab0000, ADOPT): **drift 0** — all components zero (§8 S3
  EXIT audited clause by clause and MET, 5/5; tools/s3_exit.py + V-115; mutation
  10/10; PB-0120/PB-0121; G-094/G-095)
[DRIFT turns 1–52 archived in `archive/MAINTENANCE-lap-3-drift-history.md`,
`archive/MAINTENANCE-lap-3-turn50-drift-roll.md`,
`archive/MAINTENANCE-lap-3-turn49-50-drift-roll.md`, and
`archive/MAINTENANCE-lap-3-turn51-53-drift-roll.md`]

## RESEARCH-SNAPSHOT
- `agent/RESEARCH.jsonl`: **68 claims, 67 VALID, 1 EXPIRED** (`R-0004`, expired
  2026-03-04, retained append-only and **superseded turn 58 by `L2` `R-0066`**;
  0 unresolved expired claims). Turn 58 added `R-0066` (Graph beta
  `isMdmEnrollmentDuringRegistrationDisabled`), `R-0067` (`AADSTS530036`
  cloud-side CA protocol-tracking refresh-token error & DRS enforcement), and
  `R-0068` (Intune/Entra/DRS endpoint currency). Next expiring within 30d:
  `R-0007`, `R-0037` (`2026-12-18`).
- Standing weaknesses: `R-0012` MDM issuer CN literals rest on community
  write-ups + CSP structure (no Microsoft literal retrieved); `R-0013` confirms
  PRT is opaque locally so only cloud session revocation proves invalidation.

## LAB-READINESS
Gate (§11.2) **not met**. `S1`, `S2`, `S3`, `S10`, `S4`, `S5` have read-only/plan
code in the PoC but are **L0** (never run on Windows); `S6` is stubbed (L0);
`S7` is L1; `S8` is L2 (Linux only). Prerequisites (§11.3) unmet. Device
Association requires physical hardware + TPM 2.0 (VMs unsupported, §11.6).

## ARCHIVE
- `archive/MAINTENANCE-lap-1-history.md` — Lap 1 narrative & stabilizations 1–4.
- `archive/MAINTENANCE-lap-2-plan-history.md` — Lap 2 plan entries.
- `archive/MAINTENANCE-lap-3.md` — Lap 3 turn 53 wrap & plan entries 0a13–0a16.
- `archive/MAINTENANCE-lap-3-*.md` — Lap 3 turn details (48–52), last-completed
  history, and rolled DRIFT logs (`*drift*.md` filename required by V-107).
