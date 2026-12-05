# MAINTENANCE — Adversarial-Tenant Local IR PoC

Contract: **3.0.0** · hash in `agent/CONTRACT.sha256` · Durable schemas for the
JSONL files live here because JSONL cannot hold comments. Never hand-edit
`agent/PLAYBOOK.jsonl`; emit a delta and let `tools/playbook.py` merge it (§5.5).

**Schemas**
- `agent/RESEARCH.jsonl` — `id, claim, class, confidence, surfaces[], sources[{url,title,retrieved,quote}], verified_on, expires_on, status, affects[]` (§7.3)
- `agent/PLAYBOOK.jsonl` — `pid, sig, kind, scope[], severity, status, trigger, wrong_assumption, root_cause, correction, oracle, guard, src[], helpful, harmful, seen, rrr, created, last_used, supersedes` (§6.2)
- `agent/TURNLOG.jsonl` — `turn, mode, predicted, observed, verdict, retrieved[], drift{}, notes` (§4.5, §6.9)

## STATE-INDEX
- cursor: **S9 / Lap 5 Wrap** (`L5-01` S5 EXIT READY turn 60; `L5-02`/`L5-03`
  S6 EXIT READY turns 61–62; **`L5-04` Lap 5 R-Cycle & expiry rotation DONE
  (turn 63)**; S1 EXIT MET turn 31; S2 EXIT READY turn 42; S3 EXIT MET turn 53;
  S10 EXIT MET turn 55; S4 EXIT MET turn 57; S9 Lap 4 wrap turn 59; next:
  **S9 Lap 5 wrap & Lap 6 rollover**).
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
  - **S10**: **EXIT MET** (turn 55; read-only servicing keys + `System`/`TPM-WMI`
    event-log audit `1808`/`1801`/`1795`/`1802`/`1803`/`1032`/`1797` + BitLocker
    escrow warning + UI caveat; 8/8 mutation; L0).
  - **S4**: **EXIT MET** (turn 57; `Implemented = $true`, strictly read-only, L0;
    S4-01 BitLocker-first protector inventory, 48-digit redaction & escrow/risk
    guidance; S4-02 TPM ownership with `OwnerAuth` redaction & `Win32_Tpm`
    honesty, DFCI BIOS lock, HP/Lenovo/Dell BIOS WMI probes & SMBIOS `X-4`
    degradation; 8/8 mutation each).
  - **S5**: **EXIT READY (L0 on Linux)** (turn 60; 6 emittable L2-backed NRPT
    rules `BR-001`, `BR-004`, `BR-005` `*.manage.microsoft.com`, `BR-006`
    `enterpriseregistration.windows.net`, `BR-007`
    `certauth.enterpriseregistration.windows.net`, `BR-008`
    `device.login.microsoftonline.com` + 2 withdrawn `BR-002`/`BR-003`;
    read-only OS/Edge/Chrome DoH & TCP/UDP 853 audit + reversible `DoHPolicy=1`
    / `off` / `853` containment plan banning `DoHPolicy=3` Require encryption,
    `R-0068`/`R-0069`/`R-0070`; `docs/RUNBOOK-LAB.md` updated, `NOT RUN` L0).
  - **S6**: **EXIT READY (L0 on Linux)** (turns 61–62; `Implemented = $true`,
    `Mutating = $false`; `Get-S6BaselineFromJournal` hash-chain-verified S7
    baseline loader failing closed as `BASELINE-CHAIN-INVALID`;
    `Compare-PostRebootEvidence` covering enrollments, Event 75/76, certs,
    policies, NGC/WHfB, PRT, device-code auth, `dcsvc`, IME & `EnterpriseMgmt`;
    `Test-RogueDeviceFingerprint` `R-0071` + `-ExtraPatterns`; `Get-WatchTaskPlan`
    & `Test-WatchTaskSymmetry` `R-0072` verified byte-identical on disposable
    fixtures; 29 S6 unit/fixture cases, 8/8 mutation each).
  - **S7**: Journal creation, hash chain, installation binding, reversible vs
    irreversible plan split implemented (L1); store-level rollback gated.
  - **S8**: Strong (`tools/validate.py` 55 checks; 729 tests OK; 115 guards all
    PASSING; `pwsh` and `tree-sitter-powershell` absent in sandbox).
  - **S9**: Synchronized & **EXIT MET** at turn 59 (`README.md` parity guarded
    by `G-106`, updated turn 62 for S6 EXIT READY; Lap 5 wrap queued next).
- last 3 completed: **`L5-04` Lap 5 R-Cycle & Expiry Rotation** (turn 63;
  proactively rotated `R-0007`->`R-0073` & `R-0037`->`R-0074` to `L2`, logged
  `KB5132953` post-Oct-2026 PCA 2011 bootloader freeze & WDAC pinning hazard +
  `CVE-2026-97631` `edk2-stable202611` non-KEV status in `R-0075` &
  `docs/COMPANION-ACTIONS.md` §12, `Lap5RCycleCurrencyTest` +8 -> 729, 6/6
  mutation; `PB-0139`/`PB-0140`, `G-113`/`G-114`) · **`L5-03` S6-02 / S6 EXIT
  READY** (turn 62; `Get-S6BaselineFromJournal`, `Test-WatchTaskSymmetry`,
  `S6ExitFixtureHarnessTest` +14 -> 721, 8/8 mutation; `PB-0137`/`PB-0138`,
  `G-111`/`G-112`) · **`L5-02` S6-01 Post-Reboot Evidence & Watch Plan** (turn
  61; `R-0071`/`R-0072`, 0 stubs, +15 -> 707, 8/8 mutation; `PB-0135`/`PB-0136`).
- open P1/P2: 0/2 · drift 0 (normal work).
- **continuation bridge: `HANDOFF.md`** — read this file, then `HANDOFF.md`,
  then any failing guard.

## PLAN-THIS-LAP (Lap 5 — S5 DoH/DoT/DoQ + DRS → S6 Watch & Evidence → R-Cycle & Calibration)
- **L5-01 [DONE · turn 60 · S5-01 / S5 EXIT READY]**: Added L2 NRPT rules
  `BR-005`..`BR-008`, DoH/DoT/DoQ audit & reversible plan (`DoHPolicy=1` Prohibit,
  never `3` Require), synced `docs/RUNBOOK-LAB.md`, turn-60 §6.10 calibration
  (`PB-0030`/`PB-0033`); `R-0069`/`R-0070`; `PB-0133`/`PB-0134`; `G-107`/`G-108`.
- **L5-02 [DONE · turn 61 · S6-01]**: Appended `R-0071`/`R-0072`; implemented
  `Compare-PostRebootEvidence`, `Test-RogueDeviceFingerprint` (`-ExtraPatterns`),
  `Get-WatchTaskPlan`, `Get-PostRebootWatchState`; flipped `S6` `Implemented = $true`
  (`Mutating = $false`, 0 stubs); synced `README.md` (`G-106`); +15 -> 707,
  8/8 mutation; `PB-0135`/`PB-0136`; `G-109`/`G-110`.
- **L5-03 [DONE · turn 62 · S6-02 / S6 EXIT READY]**: Added
  `Get-S6BaselineFromJournal` (fail-closed `BASELINE-CHAIN-INVALID` on broken
  S7 hash chain), `Test-WatchTaskSymmetry`, and all S6 recurrence channels
  (certs, policies, NGC/WHfB, PRT, device-code success vs blocked); verified
  byte-identical disposable watch install/remove symmetry, `-WhatIf` non-mutation,
  tampered-journal refusal, and JWT/PRT redaction in `S6ExitFixtureHarnessTest`
  (+14 -> 721, 8/8 mutation); synced `README.md`; `PB-0137`/`PB-0138`;
  `G-111`/`G-112`.
- **L5-04 [DONE · turn 63 · Lap 5 R-Cycle & Expiry Rotation]**: Proactively
  rotated `R-0007`->`R-0073` & `R-0037`->`R-0074` (`L2`, expiring `2027-03-04`)
  before `2026-12-18`; recorded §7.4 watchlist check `R-0075` (`KB5132953`
  Oct 19 2026 PCA 2011 bootloader freeze & WDAC pinning hazard + `CVE-2026-97631`
  `edk2-stable202611`/non-KEV `PatchState UNKNOWN`); updated
  `docs/COMPANION-ACTIONS.md` §12; added `unrotated_expiring_claims` &
  `Lap5RCycleCurrencyTest` (+8 -> 729, 6/6 mutation); `PB-0139`/`PB-0140`,
  `G-113`/`G-114`.
- **L5-05 [P2 · Human]**: Resolve `Q-4` (NGC container path) and execute
  `docs/RUNBOOK-LAB.md` on isolated physical hardware (`L4-HW`, human-only;
  never agent-run). Next agent turn: **S9 Lap 5 wrap & Lap 6 rollover**.

## IMPLEMENTED-VS-CLAIMED (verified against live PoC `$script:Phases`)
- **Implemented (`Implemented = $true`)**: **ALL 8 PHASES** — `S1`, `S2`,
  `S3`, `S10`, `S4`, `S5` (6 L2 NRPT rules + DoH/853 audit/plan), `S6`
  (read-only post-reboot baseline-diff, all S6 recurrence channels, L2
  rogue-device matcher & verified watch-task symmetry), `S7` (gates, tenant
  binding, hash-chained journal, reversible/irreversible plan split).
- **Stubbed (`Implemented = $false`)**: **(none — 0 stub phases)**. Store-level
  rollback in S7, task registration in S6, and firmware mutation in S2 remain
  gated (`NOT RUN`).
- **Tooling**: `tools/validate.py` (55 checks), `tools/playbook.py` (140 entries
  from 69 deltas, idempotent), `tools/state.py`, `tools/s3_exit.py`,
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
3. **PB-0132** HIGH · Guard `README.md` phase-status table parity directly against `$script:PhaseRegistry` (`G-106`).
4. **PB-0120** HIGH · Mutation-test source-scanning auditors before trusting their verdicts.
5. **PB-0011** HIGH · Never inspect an artifact by mutating it; verify on a copy.
6. **PB-0007** HIGH · Never satisfy a check by editing text to match it; fix the logic or split the check.
7. **PB-0003** HIGH · Absent input ⇒ `NOT RUN`, never `PASS`.

## PLAYBOOK-REJECTED
(none)

## DRIFT
- Ledger-derived, one line per TURNLOG entry (§6.9 totals as recorded; source of
  truth is `python3 tools/state.py`).

- turn 63 (2026-12-04Tal0000, ADOPT / R): **drift 0** — all components zero
  (`L5-04` Lap 5 R-Cycle & Expiry Rotation: proactively rotated `R-0007`->`R-0073`
  & `R-0037`->`R-0074` to `L2`, logged `KB5132953` post-Oct-2026 PCA 2011
  bootloader freeze & WDAC pinning hazard + `CVE-2026-97631` `edk2-stable202611`
  non-KEV status in `R-0075` & `docs/COMPANION-ACTIONS.md` §12;
  `Lap5RCycleCurrencyTest` +8 -> 729, 6/6 mutation; `PB-0139`/`PB-0140`;
  `G-113`/`G-114`)
- turn 62 (2026-12-04Tak0000, ADOPT / S6): **drift 0** — all components zero
  (`L5-03` S6-02 / S6 EXIT READY: `Get-S6BaselineFromJournal` hash-chain-verified
  baseline loader failing closed as `BASELINE-CHAIN-INVALID`, expanded S6
  recurrence channels, `Test-WatchTaskSymmetry`, disposable byte-identical
  install/remove & redaction fixtures in `S6ExitFixtureHarnessTest` +14 -> 721,
  8/8 mutation; `README.md` synced; `PB-0137`/`PB-0138`; `G-111`/`G-112`)
- turn 61 (2026-12-04Taj0000, ADOPT / S6): **drift 0** — all components zero
  (`L5-02` S6-01 read-only post-reboot evidence diff, L2 rogue-device matcher
  with `-ExtraPatterns`, opt-in bounded watch-task plan with single-command
  `Unregister-ScheduledTask` symmetry; `S6` flipped `Implemented = $true` /
  `Mutating = $false` -> 0 stubs; `README.md` synced for `G-106`; `R-0071`/
  `R-0072`; `S6PostRebootWatchTest` +15 -> 707, 8/8 mutation; `PB-0135`/
  `PB-0136`; `G-109`/`G-110`)
- turn 60 (2026-12-04Tai0000, ADOPT / S5): **drift 0** — all components zero
  (`L5-01` S5 encrypted-DNS DoH/DoT/DoQ audit & reversible plan + `BR-005`..`BR-008`
  Intune wildcard & Entra DRS rules + turn-60 §6.10 calibration of `PB-0030`/`PB-0033`;
  `R-0069`/`R-0070`; `EncryptedDnsAndDrsContainmentTest` +12 -> 692, 8/8 mutation;
  `PB-0133`/`PB-0134`; `G-107`/`G-108`)
- turn 59 (2026-12-04Tah0000, ADOPT / S9): **drift 0** — all components zero
  (S9 Lap 4 wrap & Lap 5 rollover: synced `README.md` with S10/S4/R-Cycle,
  archived Lap 4 in `archive/MAINTENANCE-lap-4.md` & rolled turns 54–58 DRIFT,
  seeded Lap 5 `L5-01`..`L5-05`, added `ReadmeSurfaceParityTest` +5 tests ->
  680, 5/5 mutation; `PB-0132`; `G-106`)
[DRIFT turns 1–58 archived in `archive/MAINTENANCE-lap-3-drift-history.md`,
`archive/MAINTENANCE-lap-3-turn50-drift-roll.md`,
`archive/MAINTENANCE-lap-3-turn49-50-drift-roll.md`,
`archive/MAINTENANCE-lap-3-turn51-53-drift-roll.md`, and
`archive/MAINTENANCE-lap-4-turn54-58-drift-roll.md`]

## RESEARCH-SNAPSHOT
- `agent/RESEARCH.jsonl`: **75 claims, 74 VALID, 1 EXPIRED** (`R-0004`, expired
  2026-03-04, retained append-only and **superseded turn 58 by `L2` `R-0066`**;
  0 unresolved expired claims, **0 unrotated imminent <=14d claims**). Turn 63
  added `R-0073` (supersedes `R-0007`, expires `2027-03-04`), `R-0074`
  (supersedes `R-0037`, expires `2027-03-04`), and `R-0075` (§7.4 watchlist:
  `KB5132953` post-Oct-2026 PCA 2011 bootloader freeze & WDAC pinning hazard +
  `CVE-2026-97631` `edk2-stable202611` / non-KEV status, expires `2027-01-03`).
  Next 30d cohort (`2027-01-03`): `R-0043`, `R-0047`, `R-0048`, `R-0060`,
  `R-0061`, `R-0067`, `R-0071`, `R-0075`.
- Standing weaknesses: `R-0012` MDM issuer CN literals rest on community
  write-ups + CSP structure (no Microsoft literal retrieved); `R-0013` confirms
  PRT is opaque locally so only cloud session revocation proves invalidation.

## LAB-READINESS
Gate (§11.2) **not met**. `S1`, `S2`, `S3`, `S10`, `S4`, `S5`, `S6` have
read-only/plan code in the PoC (**0 stub phases**) but are **L0** (never run on
Windows); `S7` is L1; `S8` is L2 (Linux only). Prerequisites (§11.3) unmet.
Device Association requires physical hardware + TPM 2.0 (VMs unsupported, §11.6).

## ARCHIVE
- `archive/MAINTENANCE-lap-1-history.md` — Lap 1 narrative & stabilizations 1–4.
- `archive/MAINTENANCE-lap-2-plan-history.md` — Lap 2 plan entries.
- `archive/MAINTENANCE-lap-3.md` & `archive/MAINTENANCE-lap-3-*.md` — Lap 3 wrap,
  turn details (48–52), and rolled DRIFT logs (turns 1–53).
- `archive/MAINTENANCE-lap-4.md` & `archive/MAINTENANCE-lap-4-turn54-58-drift-roll.md`
  — Lap 4 wrap (`L4-01`..`L4-04`) and rolled DRIFT logs (turns 54–58).
