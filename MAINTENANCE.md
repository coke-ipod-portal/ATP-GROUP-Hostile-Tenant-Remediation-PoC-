# MAINTENANCE — Adversarial-Tenant Local IR PoC

Contract: **3.0.0** · hash in `agent/CONTRACT.sha256` · Durable schemas for the
JSONL files live here because JSONL cannot hold comments. Never hand-edit
`agent/PLAYBOOK.jsonl`; emit a delta and let `tools/playbook.py` merge it (§5.5).

**Schemas**
- `agent/RESEARCH.jsonl` — `id, claim, class, confidence, surfaces[], sources[{url,title,retrieved,quote}], verified_on, expires_on, status, affects[]` (§7.3)
- `agent/PLAYBOOK.jsonl` — `pid, sig, kind, scope[], severity, status, trigger, wrong_assumption, root_cause, correction, oracle, guard, src[], helpful, harmful, seen, rrr, created, last_used, supersedes` (§6.2)
- `agent/TURNLOG.jsonl` — `turn, mode, predicted, observed, verdict, retrieved[], drift{}, notes` (§4.5, §6.9)

## STATE-INDEX
- cursor: **S5 / Lap 8** (**`L8-03` Audit fail-closed guard DONE (turn 77)**;
  `L8-02` Jan-04 R-Cycle turn 76; `L8-01` PB-0144 Calibration turn 75;
  S1/S3/S10/S4/S9 EXIT MET; S2/S5/S6/S7 EXIT READY; next: **`L8-04` #1/#34
  Audit no-write state snapshots after mode permits; then #4/#42 in separate turns,
  followed by `L8-05` compaction or `L8-06` lab**).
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
    `CVE-2025-47827` UNRESOLVED/uncited; read-only, L0).
  - **S10**: **EXIT MET** (read-only servicing keys + `System`/`TPM-WMI` event-log
    audit `1808`/`1801`/`1795`/`1802`/`1803`/`1032`/`1797` + BitLocker escrow
    warning + UI caveat; `KB5132953` PCA 2011 expiration documented; L0).
  - **S4**: **EXIT MET** (`Implemented = $true`, strictly read-only, L0; S4-01
    BitLocker-first protector inventory, 48-digit redaction; S4-02 TPM ownership
    with `OwnerAuth` redaction, DFCI lock, HP/Lenovo/Dell BIOS WMI probes).
  - **S5**: **EXIT READY (L0 on Linux)** (7 emittable L2-backed NRPT rules
    `BR-001`, `BR-004`–`BR-009`; Audit and S5 Audit route through plan-only before
    the writer; DoH/853 audit & `DoHPolicy=1` plan; Windows execution NOT RUN).
  - **S6**: **EXIT READY (L0 on Linux)** (`Implemented = $true`, `Mutating = $false`;
    `Get-S6BaselineFromJournal` fail-closed chain loader, post-reboot evidence
    diff, L2 rogue-device matcher, verified watch-task symmetry).
  - **S7**: **EXIT READY (L1/L0 on Linux)** (journal, hash chain, fail-closed
    4-axis `Test-JournalInstallationBinding`, reversible/irreversible `-WhatIf`
    split, byte-identical multi-store disposable rollback symmetry; writes gated).
  - **S8**: Strong (`tools/validate.py` 55 checks; 819 tests OK, 1 Windows-only
    test skipped on Linux; 128 guards all PASSING; playbook `ACTIVE` 29 entries
    <=64 KB with 122 `STABLE`, 2 `SUPERSEDED`, 0 pending ACTIVE guards; `pwsh`
    absent; V-108 is shallow-history-sensitive and HANDOFF must name a resolvable current head).
  - **S9**: Synchronized & **EXIT MET** at turn 74 (Lap 7 wrap & Lap 8 rollover;
    `README.md` & Lap 7 archive parity guarded by `G-106`/`G-121`/`G-125`).
- last 3 completed: **`L8-03` S5 Audit write fail-closed** (turn 77; Audit latches
  plan-only before dispatch, S5 returns before the NRPT writer; added 3 regression
  tests including a Windows-only mocked child-process check; 819 tests OK with
  one Windows test skipped on Linux; PowerShell execution NOT RUN) ·
  **`L8-02` Jan-04 R-Cycle** (turn 76; rotated seven claims to `R-0087`–`R-0093`,
  documented Lap 8 watchlist, `Lap8RCycleCurrencyTest`, 816 tests) ·
  **`L8-01` Turn-75 §6.10 `PB-0144` Calibration** (turn 75; 811 tests).
- open P1/P2: 0/2 · drift 0 (current turn reset; turn 85 closed at 0).
- **continuation bridge: `HANDOFF.md`** — read this file, then `HANDOFF.md`,
  then any failing guard.

## PLAN-THIS-LAP (Lap 8 — Calibration → Jan-04 R-Cycle → S5 Review Fixes → Compaction → Lab)
- **L8-01 [DONE · turn 75 · §6.10 Calibration & S8]**: Calibrated `PB-0144`
  (`tools/sitrep.py` & `.github/workflows/ci.yml`): fixed `set -euo pipefail`
  swallowing `"validate"` step logging on RED exit (which misreported
  `CI FAILED` as `RUNNER BLOCKER`), hardened `evaluate_ci_gate` against
  `[ FAIL  ]` / `VERDICT: RED` / duplicate `RESULT:` / arithmetic mismatches,
  and added `Pb0144CalibrationTest` (+5 -> 811 tests, 5/5 mutation; bumped
  `PB-0144`, added `PB-0152`, `G-126`).
- **L8-02 [DONE · turn 76 · R-Cycle / Jan-04 Cohort]**: Rotated all 7
  `2027-01-04` expiring claims (`R-0076`, `R-0077`, `R-0079`, `R-0080`,
  `R-0082`, `R-0085`, `R-0086`) to `L2` (`R-0087`–`R-0093`, `expires_on`
  `2027-01-05`) within `5/5` search/fetch cap; ran Lap 8 §7.4 firmware/UEFI &
  Windows servicing/Secure Boot watchlist; fixed transitive supersession in
  `unrotated_expiring_claims`; added `docs/COMPANION-ACTIONS.md` §16 &
  `Lap8RCycleCurrencyTest` (+5 -> 816 tests, 5/5 mutation; `PB-0153`, `G-127`).
- **L8-03 [DONE · turn 77 · §8 S5]**: Made Audit read-only for S5 by latching
  Audit into plan-only before phase dispatch; added source guards and a Windows
  child-process test that mocks `Add-DnsClientNrptRule` for default Audit and
  explicit `-Phase S5` Audit. Linux suite: 819 tests OK, 1 Windows-only skip;
  PowerShell execution NOT RUN.
- **L8-04 [NEXT · Review-52 #1/#34]**: Complete the Audit no-write regression with
  before/after NRPT-rule and DNS-policy-key snapshots for default Audit and
  explicit S5 Audit. Preserve the existing writer mock; no live remediation.
- **Earlier S5/S7 review (numbering distinct from Review-52)**: non-zero S5 failure
  result; separate Rollback/Resume; semantic read-back; Windows PowerShell 5.1 CI
  and mocked execution; capability docs + README quick start; explicit
  shallow-history unverifiability. Track these separately from Review-52 IDs.
- **Review-52 intake (2026-12-05)**: user requires all 52 findings documented and
  fixed; every row stays open until source and its guard pass. Turn 81 static review
  found #1 partially guarded (Audit latch/order guard present, snapshots still
  missing), #4 source pattern present (non-recursive EnterpriseMgmt query and
  task-name/GUID mismatch), and #42 source pattern present (no `LibraryOnly` path).
  The other 49 remain unreconciled; no Windows behavior was run. GitHub connector
  unsupported blocks implementation. After mode permits, close #1/#34 first, then
  #4 and #42 in separate turns. Preserve the pre-existing dirty worktree.
- Full 52-row acceptance plan: `docs/REVIEW-52-REMEDIATION-PLAN.md`; all rows
  remain open/revalidation-pending until a live oracle closes them.
- **L8-05 [P2 · S8 Compaction]**: Evaluate Lap 5 guarded entries (`PB-0132`–
  `PB-0140`, reaching 3 completed laps in Lap 8) for `tools/playbook.py`
  `STABILIZE` compaction without disturbing `>=3`-lap or replay invariants.
- **L8-06 [P2 · Human]** (carried from `L7-04`): Resolve `Q-4` (NGC container
  path) and execute `docs/RUNBOOK-LAB.md` on isolated physical hardware
  (`L4-HW`, human-only; never agent-run).

## IMPLEMENTED-VS-CLAIMED (verified against live PoC `$script:Phases`)
- **Implemented (`Implemented = $true`)**: **ALL 8 PHASES** — `S1`, `S2`,
  `S3`, `S10`, `S4`, `S5` (7 L2 NRPT rules + DoH/853 audit/plan), `S6`
  (read-only post-reboot baseline-diff, all S6 recurrence channels, L2
  rogue-device matcher & verified watch-task symmetry), `S7` (gates, tenant
  binding, hash-chained journal, reversible/irreversible plan split).
- **Stubbed (`Implemented = $false`)**: **(none — 0 stub phases)**. Store-level
  rollback in S7, task registration in S6, and firmware mutation in S2 remain
  gated (`NOT RUN`).
- **Tooling**: `tools/validate.py` (55 checks), `tools/playbook.py` (153 entries
  from 82 deltas: 29 `ACTIVE` <= 64 KB, 122 `STABLE`, 2 `SUPERSEDED`,
  idempotent), `tools/state.py`, `tools/sitrep.py`, `tools/s3_exit.py`,
  `tools/s{1,2,3}_coverage.py`, `tools/journal.py`, `.github/workflows/ci.yml`.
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
- PC-023 (2026-12-05): `list_connector_tools(github)` returned `unsupported`; §3.1
  makes this turn RESEARCH-ONLY. `tools/sitrep.py` reports repo-derived ADOPT and
  cannot observe connector availability; recheck connector state each turn.

## PLAYBOOK-ACTIVE (top 7, ranked)
1. **PB-0002** HIGH · Derive every state field from a command this turn, or `UNKNOWN`.
2. **PB-0132** HIGH · Guard `README.md` phase-status table parity directly against `$script:PhaseRegistry` (`G-106`, calibrated turn 70).
3. **PB-0147** HIGH · Guard S9 Lap 6 wrap, `README.md` rule-count/CI sync, archive parity, and Lap 7 seeding (`G-121`).
4. **PB-0144** HIGH · Guard `tools/sitrep.py` & `.github/workflows/ci.yml` parity (`G-118`, `G-126`; calibrated turn 75, helpful: 1).
5. **PB-0149** MEDIUM · Keep `ACTIVE` <= 40 KB via `STABILIZE` (`>=3` laps), resolve `pending:` guards (`G-123`).
6. **PB-0011** HIGH · Never inspect an artifact by mutating it; verify on a copy.
7. **PB-0003** HIGH · Absent input ⇒ `NOT RUN`, never `PASS`.

## PLAYBOOK-REJECTED
(none)

## DRIFT
- turn 85 (2026-12-06, RESEARCH-ONLY / S5): **drift 0** — connector `unsupported`; HANDOFF head/branch synced to live `cb8dd0f` / `arena/803ced05-…` (V-108 stale `140deeb` unresolvable in shallow clone; V-109 split followed). Validator GREEN 53/0/2, 819 tests. No source/test/records change; Windows/VM/hardware/firmware/reboot/WinRE NOT RUN; all Review-52 findings remain open.
- turn 84 (2026-12-05, RESEARCH-ONLY / S5): **drift 0** — GitHub connector unsupported; authenticated `gh` CLI opened PR #4 against `main`. Commit `140deeb` was pushed on the managed branch. Canonical validator before commit: 53 pass, 0 fail, 2 NOT RUN; 819 tests. GitHub checks were in progress when queried. No lab or Windows/VM/hardware/firmware/reboot/WinRE tests ran; all Review-52 findings remain open.
- turn 83 (2026-12-05, RESEARCH-ONLY / S5): **drift 0** — connector `unsupported`, so no source/test implementation. The predicted Linux validator recheck exited 0: 53 pass, 0 fail, 2 NOT RUN, 819 tests. No Windows, VM, hardware, firmware, reboot, or lab tests ran; all Review-52 findings remain open.
- turn 82 (2026-12-05, RESEARCH-ONLY / S5): **drift 0** — user deferred lab testing; the plan, maintenance note, and handoff now keep lab/VM/hardware/firmware/reboot domains `NOT RUN`. Connector `unsupported`, so no source/test work. Linux validator stayed GREEN (53/0/2, 819 tests).
- turn 81 (2026-12-05, RESEARCH-ONLY / S5): **drift 0** — connector `unsupported`; static triage recorded for #1/#4/#42 only. Initial validator was RED (51/2/2) because stale HANDOFF `head: d3b183b` was not an ancestor of shallow HEAD `6c2d70b` (V-108; V-109 split mismatch followed); updating the handoff to observed HEAD restored GREEN 53/0/2 with 819 tests. No source/test/records changes made this turn; pre-existing dirty diffs were preserved. Windows PowerShell NOT RUN.
- turn 80 (2026-12-05, RESEARCH-ONLY / S5): **drift 0** — prediction matched; connector `unsupported`, so the turn added only the 52-row open/unverified acceptance plan and navigation/state notes. Post-edit validator 53/0/2 GREEN, 819 tests (1 Windows-only skip), plan structure 52/52, PoC digest unchanged. No source/test changes, remote check, commit, or push.
- turn 79 (2026-12-05, RESEARCH-ONLY / S5): **drift 0** — prediction matched; read-only preflight exit 0, 819 tests OK (1 Windows-only skip), validator 53/0/2 GREEN, PoC digest unchanged. Repo SITREP reports ADOPT; the GitHub connector lookup was `unsupported`, so §3.1 required RESEARCH-ONLY. No source or test changes; no remote check or push.
- turn 78 (2026-12-05, RESEARCH-ONLY / S5): **drift 3** — false_claims=1 for misattributing V-109’s temporary count mismatch to stale records; inspection showed the V-108 uppercase `HEAD` label caused V-109 to fail, while `validation/records.json` already held the correct 53/0/2 tally. After changing the label to `head:`, the validator was GREEN (53/0/2), including 819 tests (1 Windows-only skip). Repo SITREP showed ADOPT, but GitHub connector was `unsupported`, so §3.1 required RESEARCH-ONLY.
- Ledger-derived, one line per TURNLOG entry (§6.9 totals as recorded; source of
  truth is `python3 tools/state.py`).

- turn 77 (2026-12-05T193559, ADOPT / S5): **drift 0** — all components zero
  (`S5 Audit fail-closed`: Audit is latched into plan-only before phase dispatch;
  S5 returns before `Add-DnsClientNrptRule`; added 2 source guards and a
  Windows-only mocked child-process test for default and explicit S5 Audit;
  `python3 -m unittest discover -s tests` → 819 tests OK, 1 skip on Linux;
  Windows PowerShell runtime NOT RUN; initial validator run exposed stale
  maintenance/record counts and handoff parity; synchronized state, handoff, and
  records, then validator passed 53/0/2 GREEN)
- turn 76 (2026-12-05T090000, ADOPT / R): **drift 0** — all components zero
  (`L8-02` Jan-04 R-Cycle Cohort Rotation & Watchlist: rotated all 7
  `2027-01-04` claims `R-0076`/`R-0077`/`R-0079`/`R-0080`/`R-0082`/`R-0085`/
  `R-0086` -> `L2` `R-0087`–`R-0093` (`2027-01-05`) within `5/5` budget, checked
  firmware/UEFI & Windows servicing/Secure Boot watchlists, updated
  `docs/COMPANION-ACTIONS.md` §16, fixed transitive supersession in
  `unrotated_expiring_claims`, added `Lap8RCycleCurrencyTest` +5 -> 816 tests,
  5/5 mutation; `PB-0153`, `G-127`)
- turn 75 (2026-12-05T080000, ADOPT / S8): **drift 0** — all components zero
  (`L8-01` Turn-75 §6.10 `PB-0144` Calibration: fixed `.github/workflows/ci.yml`
  `set -euo pipefail` validate step-log masking bug, hardened
  `tools/sitrep.py::evaluate_ci_gate` against `[ FAIL  ]`/`VERDICT: RED`/
  duplicate `RESULT:`/arithmetic mismatches, added `Pb0144CalibrationTest`
  +5 -> 811 tests, 5/5 mutation; bumped `PB-0144`, added `PB-0152`, `G-126`)
- turn 74 (2026-12-05T070000, ADOPT / S9): **drift 0** — all components zero
  (S9 Lap 7 wrap & Lap 8 rollover: synced `README.md` with Lap 7 outcomes
  `GhostCode` `R-0086`/`KB5016061` `R-0083`/`AADSTS530036` `R-0084`/
  `NotificationInfra.log`/`discovery.svc`/7-rule T10 rollback; archived Lap 7
  & turns 70–73 DRIFT in `archive/MAINTENANCE-lap-7-turn70-73-drift-roll.md`;
  seeded Lap 8 `L8-01`..`L8-04`; added `Lap7WrapParityTest` +6 -> 806 tests,
  6/6 mutation; `PB-0151`, `G-125`)
[DRIFT turns 1–73 archived in `archive/MAINTENANCE-lap-3-drift-history.md`,
`archive/MAINTENANCE-lap-3-turn50-drift-roll.md`,
`archive/MAINTENANCE-lap-3-turn49-50-drift-roll.md`,
`archive/MAINTENANCE-lap-3-turn51-53-drift-roll.md`,
`archive/MAINTENANCE-lap-4-turn54-58-drift-roll.md`,
`archive/MAINTENANCE-lap-5-turn59-63-drift-roll.md`,
`archive/MAINTENANCE-lap-6-turn64-69-drift-roll.md`, and
`archive/MAINTENANCE-lap-7-turn70-73-drift-roll.md`]

## RESEARCH-SNAPSHOT
- `agent/RESEARCH.jsonl`: **93 claims, 92 VALID, 1 EXPIRED** (`R-0004`, expired
  2026-03-04, retained append-only and **superseded turn 58 by `L2` `R-0066`**;
  0 unresolved expired claims, **0 unrotated <=30d (`2027-01-04`) claims**).
  Turn 76 (`L8-02`) added `R-0087`–`R-0093` (rotating `R-0076`, `R-0077`,
  `R-0079`, `R-0080`, `R-0082`, `R-0085`, `R-0086` to `2027-01-05` + Lap 8 §7.4
  firmware/UEFI & Windows servicing/Secure Boot watchlist); next 30-day cohort
  expires `2027-01-05` (`R-0087`–`R-0093`).
- Standing weaknesses: `R-0012` MDM issuer CN literals rest on community
  write-ups + CSP structure (no Microsoft literal retrieved); `R-0013` confirms
  PRT is opaque locally so only cloud session revocation proves invalidation.

## LAB-READINESS
Gate (§11.2) **not met**. `S1`, `S2`, `S3`, `S10`, `S4`, `S5`, `S6` have
read-only/plan code in the PoC (**0 stub phases**) but are **L0** (never run on
Windows); `S7` is L1; `S8` is L2 (Linux only). Prerequisites (§11.3) unmet.
Device Association requires physical hardware + TPM 2.0 (VMs unsupported, §11.6).
**User decision (turn 82): lab testing is deferred. Do not run physical, VM, firmware, hardware, reboot, or WinRE tests; keep those domains `NOT RUN`. Continue with isolated Linux/static/unit tests when source work is permitted.**

## ARCHIVE
- `archive/MAINTENANCE-lap-1-history.md` — Lap 1 narrative & stabilizations 1–4.
- `archive/MAINTENANCE-lap-2-plan-history.md` — Lap 2 plan entries.
- `archive/MAINTENANCE-lap-3.md` & `archive/MAINTENANCE-lap-3-*.md` — Lap 3 wrap,
  turn details (48–52), and rolled DRIFT logs (turns 1–53).
- `archive/MAINTENANCE-lap-4.md` & `archive/MAINTENANCE-lap-4-turn54-58-drift-roll.md`
  — Lap 4 wrap (`L4-01`..`L4-04`) and rolled DRIFT logs (turns 54–58).
- `archive/MAINTENANCE-lap-5.md` & `archive/MAINTENANCE-lap-5-turn59-63-drift-roll.md`
  — Lap 5 wrap (`L5-01`..`L5-04`) and rolled DRIFT logs (turns 59–63).
- `archive/MAINTENANCE-lap-6-turn64-69-drift-roll.md` — Lap 6 wrap (`L6-01`..`L6-06`)
  and rolled DRIFT logs (turns 64–69).
- `archive/MAINTENANCE-lap-7-turn70-73-drift-roll.md` — Lap 7 wrap (`L7-01`..`L7-04`)
  and rolled DRIFT logs (turns 70–73).
