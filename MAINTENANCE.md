# MAINTENANCE — Adversarial-Tenant Local IR PoC

Contract: **repo copy 3.0.0** (`STANDING-CONTRACT-v3.md`) · hash in
`agent/CONTRACT.sha256` · pasted contract **3.1.0** applied per §5.1.2 (human
commit of new copy+hash pending, Q-6). Durable schemas for the JSONL files live
here because JSONL cannot hold comments. Never hand-edit `agent/PLAYBOOK.jsonl`;
emit a delta and let `tools/playbook.py` merge it (§5.5).

**Schemas**
- `agent/RESEARCH.jsonl` — `id, claim, class, confidence, surfaces[], sources[{url,title,retrieved,quote}], verified_on, expires_on, status, affects[]` (§7.3)
- `agent/PLAYBOOK.jsonl` — `pid, sig, kind, scope[], severity, status, trigger, wrong_assumption, root_cause, correction, oracle, guard, src[], helpful, harmful, seen, rrr, created, last_used, supersedes` (§6.2)
- `agent/TURNLOG.jsonl` — `turn, mode, predicted, observed, verdict, retrieved[], drift{}, notes` (§4.5, §6.9); two lines per turn (prediction + outcome)
- `agent/BACKLOG.jsonl` — `id, task, surface, priority (P1/P2/P3), status, blocked_on[], guard` (§5, §10.1; latest-per-id wins)

## STATE-INDEX
- cursor: **R / Lap 8** (**`L8-02b` Baseline Restore + contract v3.1.0
  freshness DONE (turn 77)**; `L8-02` Jan-04 R-Cycle rotation turn 76;
  `L8-01` Turn-75 §6.10 `PB-0144` Calibration turn 75; S1/S3/S10/S4/S9 EXIT
  MET; S2/S5/S6/S7 EXIT READY; next: **`L8-03` Lap 5 `STABLE` compaction
  evaluation or `L8-04` human lab**).
- contract: repo copy 3.0.0, hash match (`3ba5da65…`); pasted **3.1.0** is
  newer → ran under the new text (§5.1.2); agent never edits the copy (Q-6).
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
  - **S5**: **EXIT READY (L0 on Linux)** (turns 60, 69; 7 emittable L2-backed NRPT
    rules `BR-001`, `BR-004`–`BR-009` incl. `*.trouter.communications.svc.cloud.microsoft`
    `R-0082` + 2 withdrawn `BR-002`/`BR-003`; DoH/853 audit & `DoHPolicy=1` plan).
  - **S6**: **EXIT READY (L0 on Linux)** (`Implemented = $true`, `Mutating = $false`;
    `Get-S6BaselineFromJournal` fail-closed chain loader, post-reboot evidence
    diff, L2 rogue-device matcher, verified watch-task symmetry).
  - **S7**: **EXIT READY (L1/L0 on Linux)** (journal, hash chain, fail-closed
    4-axis `Test-JournalInstallationBinding`, reversible/irreversible `-WhatIf`
    split, byte-identical multi-store disposable rollback symmetry; writes gated).
  - **S8**: Strong (`tools/validate.py` 55 checks; 816 tests OK; 128 guards all
    PASSING; playbook `ACTIVE` at 28 entries (38.9 KB) with 124
    `STABLE`, 2 `SUPERSEDED`, 0 `pending:` `ACTIVE` guards; CI +
    `tools/sitrep.py` calibrated turn 75; V-108 head-hint trap repaired turn 77
    (`PB-0154` parity-token trap recorded; `PB-0135`/`PB-0138` cap-forced
    `STABILIZE` same turn); `pwsh` absent).
  - **S9**: Synchronized & **EXIT MET** at turn 74 (Lap 7 wrap & Lap 8 rollover;
    `README.md` & Lap 7 archive parity guarded by `G-106`/`G-121`/`G-125`);
    resynchronized turn 77 (HANDOFF/MAINTENANCE/CHANGELOG/BACKLOG).
- last 3 completed: **`L8-02b` Baseline Restore + contract v3.1.0 freshness**
  (turn 77; regenerated HANDOFF `last green` head `1d806e7` -> `6c2d70b` — the
  old SHA is absent in this depth-1 shallow clone — V-107/V-108/V-109 all PASS,
  55 checks 53/0/2 GREEN, 816 OK, PoC digest unchanged; recorded the 3.1.0
  paste-vs-3.0.0 repo-copy bump per §5.1.2 without editing the copy; logged 2
  unmerged prior arena branches per PC-021; seeded `agent/BACKLOG.jsonl`
  `BL-001`..`BL-003`; BUMP `PB-0002`) · **`L8-02` Jan-04 R-Cycle Cohort
  Rotation & Watchlist** (turn 76; 7 claims -> `R-0087`–`R-0093`, `PB-0153`,
  `G-127`) · **`L8-01` Turn-75 §6.10 `PB-0144` Calibration** (turn 75).
- open P1/P2: 0/2 · drift 0 (normal work).
- **continuation bridge: `HANDOFF.md`** — read this file, then `HANDOFF.md`,
  then any failing guard.

## PLAN-THIS-LAP (Lap 8 — Turn-75 Calibration → Jan-04 R-Cycle → Baseline Restore → Lap 5 Compaction → Lab)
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
- **L8-02b [DONE · turn 77 · S8 Baseline Restore / §5.1.2]**: Regenerated the
  HANDOFF head hint from live git (V-108 RED on unresolvable `1d806e7` in a
  depth-1 shallow clone); merged the §5.4 v3.1 handoff shape with V-108's
  line-leading keys; recorded the pasted-contract 3.1.0 > repo-copy 3.0.0 bump
  per §5.1.2 (human commit pending, Q-6); reported 2 unmerged prior arena
  branches per PC-021 (Q-5); seeded `agent/BACKLOG.jsonl`.
- **L8-03 [P2 · S8 Compaction]** (`BL-001`): Evaluate Lap 5 guarded entries
  (`PB-0132`–`PB-0140`, reaching 3 completed laps in Lap 8) for `tools/playbook.py`
  `STABILIZE` compaction without disturbing `>=3`-lap or replay invariants.
  Turn-77 note: `PB-0135`/`PB-0138` already `STABILIZE`d (cap-forced, partial); 7 of 9 remain.
- **L8-04 [P2 · Human]** (`BL-002`, carried from `L7-04`): Resolve `Q-4` (NGC
  container path) and execute `docs/RUNBOOK-LAB.md` on isolated physical
  hardware (`L4-HW`, human-only; never agent-run).

## IMPLEMENTED-VS-CLAIMED (verified against live PoC `$script:Phases`)
- **Implemented (`Implemented = $true`)**: **ALL 8 PHASES** — `S1`, `S2`,
  `S3`, `S10`, `S4`, `S5` (7 L2 NRPT rules + DoH/853 audit/plan), `S6`
  (read-only post-reboot baseline-diff, all S6 recurrence channels, L2
  rogue-device matcher & verified watch-task symmetry), `S7` (gates, tenant
  binding, hash-chained journal, reversible/irreversible plan split).
- **Stubbed (`Implemented = $false`)**: **(none — 0 stub phases)**. Store-level
  rollback in S7, task registration in S6, and firmware mutation in S2 remain
  gated (`NOT RUN`).
- **Tooling**: `tools/validate.py` (55 checks), `tools/playbook.py` (154 entries
  from 85 deltas: 28 `ACTIVE` (38.9 KB), 124 `STABLE`, 2 `SUPERSEDED`,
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
- **Q-5 (NEEDS A HUMAN, PC-021)**: 2 unmerged prior arena branches exist on the
  remote and are not ancestors of HEAD: `arena/430e3eba-atp-group-hostile-tenant-remed`
  (`cb8dd0f`, PR #4 open, concurrent session) and
  `arena/803ced05-atp-group-hostile-tenant-remed` (`32c3d88`, no PR). Ancestry
  is indeterminate in this depth-1 shallow clone → fail-closed treated as
  unmerged. Human must merge/reconcile before the next session; agent must not
  merge or cherry-pick (PC-021).
- **Q-6 (NEEDS A HUMAN, §5.1.2/PC-017)**: The pasted contract is **3.1.0**; the
  repo copy is **3.0.0**. Bump recorded in `CHANGELOG.md`; the agent does not
  write the contract copy. Human must commit the new copy + recomputed
  `agent/CONTRACT.sha256` (`tools/contract_hash.sh` per v3.1 — that tool name
  does not exist here yet). Also map or add the v3.1 tool names
  (`tools/sitrep.sh`, `research.py`, `embed_data.py`, `contract_hash.sh`,
  `signals.py`) against the repo's `sitrep.py`/`state.py`/`journal.py`/
  `validate.py` (`BL-003`), and reconcile §5.4's handoff shape with V-108
  (turn 77 merged shape satisfies both).

## PLATFORM-CONSTRAINTS
PC-001 … PC-020 as seeded by contract §14. Additions:
- PC-021 (2026-12-04): `pwsh` is absent in this sandbox; PS parsing is `NOT RUN`.
- PC-022 (2026-12-04): Python 3.11 available; `tools/*.py` + `unittest` are the
  executable oracle tier.
- PC-023 (2026-12-06): The sandbox clone is **depth-1 shallow** (`.git/shallow`,
  `git rev-list --count HEAD` = 1). Prior-session commit SHAs may not resolve;
  never name one in `HANDOFF.md` — regenerate every hint from live git
  (V-108, turn 77). `merge-base --is-ancestor` verdicts on foreign branches are
  indeterminate here (fail-closed: treat as unmerged).
- NOTE (2026-12-06): contract §14 v3.1 defines its own PC-021 (unmerged session
  branches); this file's PC-021/PC-022 predate that text. Turn 77 applied the
  contract rule as "PC-021(CONTRACT)" in reporting; renumbering deferred to the
  human contract-bump turn (Q-6).

## PLAYBOOK-ACTIVE (top 7, ranked)
1. **PB-0002** HIGH · Derive every state field from a command this turn, or `UNKNOWN` (helpful, bumped turn 77).
2. **PB-0154** HIGH · Keep every token that parity tests pin when rewriting HANDOFF/MAINTENANCE (`G-125`, recorded turn 77).
3. **PB-0132** HIGH · Guard `README.md` phase-status table parity directly against `$script:PhaseRegistry` (`G-106`, calibrated turn 70).
4. **PB-0147** HIGH · Guard S9 Lap 6 wrap, `README.md` rule-count/CI sync, archive parity, and Lap 7 seeding (`G-121`).
5. **PB-0144** HIGH · Guard `tools/sitrep.py` & `.github/workflows/ci.yml` parity (`G-118`, `G-126`; calibrated turn 75, helpful: 1).
6. **PB-0011** HIGH · Never inspect an artifact by mutating it; verify on a copy.
7. **PB-0003** HIGH · Absent input ⇒ `NOT RUN`, never `PASS`.

## PLAYBOOK-REJECTED
(none)

## DRIFT
- Ledger-derived, one line per TURNLOG entry (§6.9 totals as recorded; source of
  truth is `python3 tools/state.py`).

- turn 77 (2026-12-06T150000, ADOPT / S8, prediction record): **drift 0** —
  predicted V-108 baseline restore (HANDOFF head `1d806e7` -> `6c2d70b`) +
  §5.1.2 contract-3.1.0 freshness + PC-021 unmerged-branch report; expected
  validator GREEN 53/0/2, 816 OK, PoC digest unchanged.
- turn 77 (2026-12-06T150000, ADOPT / S8, outcome record): **drift 0** — all
  components zero (`L8-02b` Baseline Restore: HANDOFF head hint regenerated
  from live git (V-108), merged §5.4 v3.1 shape with V-108 keys, 55 checks
  53/0/2 GREEN + 816 tests OK, digest unchanged; recorded paste 3.1.0 vs repo
  copy 3.0.0 per §5.1.2 (Q-6); 2 unmerged prior arena branches logged (Q-5);
  `agent/BACKLOG.jsonl` seeded `BL-001`..`BL-003`; BUMP `PB-0002` + ADD
  `PB-0154` (MISMATCH: HANDOFF rewrite dropped pinned `L8-01` token, caught by
  `Lap7WrapParityTest`, repaired), then cap-forced `STABILIZE` `PB-0135`+
  `PB-0138` + BUMP `PB-0149` (ACTIVE 42088 B > 40 KB after ADD; 38949 B),
  85 deltas)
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
  expires `2027-01-05` (`R-0087`–`R-0093`). Next watchlist class due:
  Entra/Intune management-plane abuse (§7.4 rotation).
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
- `archive/MAINTENANCE-lap-5.md` & `archive/MAINTENANCE-lap-5-turn59-63-drift-roll.md`
  — Lap 5 wrap (`L5-01`..`L5-04`) and rolled DRIFT logs (turns 59–63).
- `archive/MAINTENANCE-lap-6-turn64-69-drift-roll.md` — Lap 6 wrap (`L6-01`..`L6-06`)
  and rolled DRIFT logs (turns 64–69).
- `archive/MAINTENANCE-lap-7-turn70-73-drift-roll.md` — Lap 7 wrap (`L7-01`..`L7-04`)
  and rolled DRIFT logs (turns 70–73).
