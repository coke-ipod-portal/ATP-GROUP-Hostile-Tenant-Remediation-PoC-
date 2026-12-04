# MAINTENANCE — Adversarial-Tenant Local IR PoC

Contract: **3.0.0** · hash in `agent/CONTRACT.sha256` · Durable schemas for the
JSONL files live here because JSONL cannot hold comments. Never hand-edit
`agent/PLAYBOOK.jsonl`; emit a delta and let `tools/playbook.py` merge it (§5.5).

**Schemas**
- `agent/RESEARCH.jsonl` — `id, claim, class, confidence, surfaces[], sources[{url,title,retrieved,quote}], verified_on, expires_on, status, affects[]` (§7.3)
- `agent/PLAYBOOK.jsonl` — `pid, sig, kind, scope[], severity, status, trigger, wrong_assumption, root_cause, correction, oracle, guard, src[], helpful, harmful, seen, rrr, created, last_used, supersedes` (§6.2)
- `agent/TURNLOG.jsonl` — `turn, mode, predicted, observed, verdict, retrieved[], drift{}, notes` (§4.5, §6.9)

## STATE-INDEX
- cursor: **S2 / Lap 3** (S1 EXIT met turn 31; advanced to S2 turn 32).
- contract: 3.0.0, hash match (3ba5da65…)
- surface status: **S2 EXIT READY (turn 42)** - 6 coverage rows, **0 lacking a
  detector**, all five §8 S2 EXIT clauses now evidenced in
  `docs/S2-COVERAGE.md` · S1 **15 detectors, 0 executed** (never on Windows) · S7 complete
  (L1) · S8 strong (53 checks, 409 tests) · S5 reviewed + runbook written, unrun ·
  S3/S4/S6 not started · **S10 IMPLEMENTED (read-only trust-chain audit)** · **S1 rows: 19 total, 0 lack a test, EVERY row
  has a detector** - §8 S1 EXIT criterion MET as of turn 31, though 1 row (S1-07)
  is deliberately PARTIAL because half its artifact is unsourced.
- last 3 completed: S2-05 Secure Boot KEY STORE audit, S2 EXIT clause 4 closed
  (10/10, G-075; R-0040; PB-0102) · S2-03 OOBE network guard, contract
  conflation corrected (10/10, G-074; R-0039) · S2-05b enumeration surfaced
  (8/8; G-073; PB-0090) ·
  S2-05 namespace-enumeration attempt (10/10; G-071/G-072) ·
  S2 P/Invoke marshalling repair (4 defects, 4/4 mutation) ·
  S2 Device Link detector (read-only, 13/13 + 6/6 mutation) · S1-04 per-GUID task probe + S1-07 Declared Configuration, 10/10 ·
  S1-17 rogue-device artifacts, 15/15
- open P1/P2: 1/3 · drift 2 (normal work)
- **continuation bridge: `HANDOFF.md`** — read this file, then HANDOFF.md, then
  the failing guard. Nothing else is required.

## ARCHIVE
- `archive/MAINTENANCE-lap-1-history.md` — narrative for S1-A1 and stabilizations 1–4.

## PLAN-THIS-LAP
0a10. **Turn 42 was the S2 WRAP, and it found a clause with no code behind it.**
   The instruction was to audit the five §8 S2 EXIT clauses against evidence
   rather than assume detector coverage exhausted them. Four were met. Clause 4,
   "read-only Secure Boot audit", was not: `PK/KEK/db/dbx` occurred three times in
   the PoC and every hit was a COMMENT saying they are never written. The nearest
   real detector read `HKLM\...\SecureBoot\Servicing` - the OS's account of key
   rotation - which a hostile tenant does not control the truth of (R-0040).
   Now `Get-SecureBootKeyStoreState` reads all four variables across the TWO
   namespaces they actually live in, hashes exactly the bytes returned, and takes
   no write path. `dbx` absent is rendered as LEGITIMATE, and revocation currency
   is pinned to UNKNOWN because no revocation list ships and no network call is
   made. Mutation 5/10 on first pass - K-06..K-09 all asserted that a string
   EXISTED rather than that a live branch decided, the same defect class as turns
   38-41 - repaired to 10/10 with no PoC edits. PB-0102 records the class.
   **NEXT TURN: advance the cursor S2 -> S3** (WPBT forensics, firmware CVEs, OEM
   persistence, WinRE). Do not start S3 in this turn; the wrap had to land first.
0a9. **Turn 41 built S2-03 and had to correct the contract to do it.** S2-03 was the
   last S2 row with no detector, held at NONE since turn 32 because R-0033 was L1.
   Research settled it the other way: the contract's line
   "Autopilot_Marker (FORCED_NETWORK_FLAG)" conflates TWO different variables.
   FORCED_NETWORK_FLAG is the TenantLockdown CSP's RequireNetworkInOOBE carrier -
   Dell documents it as OEM-readable, "part of the operating system and not part of
   the managed BIOS" - so a four-byte value with byte[0]=1 forces a network
   connection at OOBE and survives a re-image. AUTOPILOT_MARKER is separate, and a
   Microsoft-hosted answer says it "cannot be used to identify whether a device is
   enrolled in Autopilot". **A set flag therefore proves OOBE will demand a network,
   which on a hostile-tenant device is exactly what blocks offline recovery - and it
   proves nothing about enrollment.** The old test banned the GUID outright; it was
   replaced, not deleted, by a narrower and stronger rule: the flag may be probed,
   the enrollment marker may never decide enrollment. 10/10 mutants after repair;
   first pass 7/10, and O-09 (UNKNOWN rendered as clear because the disclaimer text
   merely EXISTED in the branch) was the one that mattered.
0a8. **Turn 40 finished what turn 39 started, and found that it had shipped half a
   feature.** The enumeration computed EnumerationStatus and
   UnknownNamespaceVariables and wired them to nothing: the S2 branch never
   mentioned either name. That is PB-0090 - a capability is not delivered until it
   reaches an output - recurring two turns after the same defect was fixed for the
   forensic read. The branch now renders all three outcomes as three DIFFERENT
   things, prints unlisted namespace variables as a HIGH finding (names only) and
   prints an explicit COVERAGE GAP rather than letting a six-name probe read as a
   complete search. **Mutation 5/8 first pass; the survivor I predicted was real** -
   moving the trailing `else` to `if ($true) {` made "enumeration complete" render
   unconditionally while every ordering assertion passed. Position is not control
   flow: the claim must be nested in the else BODY. Two more survivors were journal
   keys present but not populated. 8/8 after repair.
0a7. **Turn 39 built the namespace-enumeration attempt the contract mandates and
   the code did not have.** §8 S2 step 2 requires it: six known names can never
   prove a variable absent, so without enumeration the detector's honest-looking
   NO-KNOWN-VARIABLE-PRESENT is an assertion it has not earned. The documented
   API cannot do it - it takes a name AND a GUID - so this uses the undocumented
   ntdll export, whose class-2 record puts Name at +24, not the +20 a note here
   assumed; parsing with +20 reads Attributes as the name and produces garbage
   with no error. Three outcomes (AVAILABLE/UNAVAILABLE/FAILED), because a
   two-valued version reports an enumeration that never ran as an empty
   namespace, which is PB-0079 again. 10/10 mutants. **The first run was 7/10 and
   all three survivors were in the predicate and branch logic - PB-0096's lesson
   failing in code written the turn after that guard landed.** Both directions
   were silent: dropping the namespace clause made all of NVRAM a finding,
   flipping -notcontains made the filter never fire.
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
3. **Resolve Q-4 (contract vs Microsoft on the NGC container path)** — the human
   owns this one. Until then S1-15 reports the discrepancy rather than guessing.
4. **Lab execution** — `docs/RUNBOOK-LAB.md` is written and checked; it raises no
   evidence level until a human runs it. Human step, queued not blocked.

## IMPLEMENTED-VS-CLAIMED (read this before believing any output)
- Real: mode/gate stack, tenant binding, `Test-IsElevated`, journal creation, hash-chained
  entries, chain verification with fail-closed refusal, reversible/irreversible plan
  split, `-PlanOnly`/`-WhatIf`, exit codes 2/3/4.
- Real (tooling): `tools/playbook.py` deterministic delta merger (12 entries replayed
  from 3 deltas, 18 unittest tests, idempotent), `tools/validate.py` 51 checks.
- Rule now enforced by machine: nothing may mutate live state while inspecting it.
  V-090 replays in a temp copy; V-096 fails if the test suite dirties agent/ or
  validation/.
- Real detectors now exist: S1 has 14, covering all 19 rows (NGC/WHfB, PRT/WAM,
  MDM certs, IME, MMP-C, WorkplaceJoin, dsregcmd parser, enrollment types, fixture
  reader, MDM Bridge policy surface, push service start surface,
  provisioning/MDM-diagnostic surface, rogue-device artifact surface). Stubbed: S2–S6 and S10 print
  `NOT IMPLEMENTED`. S7's rollback and resume print `NOT IMPLEMENTED` after
  verifying the chain.
- Unverified: **all of it.** `pwsh` is absent, so not one line of this file has been
  parsed, let alone run. Every claim about its behaviour is `UNVERIFIED` until a
  human runs it on Windows.

## OPEN-QUESTIONS
- Q-4 (2026-12-04, NEW, NEEDS A HUMAN): **The contract and Microsoft disagree about
  where NGC/WHfB keys live.** §8 S1 names
  `HKLM:\SOFTWARE\Microsoft\Cryptography\Ngc\*`; Microsoft states "There are no
  physical containers on disk, in the registry, or elsewhere" (R-0014). S1-15 probes
  the contract path and reports its absence as EXPECTED, rather than implementing
  the contract literally and reporting "no Hello keys" on every healthy device. Per
  §5.1 this is surfaced, not silently resolved. **A human must either correct the
  contract path or demonstrate a Windows build where it exists.**
- Q-1: Does the runbook require the *hostile* tenant's tenant ID as `-ConfirmTenantId`, given the tenant is controlled by the adversary and the ID is itself evidence? Leaning: yes, but it must be journaled as an IOC, not trusted as authorization.
- Q-2: When MMP-C and classic enrollment both exist, is clearing order material to re-enrollment risk? Evidence needed before coding order.
- Q-3: Is `CVE-2025-47827` real? Contract §15 marks it UNRESOLVED; do not cite.

## PLATFORM-CONSTRAINTS
PC-001 … PC-020 as seeded by contract §14. Additions:
- PC-021 (2026-12-04): `pwsh` is **absent** in this sandbox. PowerShell parsing is permanently `NOT RUN` here; do not pretend text-level green is parse-level green (PB-0005).
- PC-022 (2026-12-04): Python 3.11.2 available; `tools/*.py` are the executable oracle tier of choice.

## PLAYBOOK-ACTIVE (top 7, ranked)
1. **PB-0002** HIGH · Every state field derived from a command this turn, or `UNKNOWN`.
2. **PB-0011** HIGH · Never inspect an artifact by mutating it; verify on a copy.
3. **PB-0010** HIGH · Silent success: never nest a conditional expression inside a condition; verify the write.
4. **PB-0007** HIGH · Never satisfy a check by editing text to match it; fix the logic or split the check.
5. **PB-0008** HIGH · Structural checks over line-oriented data must be line-scoped, and mutation-tested both ways.
6. **PB-0012** MED · A test you cannot name a failing mutation for measures presence, not the property.
7. **PB-0003** HIGH · Absent input ⇒ `NOT RUN`, never `PASS`.

## PLAYBOOK-REJECTED
(none)

## DRIFT
- Ledger-derived, one line per TURNLOG entry (§6.9 totals as recorded; the
  source of truth is `python3 tools/state.py drift`, never this list).

- turn 01 (2026-12-04T01, BOOTSTRAP): **drift 3** — advisory_debt 3
- turn 02 (2026-12-04T02, BOOTSTRAP): **drift 3** — advisory_debt 3
- turn 03 (2026-12-04T03, BOOTSTRAP): **drift 3** — advisory_debt 3
- turn 04 (2026-12-04T04, BOOTSTRAP): **drift 11** — advisory_debt 8 · false_claims 1
- turn 05 (2026-12-04T05, STABILIZATION): **drift 10** — advisory_debt 7 · false_claims 1
- turn 06 (2026-12-04T06, STABILIZATION): **drift 9** — advisory_debt 6 · false_claims 1
- turn 07 (2026-12-04T07, STABILIZATION): **drift 5** — advisory_debt 5
- turn 08 (2026-12-04T08, STABILIZATION): **drift 4** — advisory_debt 4
- turn 09 (2026-12-04T09, STABILIZATION): **drift 3** — advisory_debt 3
- turn 10 (2026-12-04T10, ADOPT): **drift 2** — advisory_debt 2
- turn 11 (2026-12-04T11, ADOPT): **drift 2** — advisory_debt 2
- turn 12 (2026-12-04T12, ADOPT): **drift 2** — advisory_debt 2
- turn 13 (2026-12-04T16, ADOPT): **drift 2** — advisory_debt 2
- turn 14 (2026-12-04T17, ADOPT): **drift 3** — advisory_debt 3
- turn 15 (2026-12-04T18, ADOPT): **drift 2** — advisory_debt 2
- turn 16 (2026-12-04T19, ADOPT): **drift 2** — advisory_debt 2
- turn 17 (2026-12-04T20, ADOPT): **drift 2** — advisory_debt 2
- turn 18 (2026-12-04T21, ADOPT): **drift 2** — advisory_debt 2
- turn 19 (2026-12-04T22, ADOPT): **drift 2** — advisory_debt 2
- turn 20 (2026-12-04T23, ADOPT): **drift 2** — advisory_debt 2
- turn 21 (2026-12-04T00, ADOPT): **drift 2** — advisory_debt 2
- turn 22 (2026-12-04T00, STABILIZATION): **drift 3** — advisory_debt 3
- turn 23 (2026-12-04T00, ADOPT): **drift 2** — advisory_debt 2
- turn 24 (2026-12-04T00, ADOPT): **drift 2** — advisory_debt 2
- turn 25 (2026-12-04T00s118, ADOPT): **drift 2** — advisory_debt 2
- turn 26 (2026-12-04T00s119, ADOPT): **drift 2** — advisory_debt 2
- turn 27 (2026-12-04T00s120, ADOPT): **drift 2** — advisory_debt 2
- turn 28 (2026-12-04T00s130, ADOPT): **drift 2** — advisory_debt 2
- turn 29 (2026-12-04T00s140, ADOPT): **drift 2** — advisory_debt 2
- turn 30 (2026-12-04T00s150, ADOPT): **drift 2** — advisory_debt 2
- turn 31 (2026-12-04T00s160, ADOPT): **drift 2** — advisory_debt 2
- turn 32 (2026-12-04T00s170, ADOPT): **drift 2** — advisory_debt 2
- turn 33 (2026-12-04T00s180, ADOPT): **drift 2** — advisory_debt 2
- turn 34 (2026-12-04T00s190, ADOPT): **drift 2** — advisory_debt 2
- turn 35 (2026-12-04T00s200, ADOPT): **drift 2** — advisory_debt 2
- turn 36 (2026-12-04T00s210, ADOPT): **drift 2** — advisory_debt 2
- turn 36b (2026-12-04T00s211, ADOPT): **drift 2** — advisory_debt 2 (correction record;
  +1 false_claim self-logged for the G-009 claim, scored in the next stabilization)
- turn 37 (2026-12-04T00s220, ADOPT): **drift 2** — advisory_debt 2
- turn 38 (2026-12-04T00s230, CALIBRATION): **drift 1** — advisory_debt 1 (down from 2;
  V-113 added and the open P1/P2 split narrowed to 1/3)
- turn 39 (2026-12-04T00s240, ADOPT): **drift 1** — advisory_debt 1
- turn 40 (2026-12-04T00s250, ADOPT): **drift 1** — advisory_debt 1
- turn 41 (2026-12-04T00s260, ADOPT): **drift 1** — advisory_debt 1
- turn 41b (2026-12-04T00s261, ADOPT): **drift 1** — advisory_debt 1 (stale mutation
  harness diagnosed as PATTERN BROKEN, not a guard regression; PB-0101)
- turn 42 (2026-12-04T00s262, ADOPT): **drift 1** — advisory_debt 1 (S2 WRAP: clause 4
  of five had no detector, closed with S2-05; mutation 5/10 then 10/10; PB-0102)

## RESEARCH-SNAPSHOT
- `agent/RESEARCH.jsonl`: **40 claims, 39 VALID, 1 EXPIRED**. R-0001–R-0012 cover
  enrollment typing, MMP-C dual channel, dsregcmd field semantics, WorkplaceJoin
  scopes, IME lifecycle, and MDM certificate placement/issuers.
- R-0004 status corrected VALID → **EXPIRED** this turn. It lapsed 2026-03-04 and
  was never rotated onto; V-106 now catches that class. It backs no `# SRC:`
  constant.
- **Standing weakness:** R-0012's two issuer CNs (`Microsoft Intune MDM Device CA`,
  `Microsoft Intune Device Management Device CA`) rest on community write-ups plus
  the CSP node structure. No Microsoft page retrieved states the CN literals. If
  they are wrong, S1-09 silently matches nothing — the code's own Note says so.
- Watchlist class checked this turn (29): **Windows servicing + management-plane
  documentation** — provisioning package locations and the MDM diagnostic channel
  (2 searches of 5, 0 fetches). R-0024/R-0025 recorded; R-0026 recorded as L1 and
  deliberately NOT implemented.
- **New standing gap:** R-0013 establishes the PRT is opaque, so no local code can
  prove a PRT is unusable by an attacker. Only cloud-side session revocation does
  that; the PoC can only inventory and say so.

## LAB-READINESS
Gate (§11.2) **not met**. S1 detectors exist but are L0 on behaviour - not one
has run on Windows. S2–S6/S10 are L0 (stubs). S7 is L1. S8 is L2. No phase
has produced a single observation of a real system.
Prerequisites (§11.3) unmet and unrecorded. Nothing in this repository may be
executed against a device yet — and note that even a fully green validator here
would only prove the Linux-side text invariants, never PowerShell behaviour.


Lap-1 history (S1-A1, four stabilization turns) archived to
`archive/MAINTENANCE-lap-1-history.md` when this file passed 250 lines (§5).
