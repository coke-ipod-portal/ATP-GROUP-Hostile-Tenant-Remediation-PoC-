# MAINTENANCE — Adversarial-Tenant Local IR PoC

Contract: **3.0.0** · hash in `agent/CONTRACT.sha256` · Durable schemas for the
JSONL files live here because JSONL cannot hold comments. Never hand-edit
`agent/PLAYBOOK.jsonl`; emit a delta and let `tools/playbook.py` merge it (§5.5).

**Schemas**
- `agent/RESEARCH.jsonl` — `id, claim, class, confidence, surfaces[], sources[{url,title,retrieved,quote}], verified_on, expires_on, status, affects[]` (§7.3)
- `agent/PLAYBOOK.jsonl` — `pid, sig, kind, scope[], severity, status, trigger, wrong_assumption, root_cause, correction, oracle, guard, src[], helpful, harmful, seen, rrr, created, last_used, supersedes` (§6.2)
- `agent/TURNLOG.jsonl` — `turn, mode, predicted, observed, verdict, retrieved[], drift{}, notes` (§4.5, §6.9)

## STATE-INDEX
- cursor: S5 / Lap 3 — static review DONE, emission still NEVER EXECUTED.
- contract: 3.0.0, hash match (3ba5da65…)
- surface status: S1 partial (detector only, never executed) · S7 complete ·
  S8 strong (41 checks, 148 tests) · S5 statically reviewed but unrun ·
  S2/S3/S10/S4/S6 not started
- last 3 completed: S5 PS 5.1 static review (phantom ShouldProcess gate, StrictMode
  guards, load-time collateral-budget refusal) · G-012 block-rule guard ·
  S5 emission body + V-101
- open P1/P2: 1/2 · drift 2 (normal work)
- **continuation bridge: `HANDOFF.md`** — read this file, then HANDOFF.md, then
  the failing guard. Nothing else is required.

## ARCHIVE
- `archive/MAINTENANCE-lap-1-history.md` — narrative for S1-A1 and stabilizations 1–4.

## PLAN-THIS-LAP
1. **docs/RUNBOOK-LAB.md** — §11.4 as a human-executable checklist, so the
   never-executed code has a path to L4 that does not depend on the agent.
   This is now the single next action.
2. ~~**S5 review**~~ — DONE 2026-12-04T16. Two faults found and fixed: a
   `$PSCmdlet.ShouldProcess` inside `Invoke-Phase` (advanced, not
   SupportsShouldProcess) that duplicated the driver's gate, and four unguarded
   property reads that StrictMode Latest turned into terminating errors for any
   operator-supplied rule set missing `collateral`. Do not re-review.
3. **S1 residual** — the detector has never run on Windows; standing blocker.

## IMPLEMENTED-VS-CLAIMED (read this before believing any output)
- Real: mode/gate stack, tenant binding, `Test-IsElevated`, journal creation, hash-chained
  entries, chain verification with fail-closed refusal, reversible/irreversible plan
  split, `-PlanOnly`/`-WhatIf`, exit codes 2/3/4.
- Real (tooling): `tools/playbook.py` deterministic delta merger (12 entries replayed
  from 3 deltas, 18 unittest tests, idempotent), `tools/validate.py` 41 checks.
- Rule now enforced by machine: nothing may mutate live state while inspecting it.
  V-090 replays in a temp copy; V-096 fails if the test suite dirties agent/ or
  validation/.
- Stubbed: every detector. S1–S6 and S10 print `NOT IMPLEMENTED`. S7's rollback and
  resume print `NOT IMPLEMENTED` after verifying the chain.
- Unverified: **all of it.** `pwsh` is absent, so not one line of this file has been
  parsed, let alone run. Every claim about its behaviour is `UNVERIFIED` until a
  human runs it on Windows.

## OPEN-QUESTIONS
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
- turn 1 (2026-12-04): false_claims 0 · contested_reliance 0 · repeated_lesson 0 · guard_regressions 0 · unsourced_constants 0 · stalled_turns 0 · advisory_debt 3 · contract_hash_unlogged 0 → **drift 3** (note only; substrate bootstrap).
- turn 2 (2026-12-04): drift **3** (advisory_debt 3). Two self-inflicted check defects (V-021 proxy, V-026 greedy regex).
- turn 3 (2026-12-04): drift **3** (advisory_debt 3). Three self-inflicted defects this turn: silent-write precedence bug (PB-0010), V-090 mutating what it verified (PB-0011), V-096 comparing to HEAD instead of before/after (PB-0011). All three were found by tests written in the same turn, and all three are now two-sided guards.

## RESEARCH-SNAPSHOT
- `agent/RESEARCH.jsonl` empty. Contract §15 is the inherited baseline and is **not** claimed as verified by this repository: no claim has been re-retrieved and recorded yet. First R-Cycle (`R-0001`+) must start with the §15 L1-SOURCED list, oldest-most-consequential first.
- Watchlist class checked this turn: **none** (bootstrap turn; no searches spent).

## LAB-READINESS
Gate (§11.2) **not met**. S1–S6/S10 are L0 (stubs). S7 is L1. S8 is L1. No phase
has produced a single observation of a real system.
Prerequisites (§11.3) unmet and unrecorded. Nothing in this repository may be
executed against a device yet — and note that even a fully green validator here
would only prove the Linux-side text invariants, never PowerShell behaviour.


Lap-1 history (S1-A1, four stabilization turns) archived to
`archive/MAINTENANCE-lap-1-history.md` when this file passed 250 lines (§5).
