# MAINTENANCE — Adversarial-Tenant Local IR PoC

Contract: **3.0.0** · hash in `agent/CONTRACT.sha256` · Durable schemas for the
JSONL files live here because JSONL cannot hold comments. Never hand-edit
`agent/PLAYBOOK.jsonl`; emit a delta and let `tools/playbook.py` merge it (§5.5).

**Schemas**
- `agent/RESEARCH.jsonl` — `id, claim, class, confidence, surfaces[], sources[{url,title,retrieved,quote}], verified_on, expires_on, status, affects[]` (§7.3)
- `agent/PLAYBOOK.jsonl` — `pid, sig, kind, scope[], severity, status, trigger, wrong_assumption, root_cause, correction, oracle, guard, src[], helpful, harmful, seen, rrr, created, last_used, supersedes` (§6.2)
- `agent/TURNLOG.jsonl` — `turn, mode, predicted, observed, verdict, retrieved[], drift{}, notes` (§4.5, §6.9)

## STATE-INDEX
- Resume from `HANDOFF.md` first; it names the single next action and the start command.
- cursor: **Lap 1 / S1** (phase skeleton landed; S1 detection not started)
- contract: 3.0.0 (hash match, verified this turn)
- surfaces: S1 TODO · S2 TODO · S3 TODO · S10 TODO · S4 TODO · S5 TODO · S6 TODO · S7 TODO · S8 PARTIAL (validator only) · S9 TODO
- completed tasks: `BS-001` validator seed · `BS-002` substrate seed · `BS-003` phase skeleton · `BS-004` delta merger + tests (all 2026-12-04)
- open P1: 2 (`S1-A1` first real detector, `G-005` redaction matrix) · open P2: 3
- last green: 26 pass / 0 fail / 4 not run (exit 0). **Not a finished build** — the 4 not-run checks are the important ones: PS parse, SRC constants, firmware-privilege gate, handoff freshness. Do not quote these numbers: run the command.

## PLAN-THIS-LAP
1. `S1-A1` classic-enrollment detector (`HKLM:\SOFTWARE\Microsoft\Enrollments\*`), **Audit only**, fixture-driven: enumerate GUIDs, read `DeviceEnrollmentType`, flag Type 14, never mutate. Ships with a JSON fixture and a test asserting NOT RUN on a missing hive and a finding on a seeded hive.
2. `G-005` redaction two-sided fixture matrix (pays PB-0001 + PB-0004 debt).
3. `S1-A2` channel-coverage report: classic vs MMP-C vs IME, with an explicit `UNKNOWN` state rather than an implied clean (PB-0006 / G-016).

## IMPLEMENTED-VS-CLAIMED (read this before believing any output)
- Real: mode/gate stack, tenant binding, `Test-IsElevated`, journal creation, hash-chained
  entries, chain verification with fail-closed refusal, reversible/irreversible plan
  split, `-PlanOnly`/`-WhatIf`, exit codes 2/3/4.
- Real (tooling): `tools/playbook.py` deterministic delta merger (12 entries replayed
  from 3 deltas, 18 unittest tests, idempotent), `tools/validate.py` 32 checks.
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

## 2026-12-04 — S1-A1 landed; V-031 added

`S1` is now `Implemented = $true` but only as far as **detection**. The audit
branch enumerates enrollment records and prints them; it cannot remove, export,
or classify anything, and `tests/test_enrollment_fixture.py` fails if a mutation
verb appears in that branch.

Verification status, stated precisely:

| Question | Answer | Basis |
| --- | --- | --- |
| Does the PoC parse as PowerShell? | yes | V-031, tree-sitter-powershell, mutation-tested |
| Does the S1 detector run on Windows? | **unknown** | never executed; no Windows host |
| Are the registry values listed in the type table correct? | observed, not documented | R-0002; the enum is unpublished |
| Is value 14 understood? | **no** | R-0003; label says `UNRESOLVED` on purpose |

Do not upgrade the "unknown" row without an actual Windows run. A passing V-031
means the file is syntactically valid PowerShell; it says nothing about whether
`Get-ItemProperty` returns what the code expects, whether the sibling-scope paths
are right on a given build, or whether `Get-ScheduledTask` correlation matches.

To reproduce V-031 (it is `NOT RUN` without the parser):

    python3 -m venv /tmp/tsvenv
    /tmp/tsvenv/bin/pip install tree-sitter tree-sitter-powershell
    /tmp/tsvenv/bin/python tools/validate.py

The parser is deliberately **not** a repo dependency: the validator must stay
runnable on a bare Python 3 install, and an absent oracle must report `NOT RUN`
rather than be faked.

## 2026-12-04 — STABILIZATION turn (drift 11 → 10)

Triggered by §6.9, not by choice. Two defects in my own bookkeeping:

1. **The drift total was hand-typed and wrong twice.** Turn T04 recorded `4`
   where its own components sum to `6`, and `advisory_debt: 3` where §6.11
   defines debt as the PLANNED-guard count (was `8`). True total was `11`. The
   stabilization decision held either way, which is exactly why it survived.
2. **`tools/state.py` now owns the formula.** Weights are transcribed once, the
   working is printed (`3*false_claims(1) + 1*advisory_debt(7)`), and `V-097`
   re-derives every TURNLOG total. Mutation-tested three ways.

Debt paid: `G-009` (DFCI hazard must be *printed*) and `G-011` (no key-store
write in any call form) are now PASSING. The PoC had referenced DFCI three times
without ever carrying the non-unlock warning §8 S2 requires — a real gap, not a
missing string.

Two checks were written and one was deliberately thrown away:

| Check | Outcome |
| --- | --- |
| `V-076` DFCI hazard | first version PASSED after the warning was deleted, because a comment contained "bricked". Rescoped to printed output only. |
| `V-077` key-store write | PASS, and FAILs when a `SetFirmwareEnvironmentVariableW('db',…)` call is planted. |
| `V-075` retrieval cap | **reverted to NOT RUN.** It counted ACTIVE entries (15, cap 400) instead of the retrieved slice (cap 12). Shrinking real memory to satisfy it would have been the bug. |

`drift: 10` is still ≥ 4, so **the next turn is also stabilization**. That is the
mechanism working: debt is now the dominant term, so the loop refuses to build
new surfaces until the guards are paid.

## 2026-12-04 — STABILIZATION 2: phantom guards

`V-061` printed **"every guard resolves"** for several turns. It checked only
that each guard's *clause string* appeared in the contract. Four guards named
implementation files that had never been written:

| Guard | Claimed | Reality |
| --- | --- | --- |
| `G-005` | `FAILING` — secret matrix | `tests/test_redaction.py` did not exist |
| `G-006` | `PLANNED` | `tests/test_whatif.py` did not exist |
| `G-007` | `PLANNED` | `tests/test_rollback.py` did not exist |
| `G-012` | `PLANNED` | `tests/test_block_rules.py` did not exist |

`G-005` is the damaging one. It was reported **FAILING** in turn reports — an
honest-looking red light — against a file that was never created. That failure
could neither turn green nor be diagnosed, and it made the other 23 guard
statuses look more trustworthy than they were.

Corrections, all measured rather than asserted:

- `V-078` added: a `PASSING`/`FAILING` guard must name a file that exists. Only
  `PLANNED` guards may name future files, behind an explicit `pending:` prefix.
  Mutation-tested four ways (PASSING→ghost, FAILING→ghost, PLANNED without
  prefix, PLANNED with prefix).
- `G-005` set to **PASSING**: `V-080` is green and always was. The status was
  wrong, not the scanner.
- `G-005b` created for the genuinely unbuilt part and **built**: 18-test
  two-sided matrix. It fails if a rule is removed *and* if the deleted generic
  base64 rule returns — the gate the original code comment promised and nobody
  had implemented.

Debt **7 → 6**; guards passing **16 → 20**.

Scope limit, stated so nobody over-reads it: `V-078` resolves the named **file**,
not the named **symbol** inside it. A guard pointing at an existing file with a
renamed test still passes. That is unbuilt work, not a claim.

## 2026-12-04 — STABILIZATION 3: drift was measured wrong twice

Two defects, both in the instrument rather than the work.

**1. Drift could never reach zero.** `state.py` copied the *entire* previous
turn's drift dict forward. So `false_claims: 1` from one turn charged 3 points in
every later turn. `§16.3` defines completion as "drift 0" — that condition was
unreachable by construction.

`§6.9` never says whether a component is a per-turn **rate** or a cumulative
**balance**. Resolved explicitly:

| Class | Components | Behaviour |
| --- | --- | --- |
| `PER_TURN` | false_claims, contested_reliance, repeated_lesson, guard_regressions, stalled_turns, contract_hash_unlogged | reset each turn; an error must not tax turns that did not make it |
| `CUMULATIVE` | advisory_debt, unsourced_constants | carried forward; retired by work, not time |

Drift recomputed: **9 → 6**. Mutation-tested: reinstating the inheritance,
leaving a component unclassified, and overlapping the two classes all FAIL.

**2. A gate that could not close.** `§6.10` calibration (turn 6) listed every
`Result()` call with no `FAIL` path. `V-062` reported learning debt as an
unconditional `PASS` — but `§6.11` says *a turn may not start a new feature while
advisory_debt > 5*. A prohibition was being displayed as a green tick. It now
FAILS above the threshold; it went red immediately, which is correct.

**Debt paid: G-004.** `§6.6` retrieval was prose only. `state.retrieve()` now
implements the four-tier ranking, the cap of 12, and status exclusion, and
`V-075` checks it instead of saying `NOT RUN`.

The first `V-075` was self-referential — it asked `state.retrieve()` whether it
had respected `RETRIEVAL_CAP`, a constant in the same file. Mutation testing
showed raising the cap to 500 still PASSED. Fixed: the contract's 12 is a literal
in the checker, and synthetic data probes both over-cap and under-cap plus mixed
statuses. Four mutations now caught.

Debt **6 → 5**; guards passing **20 → 21**; 72 tests.
