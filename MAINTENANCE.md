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
- cursor: **Lap 1 / S1** (not started — bootstrap only)
- contract: 3.0.0 (hash match, verified this turn)
- surfaces: S1 TODO · S2 TODO · S3 TODO · S10 TODO · S4 TODO · S5 TODO · S6 TODO · S7 TODO · S8 PARTIAL (validator only) · S9 TODO
- completed tasks: `BS-001` validator seed (2026-12-04) · `BS-002` substrate seed (2026-12-04)
- open P1: 3 (`BS-003` PoC skeleton, `BS-004` playbook merger, `G-005` redaction matrix) · open P2: 3
- last green: `python3 tools/validate.py` → 6 pass / 0 fail / 19 not run — **not** a finished build

## PLAN-THIS-LAP
1. `BS-003` `Invoke-AdversarialTenantIR.ps1` skeleton: header + legal notice, `#Requires -Version 5.1`, StrictMode, `SupportsShouldProcess`, `-Mode Audit|Remediate|Rollback|Resume`, `-AcknowledgeOwnership`, `-ConfirmTenantId`, fail-closed gate, journal stub with `IRREVERSIBLE` labelling. Guard: V-020..V-025 flip from NOT RUN to PASS.
2. `BS-004` `tools/playbook.py` deterministic merger + `tests/test_playbook.py` (G-002, G-003).
3. `G-005` redaction two-sided fixture matrix (pays PB-0001 debt).
4. `S1-A1` classic-enrollment detector, audit-mode only, fixture-driven.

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
2. **PB-0003** HIGH · Absent input ⇒ `NOT RUN`, never `PASS`.
3. **PB-0001** HIGH · Do not trade a loud false positive for a silent false negative in a redaction check.
4. **PB-0004** HIGH · Journal firmware findings as hash + claim names + signature status, never the value.
5. **PB-0005** MED · Report the oracle tier; `pwsh` absent means PS syntax untested.
6. **PB-0006** MED · Local UEFI clear ≠ remediation while any management channel survives.

## PLAYBOOK-REJECTED
(none)

## DRIFT
- turn 1 (2026-12-04): false_claims 0 · contested_reliance 0 · repeated_lesson 0 · guard_regressions 0 · unsourced_constants 0 · stalled_turns 0 · advisory_debt 3 · contract_hash_unlogged 0 → **drift 3** (note only; substrate bootstrap).

## RESEARCH-SNAPSHOT
- `agent/RESEARCH.jsonl` empty. Contract §15 is the inherited baseline and is **not** claimed as verified by this repository: no claim has been re-retrieved and recorded yet. First R-Cycle (`R-0001`+) must start with the §15 L1-SOURCED list, oldest-most-consequential first.
- Watchlist class checked this turn: **none** (bootstrap turn; no searches spent).

## LAB-READINESS
Gate (§11.2) not met: S1–S8/S10 are L0–L1. No hardware, no VM, no attestation.
Prerequisites (§11.3) unmet and unrecorded. Nothing in this repository may be
executed against a device yet.
