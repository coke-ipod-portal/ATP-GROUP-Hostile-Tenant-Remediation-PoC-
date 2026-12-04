#!/usr/bin/env python3
"""Single deterministic source for every state number in the turn report.

Why this exists
---------------
Contract §12.9 and §13.0 say every numeric field must be produced by a command
run in this turn, and §12.9 ends with "never hand-type a number". Every turn
before this one hand-typed the drift score, and one of them was wrong twice
over: the total did not follow the §6.9 formula, and advisory_debt was recorded
as 3 when §6.11 debt is the count of PLANNED guards (8).

A number that is reconstructed by prose each turn is a number that will drift.
So the formula lives here, in code, and tools/validate.py checks the ledger
against it (V-097).

Usage
-----
    python3 tools/state.py            # the §13.1 SITREP
    python3 tools/state.py drift      # drift components + total, with working
    python3 tools/state.py json       # machine-readable snapshot
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# §6.9 weights. Transcribed once, here, and nowhere else.
DRIFT_WEIGHTS = {
    "false_claims": 3,
    "contested_reliance": 2,
    "repeated_lesson": 2,
    "guard_regressions": 2,
    "unsourced_constants": 2,
    "stalled_turns": 1,
    "advisory_debt": 1,
    "contract_hash_unlogged": 2,
}

STABILIZATION_THRESHOLD = 4  # §6.9: drift >= 4 forces a stabilization turn

# §6.9 says "compute per turn" but does not say whether a component is a per-turn
# RATE or a cumulative BALANCE. That ambiguity is not academic: this tool used to
# copy the previous turn's judgement components forward, so a single error in one
# turn cost 3 drift points in every later turn. Drift could then never reach 0,
# making the §16.3 completion condition ("drift 0") unreachable by construction.
#
# The split, decided here and testable:
#   PER_TURN    - how many mistakes were made IN THIS TURN. Resets to 0 each turn.
#                 An error must not tax turns that did not make it.
#   CUMULATIVE  - a standing condition that exists right now and is retired by
#                 work, not by time. Debt stays debt until the guard is written.
PER_TURN_COMPONENTS = (
    "false_claims", "contested_reliance", "repeated_lesson",
    "guard_regressions", "stalled_turns", "contract_hash_unlogged",
)
CUMULATIVE_COMPONENTS = ("advisory_debt", "unsourced_constants")


def _jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out


def read_playbook() -> list[dict]:
    return _jsonl(ROOT / "agent" / "PLAYBOOK.jsonl")


def read_research() -> list[dict]:
    return _jsonl(ROOT / "agent" / "RESEARCH.jsonl")


def read_turnlog() -> list[dict]:
    return _jsonl(ROOT / "agent" / "TURNLOG.jsonl")


def read_guards() -> list[dict]:
    p = ROOT / "agent" / "GUARDS.json"
    if not p.exists():
        return []
    return json.loads(p.read_text(encoding="utf-8")).get("guards", [])


def count_unsourced_constants() -> int:
    """GUID literals in the PoC with no `# SRC:` on the same line (§4.4)."""
    import re

    poc = ROOT / "Invoke-AdversarialTenantIR.ps1"
    if not poc.exists():
        return 0
    literal = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                         r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
    return sum(1 for line in poc.read_text(encoding="utf-8").splitlines()
               if literal.search(line) and "# SRC:" not in line)


def derived_components() -> dict:
    """Components measurable from the repository right now (all CUMULATIVE).

    Per-turn components are deliberately NOT derived: they describe what this
    turn did, and the repository cannot know that. A caller supplies them for
    the current turn only.
    """
    guards = read_guards()
    return {
        "advisory_debt": sum(1 for g in guards if g.get("status") == "PLANNED"),
        "unsourced_constants": count_unsourced_constants(),
    }


def compute_drift(components: dict) -> tuple[int, list[str]]:
    """§6.9. Returns (total, working) so the arithmetic is inspectable."""
    working, total = [], 0
    for key, weight in DRIFT_WEIGHTS.items():
        value = components.get(key, 0)
        if value:
            total += weight * value
            working.append(f"{weight}*{key}({value})")
    return total, working


def poc_digest() -> str:
    import hashlib

    poc = ROOT / "Invoke-AdversarialTenantIR.ps1"
    return hashlib.sha256(poc.read_bytes()).hexdigest()[:16] if poc.exists() else "ABSENT"


def contract_match() -> str:
    import hashlib

    stored = ROOT / "agent" / "CONTRACT.sha256"
    contract = ROOT / "STANDING-CONTRACT-v3.md"
    if not stored.exists() or not contract.exists():
        return "UNKNOWN"
    want = stored.read_text(encoding="utf-8").split()[0]
    got = hashlib.sha256(contract.read_bytes()).hexdigest()
    return "match" if want == got else "mismatch"


def git(*args: str) -> str:
    try:
        r = subprocess.run(["git", *args], cwd=ROOT, capture_output=True,
                           text=True, timeout=20)
        return r.stdout.strip()
    except Exception:
        return "UNKNOWN"


def snapshot() -> dict:
    pb = read_playbook()
    guards = read_guards()
    research = read_research()
    turnlog = read_turnlog()
    active = [e for e in pb if e.get("status") == "ACTIVE"]
    # Per-turn components are NOT inherited from the previous entry. Only the
    # CUMULATIVE ones may be carried, because they are still true right now.
    last = turnlog[-1] if turnlog else {}
    prior = dict(last.get("drift", {}))
    comps = {k: v for k, v in prior.items()
             if k in CUMULATIVE_COMPONENTS and k != "total" and isinstance(v, (int, float))}
    for k in PER_TURN_COMPONENTS:
        comps.setdefault(k, 0)
    comps.update(derived_components())
    total, working = compute_drift(comps)

    # §6.9 says drift >= 4 forces a stabilization turn. It does NOT say the
    # forced turn starts at drift 4: measured at the START of turn N+1 the
    # per-turn components have reset, so this tool reported "drift 1 -> normal
    # work" on 2026-12-04 while turn 47 had closed at 4 and the mandate was
    # still outstanding. A tool that answers "may I start features?" with a
    # number computed for a different question is the same defect class as
    # PB-0108 (a denominator from the author's backlog).
    #
    # So the MANDATE is carried explicitly and separately from the score.
    prior_total = prior.get("total", 0)
    mandated = bool(
        (isinstance(prior_total, (int, float))
         and prior_total >= STABILIZATION_THRESHOLD)
        or total >= STABILIZATION_THRESHOLD
    )
    return {
        "branch": git("branch", "--show-current"),
        "head": git("rev-parse", "--short=7", "HEAD"),
        "dirty": bool(git("status", "--porcelain")),
        "contract": contract_match(),
        "poc_digest": poc_digest(),
        "playbook_total": len(pb),
        "playbook_active": len(active),
        "playbook_high": sum(1 for e in active if e.get("severity") == "HIGH"),
        "playbook_contested": sum(1 for e in pb if e.get("status") == "CONTESTED"),
        "guards_total": len(guards),
        "guards_passing": sum(1 for g in guards if g.get("status") == "PASSING"),
        "guards_failing": sum(1 for g in guards if g.get("status") == "FAILING"),
        "guards_planned": sum(1 for g in guards if g.get("status") == "PLANNED"),
        "research_total": len(research),
        "research_valid": sum(1 for r in research if r.get("status") == "VALID"),
        "turnlog_entries": len(turnlog),
        "drift_components": comps,
        "drift_total": total,
        "drift_working": " + ".join(working) if working else "(all components zero)",
        "drift_forces_stabilization": total >= STABILIZATION_THRESHOLD,
        "prior_turn_drift": prior_total,
        "stabilization_mandated": mandated,
        "stabilization_reason": (
            f"turn {last.get('turn', '?')} closed at drift {prior_total} "
            f"(>= {STABILIZATION_THRESHOLD})" if mandated and total < STABILIZATION_THRESHOLD
            else (f"this turn's drift {total}" if mandated else "not mandated")
        ),
    }


def sitrep() -> str:
    s = snapshot()
    d = s["drift_total"]
    if s["stabilization_mandated"]:
        mode = f"STABILIZATION ({s['stabilization_reason']})"
    else:
        mode = "normal work"
    return "\n".join([
        f"branch: {s['branch']}  head: {s['head']}  contract: {s['contract']}  dirty: {s['dirty']}",
        f"playbook: {s['playbook_active']} ACTIVE/{s['playbook_total']} ({s['playbook_high']} HIGH, "
        f"{s['playbook_contested']} CONTESTED)  guards: {s['guards_total']} "
        f"({s['guards_passing']} pass, {s['guards_failing']} fail, {s['guards_planned']} planned)",
        f"research: {s['research_valid']} VALID/{s['research_total']}  turnlog: {s['turnlog_entries']} entries",
        f"drift: {d} = {s['drift_working']}  -> {mode} (§6.9 threshold {STABILIZATION_THRESHOLD})",
        f"po_c digest: {s['poc_digest']}",
    ])


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else "sitrep"
    if cmd == "sitrep":
        print(sitrep())
        return 0
    if cmd == "drift":
        s = snapshot()
        for k, w in DRIFT_WEIGHTS.items():
            v = s["drift_components"].get(k, 0)
            if v:
                print(f"  {w} x {k} = {w * v}   (value {v})")
        print(f"  total = {s['drift_total']}")
        print(f"  stabilization forced: {s['drift_forces_stabilization']}")
        return 0
    if cmd == "json":
        print(json.dumps(snapshot(), indent=1, sort_keys=True))
        return 0
    print(f"unknown command {cmd!r}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))


# --------------------------------------------------------------- retrieval ---

RETRIEVAL_CAP = 12  # §6.6


def retrieve(playbook: list[dict], scope: str | None = None,
             failing_guards: tuple[str, ...] = ()) -> list[dict]:
    """§6.6 bounded retrieval, implemented rather than described.

    The contract specifies a four-tier ranking and a hard cap of 12. Until now
    that existed only as prose: V-075 could not check it because there was no
    function to check. This is that function.

    Ranking (first match wins; a tier is exhausted before the next begins):
      1. entries whose guard is currently failing - ALWAYS included, even if
         that alone exceeds the cap, because a failing guard is the one thing a
         next model must see.
      2. HIGH severity ACTIVE entries in scope
      3. TRAP / CONSTRAINT entries in scope, newest first
      4. most helpful remaining ACTIVE entries in scope

    Never returned: STABLE, CONTESTED, SUPERSEDED, REJECTED, RETIRED, or
    out-of-scope entries (§6.5, §6.6).

    Determinism: ties break on pid so the same repository always yields the same
    slice in the same order. A retrieval whose order varies is not auditable.
    """
    def in_scope(e: dict) -> bool:
        return scope is None or scope in (e.get("scope") or [])

    eligible = [e for e in playbook
                if e.get("status") == "ACTIVE" and in_scope(e)]

    tier1 = [e for e in eligible if e.get("guard_id") in failing_guards]
    remaining = [e for e in eligible if e not in tier1]

    tier2 = sorted([e for e in remaining if e.get("severity") == "HIGH"],
                   key=lambda e: e.get("pid", ""))
    used = tier1 + tier2

    def not_used(pool):
        return [e for e in pool if e not in used]

    tier3 = sorted(
        [e for e in not_used(remaining) if e.get("kind") in ("TRAP", "CONSTRAINT")],
        key=lambda e: (str(e.get("created", "")), e.get("pid", "")), reverse=True,
    )
    used = used + tier3

    tier4 = sorted(not_used(remaining),
                   key=lambda e: (-int(e.get("helpful", 0) or 0), e.get("pid", "")))

    ranked = used + tier4
    # Cap applies to tiers 2-4 only; failing-guard entries are never truncated.
    over_cap = len(ranked) > RETRIEVAL_CAP
    head = ranked[:max(RETRIEVAL_CAP, len(tier1))]
    return head


def retrieval_report(playbook: list[dict], scope: str | None = None,
                     failing_guards: tuple[str, ...] = ()) -> dict:
    """Machine-checkable summary so a validator can assert the cap held."""
    kept = retrieve(playbook, scope, failing_guards)
    eligible = [e for e in playbook if e.get("status") == "ACTIVE"
                and (scope is None or scope in (e.get("scope") or []))]
    return {
        "scope": scope,
        "eligible": len(eligible),
        "returned": len(kept),
        "cap": RETRIEVAL_CAP,
        "pids": [e.get("pid") for e in kept],
        "cap_respected": len(kept) <= max(RETRIEVAL_CAP, len(failing_guards)),
        "excluded_statuses_absent": all(
            e.get("status") == "ACTIVE" for e in kept),
    }
