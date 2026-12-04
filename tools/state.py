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
    """Components that can be measured from the repository right now.

    The rest are turn-specific judgements (false_claims, contested_reliance,
    repeated_lesson, guard_regressions, stalled_turns, contract_hash_unlogged)
    and are supplied by the caller or read from the last TURNLOG entry.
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
    last = turnlog[-1] if turnlog else {}
    comps = dict(last.get("drift", {}))
    comps.pop("total", None)
    comps.update(derived_components())
    total, working = compute_drift(comps)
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
    }


def sitrep() -> str:
    s = snapshot()
    d = s["drift_total"]
    mode = "STABILIZATION" if s["drift_forces_stabilization"] else "normal work"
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
