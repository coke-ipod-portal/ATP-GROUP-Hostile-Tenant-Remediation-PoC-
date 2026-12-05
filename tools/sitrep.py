#!/usr/bin/env python3
"""Machine-derived §13.1 six-line SITREP and Linux CI zero-step gate (§13.0, §8 S8)."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import state  # noqa: E402


def _git(root: Path, *args: str) -> str | None:
    try:
        r = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, timeout=15)
        out = r.stdout.rstrip("\r\n")
        return out if r.returncode == 0 and out.strip() else None
    except Exception:
        return None


def _jsonl(path: Path) -> list[dict] | None:
    if not path.is_file():
        return None
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _derive_repo(root: Path) -> str:
    url = _git(root, "remote", "get-url", "origin")
    if not url:
        return "UNKNOWN"
    m = re.search(r"[:/]([^/:]+/[^/]+?)(?:\.git)?$", url)
    return m.group(1) if m else url


def _derive_contract(root: Path) -> str:
    cfile, hfile = root / "STANDING-CONTRACT-v3.md", root / "agent" / "CONTRACT.sha256"
    if not cfile.is_file():
        return "UNKNOWN"
    m = re.search(r"CONTRACT_VERSION:\s*(\S+)", cfile.read_text(encoding="utf-8"))
    ver = m.group(1) if m else "UNKNOWN"
    if not hfile.is_file():
        return f"{ver} (UNKNOWN)"
    want = hfile.read_text(encoding="utf-8").split()[0]
    got = hashlib.sha256(cfile.read_bytes()).hexdigest()
    return f"{ver} ({'match' if want == got else 'mismatch'})"


def _derive_cursor_and_p1_p2(root: Path) -> tuple[str, str]:
    maint = root / "MAINTENANCE.md"
    if not maint.is_file():
        return "UNKNOWN", "UNKNOWN"
    text = maint.read_text(encoding="utf-8")
    cm = re.search(r"^-\s*cursor:\s*\*{0,2}([^(*\n]+)", text, re.MULTILINE)
    cursor = cm.group(1).strip() if cm else "UNKNOWN"
    if "## PLAN-THIS-LAP" not in text:
        return cursor, "UNKNOWN"
    sec = text.split("## PLAN-THIS-LAP", 1)[1].split("\n## ", 1)[0]
    p1 = len(re.findall(r"^\s*-\s+\*\*[A-Za-z0-9-]+\s+\[P1\b", sec, re.MULTILINE))
    p2 = len(re.findall(r"^\s*-\s+\*\*[A-Za-z0-9-]+\s+\[P2\b", sec, re.MULTILINE))
    return cursor, f"{p1}/{p2}"


def _derive_last_verified(root: Path) -> str:
    entries = _jsonl(root / "agent" / "TURNLOG.jsonl")
    if not entries:
        return "UNKNOWN"
    last = entries[-1]
    blob = " ".join(str(last.get(k) or "") for k in ("notes", "did", "observed", "phase"))
    tm = re.search(r"\b(L\d+-\d+)\b", blob)
    return f"{tm.group(1) if tm else 'turn ' + str(last.get('turn', 'UNKNOWN'))} ({last.get('date') or 'UNKNOWN'})"


def _derive_research_expiring(root: Path, today: dt.date) -> str:
    claims = _jsonl(root / "agent" / "RESEARCH.jsonl")
    if claims is None:
        return "UNKNOWN"
    h14, h30 = today + dt.timedelta(days=14), today + dt.timedelta(days=30)
    rotated = {
        c["supersedes"] for c in claims
        if c.get("status") == "VALID" and c.get("supersedes")
        and c.get("confidence", "L0") in ("L2", "L3", "L4")
        and re.match(r"^\d{4}-\d{2}-\d{2}$", str(c.get("expires_on") or ""))
        and dt.date.fromisoformat(str(c["expires_on"])) > h14
    }
    n14 = n30 = 0
    for c in claims:
        if c.get("status") != "VALID" or c.get("id") in rotated:
            continue
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", str(c.get("expires_on") or "")):
            continue
        exp = dt.date.fromisoformat(str(c["expires_on"]))
        n14 += int(exp <= h14)
        n30 += int(exp <= h30)
    return f"{n14} <=14d ({n30} <=30d)"


def _derive_memory(root: Path) -> dict[str, object]:
    pb, gfile, tlog = _jsonl(root / "agent" / "PLAYBOOK.jsonl"), root / "agent" / "GUARDS.json", _jsonl(root / "agent" / "TURNLOG.jsonl")
    guards = json.loads(gfile.read_text(encoding="utf-8")).get("guards", []) if gfile.is_file() else None
    if pb is None or guards is None:
        return {k: "UNKNOWN" for k in ("active", "high", "contested", "guards_total", "guards_passing", "advisory_debt", "drift")}
    active = [e for e in pb if e.get("status") == "ACTIVE"]
    debt = sum(1 for g in guards if g.get("status") == "PLANNED")
    poc = root / "Invoke-AdversarialTenantIR.ps1"
    lit = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
    unsourced = sum(1 for ln in poc.read_text(encoding="utf-8").splitlines() if lit.search(ln) and "# SRC:" not in ln) if poc.is_file() else 0
    comps = {k: v for k, v in ((tlog[-1].get("drift") or {}) if tlog else {}).items() if k in state.CUMULATIVE_COMPONENTS and isinstance(v, (int, float))}
    for k in state.PER_TURN_COMPONENTS:
        comps.setdefault(k, 0)
    comps["advisory_debt"], comps["unsourced_constants"] = debt, unsourced
    return {
        "active": len(active), "high": sum(1 for e in active if e.get("severity") == "HIGH"),
        "contested": sum(1 for e in pb if e.get("status") == "CONTESTED"),
        "guards_total": len(guards), "guards_passing": sum(1 for g in guards if g.get("status") == "PASSING"),
        "advisory_debt": debt, "drift": state.compute_drift(comps)[0],
    }


def _derive_budget(root: Path) -> str:
    porcelain = _git(root, "status", "--porcelain")
    if porcelain is None:
        return "0/0 (clean)" if (root / ".git").exists() else "UNKNOWN"
    exempt = ("agent/", "validation/", "MAINTENANCE.md", "HANDOFF.md", "CHANGELOG.md")
    files = net_lines = 0
    for ln in porcelain.splitlines():
        st, path = ln[:2], ln[3:].strip().split(" -> ")[-1]
        if path.startswith(exempt):
            continue
        p = root / path
        targets = [f for f in p.rglob("*") if f.is_file()] if st == "??" and p.is_dir() else ([p] if p.is_file() else [])
        files += len(targets) if (st == "??" and p.is_dir()) else 1
        if st == "??":
            net_lines += sum(len(t.read_text(encoding="utf-8", errors="replace").splitlines()) for t in targets)
    for ln in (_git(root, "diff", "--numstat", "HEAD") or "").splitlines():
        parts = ln.split("\t")
        if len(parts) == 3 and not parts[2].startswith(exempt) and parts[0].isdigit() and parts[1].isdigit():
            net_lines += int(parts[0]) + int(parts[1])
    return f"{files}/{net_lines} (cap 3/400)"


def _derive_plan_and_unverified(root: Path) -> tuple[str, str]:
    hfile, rfile = root / "HANDOFF.md", root / "validation" / "records.json"
    plan = next((ln.split(":", 1)[1].strip() or "UNKNOWN"
                 for ln in (hfile.read_text(encoding="utf-8").splitlines() if hfile.is_file() else [])
                 if ln.startswith("next action")), "UNKNOWN")
    unverified = "UNKNOWN"
    if rfile.is_file():
        not_run = [k for k, v in (json.loads(rfile.read_text(encoding="utf-8")).get("domains") or {}).items() if v == "NOT RUN"]
        unverified = f"{', '.join(not_run)} (NOT RUN on Linux)" if not_run else "none"
    return plan, unverified


def build_sitrep(root: Path = ROOT, today: dt.date | None = None, searches_used: int = 0) -> dict:
    now = today or dt.date.today()
    cursor, open_p = _derive_cursor_and_p1_p2(root)
    plan, unverified = _derive_plan_and_unverified(root)
    mode = "BLOCKED" if not (root / ".git").exists() else ("ADOPT" if (root / "Invoke-AdversarialTenantIR.ps1").is_file() and (root / "MAINTENANCE.md").is_file() else "BOOTSTRAP")
    return {
        "mode": mode, "repo": _derive_repo(root), "branch": _git(root, "branch", "--show-current") or "UNKNOWN",
        "head": _git(root, "rev-parse", "--short=7", "HEAD") or "UNKNOWN", "cursor": cursor,
        "contract": _derive_contract(root), "last_verified": _derive_last_verified(root),
        "open_p1_p2": open_p, "memory": _derive_memory(root),
        "research_expiring": _derive_research_expiring(root, now), "watchlist_checked": "none-this-turn",
        "searches_left": max(0, 5 - searches_used), "budget": _derive_budget(root),
        "plan": plan, "unverified": unverified,
    }


def render_sitrep(root: Path = ROOT, today: dt.date | None = None, searches_used: int = 0) -> str:
    s, m = build_sitrep(root=root, today=today, searches_used=searches_used), None
    m = s["memory"]
    return "\n".join([
        f"mode: {s['mode']}   repo: {s['repo']}   branch: {s['branch']}   head: {s['head']}",
        f"cursor: {s['cursor']}   contract: {s['contract']}   last verified: {s['last_verified']}   open P1/P2: {s['open_p1_p2']}",
        f"memory: {m['active']} ACTIVE entries ({m['high']} HIGH, {m['contested']} CONTESTED)   guards: {m['guards_total']} ({m['guards_passing']} pass)   advisory debt: {m['advisory_debt']}   drift: {m['drift']}",
        f"research: {s['research_expiring']} claims expiring   watchlist class checked: {s['watchlist_checked']}   searches left: {s['searches_left']}   budget: {s['budget']}",
        f"plan: one task — {s['plan']}. Then stop.",
        f"unverified: {s['unverified']}",
    ])


def evaluate_ci_gate(validator_output: str, steps_run: int, min_steps: int = 3) -> tuple[bool, str]:
    """§8 S8 zero-step / zero-check / RED runner-blocker detector."""
    if steps_run <= 0 or steps_run < min_steps:
        return False, f"RUNNER BLOCKER: zero-step or incomplete run (steps_run={steps_run} < {min_steps})"
    if re.search(r"^\[\s*FAIL\s*\]", validator_output, re.MULTILINE):
        return False, "CI FAILED: failing check marker present in validator output"
    if "VERDICT: RED" in validator_output:
        return False, "CI FAILED: VERDICT: RED present in validator output"
    verdicts = re.findall(r"^VERDICT:\s*(\S+)", validator_output, re.MULTILINE)
    if verdicts != ["GREEN"]:
        return False, f"CI FAILED: expected single VERDICT: GREEN, got {verdicts}"
    matches = re.findall(
        r"RESULT:\s*(\d+)\s+pass,\s*(\d+)\s+fail,\s*(\d+)\s+not run\s+—\s*(\d+)\s+checks",
        validator_output,
    )
    if not matches:
        return False, "RUNNER BLOCKER: validator produced no RESULT summary"
    if len(matches) != 1:
        return False, f"CI FAILED: expected single RESULT summary, got {len(matches)}"
    passed, failed, not_run, total = (int(x) for x in matches[0])
    if total <= 0 or passed <= 0:
        return False, f"RUNNER BLOCKER: zero-check validator run (total={total}, pass={passed})"
    if passed + failed + not_run != total:
        return False, f"CI FAILED: RESULT arithmetic mismatch ({passed}+{failed}+{not_run} != {total})"
    if failed != 0:
        return False, f"CI FAILED: fail={failed}, verdict not GREEN"
    return True, f"CI GREEN: steps={steps_run}, {passed}/{total} checks passed"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Machine-derived §13.1 SITREP & §8 S8 CI gate")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--searches-used", type=int, default=0)
    ap.add_argument("--ci-gate", type=Path)
    ap.add_argument("--steps", type=int, default=0)
    ap.add_argument("--min-steps", type=int, default=3)
    args = ap.parse_args(argv)
    if args.ci_gate is not None:
        text = args.ci_gate.read_text(encoding="utf-8") if args.ci_gate.is_file() else ""
        ok, msg = evaluate_ci_gate(text, steps_run=args.steps, min_steps=args.min_steps)
        print(msg)
        return 0 if ok else 1
    print(json.dumps(build_sitrep(searches_used=args.searches_used), indent=2, sort_keys=True)
          if args.json else render_sitrep(searches_used=args.searches_used))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
