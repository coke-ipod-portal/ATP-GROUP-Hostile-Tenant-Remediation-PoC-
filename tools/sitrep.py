#!/usr/bin/env python3
"""Machine-derived §13.1 SITREP (contract §13.0, §12.9).

Why this exists
---------------
§13.0 requires every SITREP field to be produced by a command run this turn,
or UNKNOWN. Hand-typed SITREPs drift. This tool derives every repository field
from live files and git, and emits UNKNOWN for turn-local fields (watchlist
class, searches left, budget, plan, unverified) unless supplied via CLI flags.

Usage
-----
    python3 tools/sitrep.py
    python3 tools/sitrep.py --watchlist "firmware/UEFI" --searches-left 3 \
        --budget "1/400" --plan "L6-03 + G-118" --unverified "UNKNOWN"
    python3 tools/sitrep.py --json
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import state  # noqa: E402

UNKNOWN = "UNKNOWN"


def git(*args: str) -> str:
    try:
        r = subprocess.run(["git", *args], cwd=ROOT, capture_output=True,
                           text=True, timeout=20)
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""


def repo_from_remote(remote_text: str) -> str:
    """Parse `git remote -v` output into owner/name, else UNKNOWN."""
    m = re.search(r"github\.com[:/]([^/\s]+/[^/\s]+?)(?:\.git)?\s", remote_text)
    if m:
        return m.group(1)
    m = re.search(r"github\.com[:/]([^/\s]+/[^/\s]+)", remote_text)
    return m.group(1) if m else UNKNOWN


def detect_mode(poc_exists: bool, has_remote: bool) -> str:
    """§9 mode from repo evidence alone. RESEARCH-ONLY needs connector state."""
    if not poc_exists:
        return "BOOTSTRAP"
    if not has_remote:
        return "BLOCKED"
    return "ADOPT"


def parse_cursor(text: str) -> str:
    """Extract `S<n> / Lap <n>` from MAINTENANCE.md STATE-INDEX, else UNKNOWN."""
    m = re.search(r"cursor:\s*\*\*(S\d+)\s*/\s*Lap\s*(\d+)\*\*", text)
    if m:
        return f"{m.group(1)} / Lap {m.group(2)}"
    m = re.search(r"cursor:\s*(S\d+)\s*/\s*Lap\s*(\d+)", text)
    return f"{m.group(1)} / Lap {m.group(2)}" if m else UNKNOWN


def parse_open_p1p2(text: str) -> str:
    """Extract `n/n` from the `open P1/P2:` line, else UNKNOWN."""
    m = re.search(r"open P1/P2:\s*(\d+)/(\d+)", text)
    return f"{m.group(1)}/{m.group(2)}" if m else UNKNOWN


def parse_contract_version(text: str) -> str:
    m = re.search(r"CONTRACT_VERSION:\s*(\S+)", text)
    return m.group(1) if m else UNKNOWN


def count_expiring(claims: list[dict], today: date, days: int = 14) -> int:
    """VALID claims expiring within `days` of `today` (imminent cohort)."""
    n = 0
    for r in claims:
        if r.get("status") != "VALID":
            continue
        try:
            exp = date.fromisoformat(str(r.get("expires_on", "")))
        except ValueError:
            continue
        if 0 <= (exp - today).days <= days:
            n += 1
    return n


def last_verified(turnlog: list[dict]) -> str:
    if not turnlog:
        return UNKNOWN
    last = turnlog[-1]
    turn = last.get("turn", UNKNOWN)
    d = last.get("date", UNKNOWN)
    return f"turn {turn} ({d})"


def snapshot(watchlist: str = UNKNOWN, searches_left: str = UNKNOWN,
             budget: str = UNKNOWN, plan: str = UNKNOWN,
             unverified: str = UNKNOWN, expiring_days: int = 14) -> dict:
    maint = (ROOT / "MAINTENANCE.md").read_text(encoding="utf-8") \
        if (ROOT / "MAINTENANCE.md").exists() else ""
    contract_text = (ROOT / "STANDING-CONTRACT-v3.md").read_text(encoding="utf-8") \
        if (ROOT / "STANDING-CONTRACT-v3.md").exists() else ""
    remote = git("remote", "-v")
    poc_exists = (ROOT / "Invoke-AdversarialTenantIR.ps1").exists()
    snap = state.snapshot()
    claims = state.read_research()
    today = date.today()
    return {
        "mode": detect_mode(poc_exists, bool(remote)),
        "repo": repo_from_remote(remote),
        "branch": snap["branch"] or UNKNOWN,
        "head": snap["head"] or UNKNOWN,
        "cursor": parse_cursor(maint),
        "contract_version": parse_contract_version(contract_text),
        "contract_match": snap["contract"],
        "last_verified": last_verified(state.read_turnlog()),
        "open_p1p2": parse_open_p1p2(maint),
        "playbook_active": snap["playbook_active"],
        "playbook_total": snap["playbook_total"],
        "playbook_high": snap["playbook_high"],
        "playbook_contested": snap["playbook_contested"],
        "guards_total": snap["guards_total"],
        "guards_passing": snap["guards_passing"],
        "advisory_debt": snap["guards_planned"],
        "drift": snap["drift_total"],
        "research_expiring": count_expiring(claims, today, expiring_days),
        "expiring_days": expiring_days,
        "watchlist": watchlist,
        "searches_left": searches_left,
        "budget": budget,
        "plan": plan,
        "unverified": unverified,
    }


def lines(s: dict) -> list[str]:
    return [
        f"mode: {s['mode']}   repo: {s['repo']}   branch: {s['branch']}   head: {s['head']}",
        f"cursor: {s['cursor']}   contract: {s['contract_version']} ({s['contract_match']})"
        f"   last verified: {s['last_verified']}   open P1/P2: {s['open_p1p2']}",
        f"memory: {s['playbook_active']} ACTIVE entries ({s['playbook_high']} HIGH, "
        f"{s['playbook_contested']} CONTESTED)   guards: {s['guards_total']} "
        f"({s['guards_passing']} pass)   advisory debt: {s['advisory_debt']}   drift: {s['drift']}",
        f"research: {s['research_expiring']} claims expiring   watchlist class checked: {s['watchlist']}"
        f"   searches left: {s['searches_left']}   budget: {s['budget']}",
        f"plan: one task — {s['plan']}. Then stop.",
        f"unverified: {s['unverified']}",
    ]


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description="Machine-derived §13.1 SITREP")
    p.add_argument("--watchlist", default=UNKNOWN)
    p.add_argument("--searches-left", default=UNKNOWN)
    p.add_argument("--budget", default=UNKNOWN)
    p.add_argument("--plan", default=UNKNOWN)
    p.add_argument("--unverified", default=UNKNOWN)
    p.add_argument("--expiring-days", type=int, default=14)
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv[1:])
    s = snapshot(a.watchlist, a.searches_left, a.budget, a.plan,
                 a.unverified, a.expiring_days)
    if a.json:
        print(json.dumps(s, indent=1, sort_keys=True))
    else:
        print("\n".join(lines(s)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
