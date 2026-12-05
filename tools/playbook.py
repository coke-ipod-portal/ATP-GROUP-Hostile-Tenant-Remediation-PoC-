#!/usr/bin/env python3
"""Deterministic playbook delta merger (contract §6.3).

Why this exists as code and not as a model call: rewriting a playbook wholesale
erodes it. A published case saw a context fall from 18,282 tokens to 122 with
accuracy dropping below the no-memory baseline. So the playbook is only ever
APPENDED to and MODIFIED by small, ordered, idempotent deltas applied by this
deterministic merger.

Idempotency rule (this is the part that matters):
  Every mutating op records the delta's `turn` id inside the affected entry's
  `applied` list. Re-applying the same delta is therefore a structural no-op:
  the op is skipped because the entry already carries that turn id. ADD is
  additionally content-idempotent (same pid + same content = no-op; same pid +
  different content = refusal), which makes the merger safe to run against a
  playbook that was seeded by hand.

Refusals (exit 2, nothing written):
  * duplicate pid with differing content
  * ADD whose sig already exists under another pid (dedupe by design, §6.4)
  * SRC references appearing in an entry cannot be removed by any op
  * RETIRE of a HIGH entry that has no guard
  * any op that would empty an entry's oracle
  * SUPERSEDE to a pid that does not exist
  * BUMP/CONTEST/RETIRE/SUPERSEDE on an unknown pid
  * a delta with no `turn`

Usage:
  python3 tools/playbook.py apply  <delta.json> [--root DIR]
  python3 tools/playbook.py verify [--root DIR]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

EXIT_OK, EXIT_REFUSED = 0, 2


class Refusal(Exception):
    """A contract-violating delta. Nothing is written when this is raised."""


def load_playbook(path: Path) -> list[dict]:
    if not path.exists():
        return []
    entries = []
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError as e:
            raise Refusal(f"playbook line {i} is not JSON: {e.msg}") from e
    return entries


def dump(entries: list[dict]) -> str:
    # sort_keys + fixed separators make output canonical, so re-applying a delta
    # produces byte-identical bytes even if the input key order differed.
    return "".join(
        json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n"
        for e in sorted(entries, key=lambda x: x["pid"])
    )


def index(entries: list[dict]) -> dict[str, dict]:
    return {e["pid"]: e for e in entries}


def _mark(entry: dict, turn: str) -> None:
    applied = entry.setdefault("applied", [])
    if turn not in applied:
        applied.append(turn)


def _already(entry: dict, turn: str) -> bool:
    return turn in entry.get("applied", [])


def apply_op(entries: list[dict], op: dict, turn: str) -> bool:
    """Return True if the playbook changed."""
    kind = op.get("op")
    by_pid = index(entries)

    if kind == "ADD":
        entry = op.get("entry")
        if not isinstance(entry, dict) or "pid" not in entry or "sig" not in entry:
            raise Refusal("ADD requires an entry with pid and sig")
        pid = entry["pid"]
        if pid in by_pid:
            if _already(by_pid[pid], turn):
                return False
            existing = {k: v for k, v in by_pid[pid].items() if k != "applied"}
            incoming = {k: v for k, v in entry.items() if k != "applied"}
            if existing == incoming:
                _mark(by_pid[pid], turn)
                return True
            raise Refusal(f"ADD {pid}: pid exists with different content; use BUMP/SUPERSEDE")
        for other in entries:
            if other.get("sig") == entry["sig"]:
                raise Refusal(
                    f"ADD {pid}: duplicate sig of {other['pid']} — bump that entry instead (§6.4)")
        # A new entry is ACTIVE by definition: §6.2 makes status part of the
        # schema, and ADD silently omitting it produced three entries that
        # `state.py` counted as neither ACTIVE nor anything else - 62 ACTIVE/65
        # with no failing check to say why (found 2026-12-04). Defaulting here
        # is the fix; the guard is V-110.
        entry.setdefault("status", "ACTIVE")
        entry.setdefault("applied", [])
        _mark(entry, turn)
        entries.append(entry)
        return True

    pid = op.get("pid")
    if kind in ("BUMP", "CONTEST", "RETIRE", "REACTIVATE") and pid not in by_pid:
        raise Refusal(f"{kind}: unknown pid {pid}")

    if kind == "BUMP":
        entry = by_pid[pid]
        if _already(entry, turn):
            return False
        field = op.get("field")
        if field not in ("helpful", "harmful"):
            raise Refusal(f"BUMP {pid}: field must be helpful or harmful")
        entry[field] = int(entry.get(field, 0)) + 1
        _mark(entry, turn)
        return True

    if kind == "CONTEST":
        entry = by_pid[pid]
        if _already(entry, turn):
            return False
        if not op.get("reason"):
            raise Refusal(f"CONTEST {pid}: reason required")
        entry["status"] = "CONTESTED"
        entry["rrr"] = int(entry.get("rrr", 0)) + 1
        entry["contested_reason"] = op["reason"]
        _mark(entry, turn)
        return True

    if kind == "RETIRE":
        entry = by_pid[pid]
        if _already(entry, turn):
            return False
        if entry.get("severity") == "HIGH" and not str(entry.get("guard", "")).strip():
            raise Refusal(f"RETIRE {pid}: HIGH entry with no guard cannot be retired (§6.3)")
        if not op.get("reason"):
            raise Refusal(f"RETIRE {pid}: reason required")
        entry["status"] = "RETIRED"
        entry["retired_reason"] = op["reason"]
        _mark(entry, turn)
        return True

    if kind == "SUPERSEDE":
        old, new = op.get("old"), op.get("new")
        if old not in by_pid:
            raise Refusal(f"SUPERSEDE: unknown old pid {old}")
        if new not in by_pid:
            raise Refusal(f"SUPERSEDE: unknown new pid {new} — ADD the replacement first")
        entry = by_pid[old]
        if _already(entry, turn):
            return False
        entry["status"] = "SUPERSEDED"
        entry["superseded_by"] = new
        _mark(entry, turn)
        return True

    if kind == "STABILIZE":
        # §6.5: ACTIVE -> STABLE once guarded and green >=3 consecutive laps.
        # Supports single `pid` or batch `pids` so compaction deltas stay small (<=8 KB).
        targets = op.get("pids") if isinstance(op.get("pids"), list) else ([pid] if pid else [])
        if not targets:
            raise Refusal("STABILIZE: requires pid or non-empty pids list")
        if not op.get("reason"):
            raise Refusal("STABILIZE: reason required")
        changed_any = False
        for tpid in targets:
            if tpid not in by_pid:
                raise Refusal(f"STABILIZE: unknown pid {tpid}")
            entry = by_pid[tpid]
            if _already(entry, turn):
                continue
            if entry.get("status") != "ACTIVE":
                raise Refusal(f"STABILIZE {tpid}: status is {entry.get('status')!r}, expected 'ACTIVE'")
            guard = str(entry.get("guard", "")).strip()
            if not guard or guard.startswith("pending:"):
                raise Refusal(f"STABILIZE {tpid}: entry without an active guard cannot be stabilized (§6.5)")
            entry["status"] = "STABLE"
            entry["stable_reason"] = op["reason"]
            _mark(entry, turn)
            changed_any = True
        return changed_any

    if kind == "REACTIVATE":
        # §6.5: a STABLE entry whose guard regresses returns to ACTIVE.
        entry = by_pid[pid]
        if _already(entry, turn):
            return False
        if entry.get("status") != "STABLE":
            raise Refusal(f"REACTIVATE {pid}: status is {entry.get('status')!r}, expected 'STABLE'")
        if not op.get("reason"):
            raise Refusal(f"REACTIVATE {pid}: reason required")
        entry["status"] = "ACTIVE"
        entry["reactivated_reason"] = op["reason"]
        _mark(entry, turn)
        return True

    raise Refusal(f"unknown op {kind!r}")


def active_bytes(entries: list[dict]) -> int:
    """Return canonical UTF-8 byte footprint of ACTIVE entries (§5 64 KB cap)."""
    active = [e for e in entries if e.get("status") == "ACTIVE"]
    return len(dump(active).encode("utf-8"))


def check_no_removals(before: list[dict], after: list[dict]) -> None:
    """No op may strip an oracle or a source reference from an existing entry."""
    after_by_pid = index(after)
    for b in before:
        a = after_by_pid.get(b["pid"])
        if a is None:
            raise Refusal(f"{b['pid']} disappeared")
        if str(b.get("oracle", "")).strip() and not str(a.get("oracle", "")).strip():
            raise Refusal(f"{b['pid']}: op emptied its oracle")
        if set(b.get("src", [])) - set(a.get("src", [])):
            raise Refusal(f"{b['pid']}: op removed SRC references")


def cmd_apply(delta_path: Path, root: Path) -> int:
    pb_path = root / "agent" / "PLAYBOOK.jsonl"
    before = load_playbook(pb_path)

    try:
        delta = json.loads(delta_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        print(f"REFUSED: delta is not JSON: {e.msg}")
        return EXIT_REFUSED

    turn = delta.get("turn")
    if not turn:
        print("REFUSED: delta has no 'turn' id — idempotency cannot be tracked")
        return EXIT_REFUSED
    ops = delta.get("ops")
    if not isinstance(ops, list):
        print("REFUSED: delta has no 'ops' list")
        return EXIT_REFUSED

    working = [dict(e) for e in before]
    changed = 0
    try:
        for op in ops:
            if apply_op(working, op, turn):
                changed += 1
        check_no_removals(before, working)
    except Refusal as e:
        print(f"REFUSED: {e}")
        print("Nothing written.")
        return EXIT_REFUSED

    rendered = dump(working)
    # NOTE 2026-12-04: this line previously read
    #   `if pb_path.read_text(...) if pb_path.exists() else "" != rendered:`
    # which parses as `A if cond else (B != C)` — a truthiness test on the file
    # contents, not a comparison. For an empty playbook ("" is falsy) the branch
    # was skipped and the merger silently wrote nothing. Caught by
    # tests/test_playbook.py before any delta was lost. See PB-0010.
    current = pb_path.read_text(encoding="utf-8") if pb_path.exists() else ""
    if current != rendered:
        pb_path.write_text(rendered, encoding="utf-8")
    print(f"applied {delta_path.name}: {changed}/{len(ops)} op(s) changed state, "
          f"{len(working)} entries")
    return EXIT_OK


def cmd_verify(root: Path) -> int:
    pb_path = root / "agent" / "PLAYBOOK.jsonl"
    entries = load_playbook(pb_path)
    problems = []
    pids, sigs = {}, {}
    for e in entries:
        if e["pid"] in pids:
            problems.append(f"duplicate pid {e['pid']}")
        pids[e["pid"]] = e
        if e.get("sig") in sigs:
            problems.append(f"duplicate sig: {sigs[e['sig']]} and {e['pid']}")
        sigs[e.get("sig")] = e["pid"]
        if e.get("severity") == "HIGH" and e.get("status") == "ACTIVE" \
                and not str(e.get("oracle", "")).strip():
            problems.append(f"{e['pid']}: HIGH/ACTIVE with no oracle")
    for p in problems:
        print(f"PROBLEM: {p}")
    print(f"{len(entries)} entries, {len(problems)} problem(s)")
    return EXIT_OK if not problems else EXIT_REFUSED


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=("apply", "verify"))
    ap.add_argument("delta", nargs="?")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    a = ap.parse_args(argv)
    root = Path(a.root)
    if a.command == "verify":
        return cmd_verify(root)
    if not a.delta:
        print("apply requires a delta path")
        return EXIT_REFUSED
    return cmd_apply(Path(a.delta), root)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
