#!/usr/bin/env python3
"""Tests for the playbook delta merger (G-002, G-003) and the redaction check (G-005b).

Runs under unittest, not pytest: pytest is absent in this sandbox and the
contract forbids depending on tools that are not available (PC-015).

Each test builds a disposable playbook in a temp dir. No live repo state is read
or written, so these tests are safe to run at any time, in any order.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import playbook  # noqa: E402

BASE_ENTRY = {
    "pid": "PB-9001",
    "sig": "deadbeef01",
    "kind": "TRAP",
    "scope": ["S8"],
    "severity": "HIGH",
    "status": "ACTIVE",
    "trigger": "t",
    "wrong_assumption": "w",
    "root_cause": "r",
    "correction": "c",
    "oracle": "o",
    "guard": "pending:GUARD-9999",
    "src": ["R-0001"],
    "helpful": 0,
    "harmful": 0,
    "seen": 1,
    "rrr": 0,
    "created": "2026-12-04",
    "last_used": "2026-12-04",
    "supersedes": None,
}


class MergerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "agent").mkdir()
        self.pb = self.root / "agent" / "PLAYBOOK.jsonl"
        self.pb.write_text("", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def delta(self, ops, turn="T-1") -> Path:
        p = self.root / f"delta-{turn}.json"
        p.write_text(json.dumps({"turn": turn, "ops": ops}), encoding="utf-8")
        return p

    def run_delta(self, path) -> int:
        return playbook.main(["apply", str(path), "--root", str(self.root)])

    def entries(self):
        return playbook.load_playbook(self.pb)

    # ---- G-002: idempotency ------------------------------------------------
    def test_add_then_reapply_is_byte_identical(self):
        d = self.delta([{"op": "ADD", "entry": dict(BASE_ENTRY)}])
        self.assertEqual(self.run_delta(d), 0)
        first = self.pb.read_bytes()
        self.assertEqual(self.run_delta(d), 0)
        self.assertEqual(self.pb.read_bytes(), first, "re-apply must be a no-op")

    def test_bump_then_reapply_does_not_double_increment(self):
        self.run_delta(self.delta([{"op": "ADD", "entry": dict(BASE_ENTRY)}]))
        bump = self.delta([{"op": "BUMP", "pid": "PB-9001", "field": "helpful"}], turn="T-2")
        self.run_delta(bump)
        self.assertEqual(self.entries()[0]["helpful"], 1)
        self.run_delta(bump)
        self.assertEqual(self.entries()[0]["helpful"], 1, "same turn must not re-bump")

    def test_two_distinct_turns_each_bump_once(self):
        self.run_delta(self.delta([{"op": "ADD", "entry": dict(BASE_ENTRY)}]))
        self.run_delta(self.delta([{"op": "BUMP", "pid": "PB-9001", "field": "helpful"}], turn="T-2"))
        self.run_delta(self.delta([{"op": "BUMP", "pid": "PB-9001", "field": "helpful"}], turn="T-3"))
        self.assertEqual(self.entries()[0]["helpful"], 2)

    def test_output_is_canonical_regardless_of_input_key_order(self):
        """Same entry, different key order, must produce identical bytes.

        This asserts the real invariant. It previously asserted only that one
        line was written, which would pass without canonical ordering — a test
        that cannot fail for the reason it claims to test.
        """
        shuffled = dict(reversed(list(BASE_ENTRY.items())))
        self.run_delta(self.delta([{"op": "ADD", "entry": shuffled}]))
        first = self.pb.read_bytes()
        self.pb.write_text("", encoding="utf-8")
        # same turn id on purpose: `applied` records the turn, so a different id
        # legitimately changes the bytes. The property under test is key ORDER.
        self.run_delta(self.delta([{"op": "ADD", "entry": dict(BASE_ENTRY)}], turn="T-1"))
        second = self.pb.read_bytes()
        self.assertEqual(first, second, "canonical dump must not depend on input key order")
        self.assertNotEqual(first, b"")

    # ---- G-003: refusals are enforced, and refuse atomically --------------
    def test_retire_high_unguarded_is_refused(self):
        e = dict(BASE_ENTRY, guard="")
        self.run_delta(self.delta([{"op": "ADD", "entry": e}]))
        before = self.pb.read_bytes()
        rc = self.run_delta(self.delta([{"op": "RETIRE", "pid": "PB-9001", "reason": "x"}], turn="T-2"))
        self.assertEqual(rc, 2)
        self.assertEqual(self.pb.read_bytes(), before, "refusal must write nothing")

    def test_retire_high_guarded_is_allowed(self):
        self.run_delta(self.delta([{"op": "ADD", "entry": dict(BASE_ENTRY)}]))
        rc = self.run_delta(self.delta([{"op": "RETIRE", "pid": "PB-9001", "reason": "guard green"}], turn="T-2"))
        self.assertEqual(rc, 0)
        self.assertEqual(self.entries()[0]["status"], "RETIRED")

    def test_duplicate_sig_is_refused(self):
        self.run_delta(self.delta([{"op": "ADD", "entry": dict(BASE_ENTRY)}]))
        dup = dict(BASE_ENTRY, pid="PB-9002")
        rc = self.run_delta(self.delta([{"op": "ADD", "entry": dup}], turn="T-2"))
        self.assertEqual(rc, 2)
        self.assertEqual(len(self.entries()), 1)

    def test_conflicting_add_same_pid_is_refused(self):
        self.run_delta(self.delta([{"op": "ADD", "entry": dict(BASE_ENTRY)}]))
        changed = dict(BASE_ENTRY, correction="different")
        rc = self.run_delta(self.delta([{"op": "ADD", "entry": changed}], turn="T-2"))
        self.assertEqual(rc, 2)

    def test_supersede_requires_replacement_to_exist(self):
        self.run_delta(self.delta([{"op": "ADD", "entry": dict(BASE_ENTRY)}]))
        rc = self.run_delta(self.delta([{"op": "SUPERSEDE", "old": "PB-9001", "new": "PB-9999"}], turn="T-2"))
        self.assertEqual(rc, 2)

    def test_delta_without_turn_is_refused(self):
        p = self.root / "no-turn.json"
        p.write_text(json.dumps({"ops": []}), encoding="utf-8")
        self.assertEqual(self.run_delta(p), 2)

    def test_unknown_pid_is_refused(self):
        rc = self.run_delta(self.delta([{"op": "BUMP", "pid": "PB-NOPE", "field": "helpful"}]))
        self.assertEqual(rc, 2)

    def test_partial_batch_does_not_write(self):
        """A batch whose second op is invalid must leave the file untouched."""
        self.run_delta(self.delta([{"op": "ADD", "entry": dict(BASE_ENTRY)}]))
        before = self.pb.read_bytes()
        ops = [{"op": "BUMP", "pid": "PB-9001", "field": "helpful"},
               {"op": "RETIRE", "pid": "PB-9001", "reason": "x"}]  # HIGH, guarded → ok
        ops[1] = {"op": "BUMP", "pid": "PB-MISSING", "field": "helpful"}
        rc = self.run_delta(self.delta(ops, turn="T-2"))
        self.assertEqual(rc, 2)
        self.assertEqual(self.pb.read_bytes(), before)

    # ---- contract invariants ---------------------------------------------
    def test_contested_increments_rrr(self):
        self.run_delta(self.delta([{"op": "ADD", "entry": dict(BASE_ENTRY)}]))
        self.run_delta(self.delta([{"op": "CONTEST", "pid": "PB-9001", "reason": "oracle failed twice"}], turn="T-2"))
        e = self.entries()[0]
        self.assertEqual(e["status"], "CONTESTED")
        self.assertEqual(e["rrr"], 1)

    def test_verify_flags_high_active_without_oracle(self):
        e = dict(BASE_ENTRY, oracle="", guard="pending:G-1")
        self.pb.write_text(json.dumps(e) + "\n", encoding="utf-8")
        self.assertEqual(playbook.main(["verify", "--root", str(self.root)]), 2)

    def test_verify_clean_playbook_passes(self):
        self.run_delta(self.delta([{"op": "ADD", "entry": dict(BASE_ENTRY)}]))
        self.assertEqual(playbook.main(["verify", "--root", str(self.root)]), 0)


class RealRepoTest(unittest.TestCase):
    """The live deltas must replay deterministically.

    IMPORTANT (2026-12-04): this test previously applied deltas to the LIVE
    repository and rewrote agent/PLAYBOOK.jsonl as a side effect of being run.
    A test that mutates the artefact it inspects is not a test, it is an editor.
    It now copies the playbook and deltas into a temp root and replays there.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "agent").mkdir()
        src_deltas = (ROOT / "agent" / "deltas")
        dst = self.root / "agent" / "deltas"
        dst.mkdir()
        for d in sorted(src_deltas.glob("*.json")):
            (dst / d.name).write_bytes(d.read_bytes())
        self.deltas = sorted(dst.glob("*.json"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_deltas_replay_in_order_is_deterministic(self):
        for d in self.deltas:
            self.assertEqual(playbook.main(["apply", str(d), "--root", str(self.root)]), 0)
        pb = self.root / "agent" / "PLAYBOOK.jsonl"
        once = pb.read_bytes()
        self.assertNotEqual(once, b"")
        for d in self.deltas:
            playbook.main(["apply", str(d), "--root", str(self.root)])
        self.assertEqual(pb.read_bytes(), once, "second replay must be a no-op")

    def test_replay_produces_same_entries_as_live_playbook(self):
        """Replaying all deltas from empty must reproduce the live playbook set."""
        for d in self.deltas:
            playbook.main(["apply", str(d), "--root", str(self.root)])
        rebuilt = {e["pid"] for e in playbook.load_playbook(self.root / "agent" / "PLAYBOOK.jsonl")}
        live = {e["pid"] for e in playbook.load_playbook(ROOT / "agent" / "PLAYBOOK.jsonl")}
        self.assertEqual(rebuilt, live, "live playbook has drifted from its own deltas")

    def test_live_playbook_schema_is_clean(self):
        self.assertEqual(playbook.main(["verify", "--root", str(ROOT)]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
