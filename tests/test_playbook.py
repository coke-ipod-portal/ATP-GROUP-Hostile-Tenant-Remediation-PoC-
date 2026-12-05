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
import state  # noqa: E402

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


class StableCompactionTest(unittest.TestCase):
    """G-117 / L6-02: §6.5 STABLE lifecycle compaction and §5 64 KB ACTIVE cap."""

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

    def _guarded_entry(self, pid: str = "PB-9101", sig: str = "sig9101") -> dict:
        return dict(BASE_ENTRY, pid=pid, sig=sig, guard="G-999: tests/test_playbook.py")

    def test_stabilize_single_and_batch_are_idempotent(self):
        self.assertEqual(
            self.run_delta(self.delta([
                {"op": "ADD", "entry": self._guarded_entry("PB-9101", "sig9101")},
                {"op": "ADD", "entry": self._guarded_entry("PB-9102", "sig9102")},
                {"op": "ADD", "entry": self._guarded_entry("PB-9103", "sig9103")},
            ])),
            0,
        )
        d1 = self.delta([{"op": "STABILIZE", "pid": "PB-9101", "reason": "green 3 laps"}], turn="T-2")
        d2 = self.delta([{"op": "STABILIZE", "pids": ["PB-9102", "PB-9103"], "reason": "green 3 laps"}], turn="T-3")
        self.assertEqual(self.run_delta(d1), 0)
        self.assertEqual(self.run_delta(d2), 0)
        once = self.pb.read_bytes()
        self.assertEqual(self.run_delta(d1), 0)
        self.assertEqual(self.run_delta(d2), 0)
        self.assertEqual(self.pb.read_bytes(), once, "STABILIZE replay must be byte-identical")
        statuses = {e["pid"]: e["status"] for e in self.entries()}
        self.assertEqual(statuses, {"PB-9101": "STABLE", "PB-9102": "STABLE", "PB-9103": "STABLE"})

    def test_stabilize_refuses_unguarded_and_pending_guards_atomically(self):
        self.assertEqual(
            self.run_delta(self.delta([
                {"op": "ADD", "entry": dict(BASE_ENTRY, pid="PB-9201", sig="sig9201", guard="")},
                {"op": "ADD", "entry": dict(BASE_ENTRY, pid="PB-9202", sig="sig9202", guard="pending:G-999")},
                {"op": "ADD", "entry": self._guarded_entry("PB-9203", "sig9203")},
            ])),
            0,
        )
        before = self.pb.read_bytes()
        self.assertEqual(
            self.run_delta(self.delta([{"op": "STABILIZE", "pid": "PB-9201", "reason": "x"}], turn="T-2")),
            2,
        )
        self.assertEqual(
            self.run_delta(self.delta([{"op": "STABILIZE", "pids": ["PB-9203", "PB-9202"], "reason": "x"}], turn="T-3")),
            2,
        )
        self.assertEqual(self.pb.read_bytes(), before, "failed STABILIZE batch must write nothing")

    def test_stabilize_refuses_non_active_and_missing_reason(self):
        self.assertEqual(self.run_delta(self.delta([{"op": "ADD", "entry": self._guarded_entry("PB-9301", "sig9301")}])), 0)
        self.assertEqual(self.run_delta(self.delta([{"op": "RETIRE", "pid": "PB-9301", "reason": "done"}], turn="T-2")), 0)
        before = self.pb.read_bytes()
        self.assertEqual(
            self.run_delta(self.delta([{"op": "STABILIZE", "pid": "PB-9301", "reason": "x"}], turn="T-3")),
            2,
        )
        self.assertEqual(self.pb.read_bytes(), before)
        self.assertEqual(self.run_delta(self.delta([{"op": "ADD", "entry": self._guarded_entry("PB-9302", "sig9302")}], turn="T-4")), 0)
        before2 = self.pb.read_bytes()
        self.assertEqual(
            self.run_delta(self.delta([{"op": "STABILIZE", "pid": "PB-9302", "reason": ""}], turn="T-5")),
            2,
        )
        self.assertEqual(self.pb.read_bytes(), before2)

    def test_reactivate_restores_stable_to_active_and_refuses_non_stable(self):
        self.assertEqual(self.run_delta(self.delta([{"op": "ADD", "entry": self._guarded_entry("PB-9401", "sig9401")}])), 0)
        # Refused while still ACTIVE
        self.assertEqual(
            self.run_delta(self.delta([{"op": "REACTIVATE", "pid": "PB-9401", "reason": "regressed"}], turn="T-2")),
            2,
        )
        self.assertEqual(
            self.run_delta(self.delta([{"op": "STABILIZE", "pid": "PB-9401", "reason": "green 3 laps"}], turn="T-3")),
            0,
        )
        d_re = self.delta([{"op": "REACTIVATE", "pid": "PB-9401", "reason": "guard regressed"}], turn="T-4")
        self.assertEqual(self.run_delta(d_re), 0)
        once = self.pb.read_bytes()
        self.assertEqual(self.run_delta(d_re), 0)
        self.assertEqual(self.pb.read_bytes(), once, "REACTIVATE replay must be byte-identical")
        self.assertEqual(self.entries()[0]["status"], "ACTIVE")

    def test_retrieve_excludes_stable_and_reincludes_reactivated(self):
        self.assertEqual(
            self.run_delta(self.delta([
                {"op": "ADD", "entry": self._guarded_entry("PB-9501", "sig9501")},
                {"op": "ADD", "entry": self._guarded_entry("PB-9502", "sig9502")},
            ])),
            0,
        )
        self.assertEqual(
            self.run_delta(self.delta([{"op": "STABILIZE", "pid": "PB-9501", "reason": "green 3 laps"}], turn="T-2")),
            0,
        )
        retrieved = [e["pid"] for e in state.retrieve(self.entries(), "S8")]
        self.assertNotIn("PB-9501", retrieved, "STABLE entry must be excluded from retrieval (§6.5)")
        self.assertIn("PB-9502", retrieved)
        self.assertEqual(
            self.run_delta(self.delta([{"op": "REACTIVATE", "pid": "PB-9501", "reason": "guard failed"}], turn="T-3")),
            0,
        )
        retrieved_after = [e["pid"] for e in state.retrieve(self.entries(), "S8")]
        self.assertIn("PB-9501", retrieved_after, "REACTIVATEd entry must return to retrieval")

    def test_active_bytes_drops_after_stabilize_without_deleting_entries(self):
        self.assertEqual(
            self.run_delta(self.delta([
                {"op": "ADD", "entry": self._guarded_entry("PB-9601", "sig9601")},
                {"op": "ADD", "entry": self._guarded_entry("PB-9602", "sig9602")},
            ])),
            0,
        )
        before_bytes = playbook.active_bytes(self.entries())
        self.assertEqual(
            self.run_delta(self.delta([{"op": "STABILIZE", "pid": "PB-9601", "reason": "green 3 laps"}], turn="T-2")),
            0,
        )
        after_entries = self.entries()
        self.assertEqual(len(after_entries), 2, "STABILIZE must never delete entries")
        self.assertLess(playbook.active_bytes(after_entries), before_bytes)

    def test_live_active_footprint_under_64kb_contract_cap(self):
        live = playbook.load_playbook(ROOT / "agent" / "PLAYBOOK.jsonl")
        ab = playbook.active_bytes(live)
        self.assertLessEqual(ab, 65536, f"ACTIVE playbook {ab} bytes exceeds §5 64 KB cap (65536)")
        self.assertGreater(ab, 0)

    def test_live_stable_entries_all_carry_active_non_pending_guards(self):
        live = playbook.load_playbook(ROOT / "agent" / "PLAYBOOK.jsonl")
        stable = [e for e in live if e.get("status") == "STABLE"]
        self.assertGreaterEqual(len(stable), 100, "L6-02 compaction must stabilize guarded Lap 1-3 entries")
        bad = [
            e["pid"] for e in stable
            if not str(e.get("guard", "")).strip() or str(e.get("guard", "")).strip().startswith("pending:")
        ]
        self.assertEqual(bad, [], f"STABLE entries without active guard: {bad}")

    def test_live_retrieval_excludes_all_stable_entries(self):
        live = playbook.load_playbook(ROOT / "agent" / "PLAYBOOK.jsonl")
        stable_pids = {e["pid"] for e in live if e.get("status") == "STABLE"}
        for scope in (None, "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S9"):
            got = state.retrieve(live, scope)
            leaked = [e["pid"] for e in got if e["pid"] in stable_pids]
            self.assertEqual(leaked, [], f"scope={scope} leaked STABLE entries: {leaked}")

    def test_live_playbook_preserves_full_history_no_deletions(self):
        live = playbook.load_playbook(ROOT / "agent" / "PLAYBOOK.jsonl")
        pids = {e["pid"] for e in live}
        self.assertGreaterEqual(len(live), 143, "compaction must never delete historical playbook entries")
        self.assertIn("PB-0001", pids)
        self.assertIn("PB-0143", pids)


class Lap4CompactionAndPendingGuardAuditTest(unittest.TestCase):
    """L7-02 (§5, §6.5, §6.10): Lap 3-4 STABLE compaction, zero pending ACTIVE guards, and Turn-75 readiness."""

    STABILIZED_LAP3_4 = (
        "PB-0120", "PB-0122",
        "PB-0124", "PB-0125", "PB-0126", "PB-0127",
        "PB-0128", "PB-0129", "PB-0130", "PB-0131",
    )

    def test_active_footprint_compacted_below_40kb_and_preserving_all_entries(self):
        live = playbook.load_playbook(ROOT / "agent" / "PLAYBOOK.jsonl")
        self.assertGreaterEqual(len(live), 149)
        ab = playbook.active_bytes(live)
        self.assertLessEqual(ab, 40960, f"expected post-L7-02 ACTIVE footprint <= 40 KB, got {ab} B")

    def test_zero_active_entries_carry_pending_or_empty_guard(self):
        live = playbook.load_playbook(ROOT / "agent" / "PLAYBOOK.jsonl")
        bad = [
            (e["pid"], e.get("guard"))
            for e in live
            if e.get("status") == "ACTIVE"
            and (not str(e.get("guard", "")).strip() or str(e.get("guard", "")).strip().startswith("pending:"))
        ]
        self.assertEqual(bad, [], f"ACTIVE entries with missing/pending guard: {bad}")

    def test_pb0006_superseded_by_pb0149_and_g016_passing(self):
        live = {e["pid"]: e for e in playbook.load_playbook(ROOT / "agent" / "PLAYBOOK.jsonl")}
        self.assertEqual(live["PB-0006"]["status"], "SUPERSEDED")
        self.assertEqual(live["PB-0006"].get("superseded_by"), "PB-0149")
        self.assertEqual(live["PB-0149"]["status"], "ACTIVE")
        guards = {g["id"]: g for g in json.loads((ROOT / "agent" / "GUARDS.json").read_text(encoding="utf-8"))["guards"]}
        self.assertEqual(guards["G-016"]["status"], "PASSING")

    def test_lap3_4_stabilized_entries_are_stable_excluded_from_retrieve_and_passing(self):
        live_list = playbook.load_playbook(ROOT / "agent" / "PLAYBOOK.jsonl")
        by_pid = {e["pid"]: e for e in live_list}
        guards = {g["id"]: g for g in json.loads((ROOT / "agent" / "GUARDS.json").read_text(encoding="utf-8"))["guards"]}
        for pid in self.STABILIZED_LAP3_4:
            self.assertEqual(by_pid[pid]["status"], "STABLE", f"{pid} should be STABLE")
        for scope in (None, "S3", "S4", "S5", "S8", "S10"):
            got = {e["pid"] for e in state.retrieve(live_list, scope)}
            self.assertEqual(got & set(self.STABILIZED_LAP3_4), set(), f"STABLE Lap 3-4 leaked into {scope}")
        for g in guards.values():
            if g.get("pid") in self.STABILIZED_LAP3_4:
                self.assertEqual(g["status"], "PASSING", f"guard {g['id']} for STABLE {g['pid']} not PASSING")

    def test_lap5_to_lap7_and_turn75_calibration_candidates_remain_active_with_oracles(self):
        by_pid = {e["pid"]: e for e in playbook.load_playbook(ROOT / "agent" / "PLAYBOOK.jsonl")}
        for pid in ("PB-0144", "PB-0145", "PB-0146", "PB-0147", "PB-0148", "PB-0149"):
            self.assertEqual(by_pid[pid]["status"], "ACTIVE", f"recent {pid} must stay ACTIVE")
            self.assertTrue(str(by_pid[pid].get("oracle", "")).strip(), f"{pid} missing oracle")


if __name__ == "__main__":
    unittest.main(verbosity=2)
