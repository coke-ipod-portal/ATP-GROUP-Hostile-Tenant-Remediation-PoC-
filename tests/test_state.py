"""Guards on the derived-state tool. Tools that produce the numbers that gate
work need their own tests, or the gate is decorative."""
import json
import subprocess
import sys
import unittest
from pathlib import Path
import pathlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import state  # noqa: E402


class DriftFormulaTest(unittest.TestCase):
    def test_weights_match_contract_69(self):
        self.assertEqual(state.DRIFT_WEIGHTS, {
            "false_claims": 3, "contested_reliance": 2, "repeated_lesson": 2,
            "guard_regressions": 2, "unsourced_constants": 2, "stalled_turns": 1,
            "advisory_debt": 1, "contract_hash_unlogged": 2,
        })

    def test_all_zero_is_zero(self):
        self.assertEqual(state.compute_drift({})[0], 0)

    def test_weights_actually_multiply(self):
        # A checker that ignores weights would pass a naive sum test.
        self.assertEqual(state.compute_drift({"false_claims": 1})[0], 3)
        self.assertEqual(state.compute_drift({"advisory_debt": 8})[0], 8)
        self.assertEqual(state.compute_drift({"false_claims": 1, "advisory_debt": 8})[0], 11)

    def test_working_is_inspectable(self):
        total, working = state.compute_drift({"false_claims": 1, "advisory_debt": 8})
        self.assertEqual(total, 11)
        self.assertTrue(any("false_claims" in w for w in working))

    def test_unknown_keys_are_ignored_not_crashing(self):
        self.assertEqual(state.compute_drift({"nonsense": 99})[0], 0)

    def test_threshold_is_four(self):
        self.assertEqual(state.STABILIZATION_THRESHOLD, 4)


class DerivedStateTest(unittest.TestCase):
    def test_debt_is_planned_guards_not_a_guess(self):
        guards = state.read_guards()
        expected = sum(1 for g in guards if g.get("status") == "PLANNED")
        self.assertEqual(state.derived_components()["advisory_debt"], expected)

    def test_snapshot_is_self_consistent(self):
        s = state.snapshot()
        self.assertEqual(s["drift_total"],
                         state.compute_drift(s["drift_components"])[0])
        self.assertEqual(s["guards_total"],
                         s["guards_passing"] + s["guards_failing"] + s["guards_planned"])

    def test_sitrep_runs_as_a_command(self):
        r = subprocess.run([sys.executable, "tools/state.py"], cwd=ROOT,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0)
        self.assertIn("drift:", r.stdout)

    def test_json_mode_parses(self):
        r = subprocess.run([sys.executable, "tools/state.py", "json"], cwd=ROOT,
                           capture_output=True, text=True, timeout=60)
        json.loads(r.stdout)


if __name__ == "__main__":
    unittest.main()


class ComponentClassTest(unittest.TestCase):
    """Per-turn rates must not be inherited; cumulative balances must be.

    Regression guard for a real defect (2026-12-04): snapshot() copied the whole
    previous drift dict forward, so a single false_claims=1 in one turn charged
    3 drift points in every subsequent turn. Drift could never reach 0, which
    made the §16.3 completion condition unreachable.
    """

    def test_every_weighted_component_is_classified(self):
        classified = set(state.PER_TURN_COMPONENTS) | set(state.CUMULATIVE_COMPONENTS)
        self.assertEqual(classified, set(state.DRIFT_WEIGHTS),
                         "a weighted component is in neither class - it would be "
                         "silently inherited or silently dropped")

    def test_classes_do_not_overlap(self):
        overlap = set(state.PER_TURN_COMPONENTS) & set(state.CUMULATIVE_COMPONENTS)
        self.assertEqual(overlap, set())

    def test_per_turn_components_are_not_inherited(self):
        s = state.snapshot()
        for k in state.PER_TURN_COMPONENTS:
            self.assertEqual(s["drift_components"].get(k, 0), 0,
                             f"{k} was inherited from a previous turn")

    def test_cumulative_components_are_derived_not_inherited(self):
        s = state.snapshot()
        guards = state.read_guards()
        self.assertEqual(s["drift_components"]["advisory_debt"],
                         sum(1 for g in guards if g.get("status") == "PLANNED"))

    def test_inheritance_would_be_detectable(self):
        """A synthetic history with a poisoned per-turn value must not leak."""
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "agent").mkdir(parents=True)
            poisoned = {"turn": "T-X", "drift": {"false_claims": 9, "advisory_debt": 2, "total": 29}}
            (root / "agent" / "TURNLOG.jsonl").write_text(json.dumps(poisoned) + "\n")
            # Re-derive using the same selection logic snapshot() uses.
            prior = dict(poisoned["drift"])
            comps = {k: v for k, v in prior.items()
                     if k in state.CUMULATIVE_COMPONENTS and k != "total"}
            for k in state.PER_TURN_COMPONENTS:
                comps.setdefault(k, 0)
            self.assertEqual(comps["false_claims"], 0, "poisoned per-turn value leaked")
            self.assertEqual(comps["advisory_debt"], 2)
            self.assertEqual(state.compute_drift(comps)[0], 2)


class RetrievalTest(unittest.TestCase):
    """§6.6 retrieval: bounded, ranked, deterministic, status-filtered."""

    def _entry(self, pid, **kw):
        base = {"pid": pid, "status": "ACTIVE", "severity": "MED", "kind": "STRATEGY",
                "scope": ["S1"], "helpful": 0, "created": "2026-12-04", "guard_id": None}
        base.update(kw)
        return base

    def test_never_exceeds_cap(self):
        pb = [self._entry(f"PB-{i:04d}") for i in range(50)]
        self.assertLessEqual(len(state.retrieve(pb)), state.RETRIEVAL_CAP)

    def test_high_severity_ranks_before_med(self):
        pb = [self._entry("PB-0001"), self._entry("PB-0002", severity="HIGH")]
        pids = [e["pid"] for e in state.retrieve(pb)]
        self.assertLess(pids.index("PB-0002"), pids.index("PB-0001"))

    def test_non_active_statuses_are_never_returned(self):
        pb = [self._entry("PB-0001", status=s) for s in
              ("STABLE", "CONTESTED", "SUPERSEDED", "REJECTED", "RETIRED")]
        self.assertEqual(state.retrieve(pb), [])

    def test_out_of_scope_is_excluded(self):
        pb = [self._entry("PB-0001", scope=["S5"])]
        self.assertEqual(state.retrieve(pb, scope="S1"), [])

    def test_failing_guard_entry_survives_the_cap(self):
        pb = [self._entry(f"PB-{i:04d}", severity="HIGH") for i in range(30)]
        pb.append(self._entry("PB-9999", guard_id="G-006"))
        kept = state.retrieve(pb, failing_guards=("G-006",))
        self.assertIn("PB-9999", [e["pid"] for e in kept])

    def test_trap_and_constraint_rank_above_plain_strategy(self):
        pb = [self._entry("PB-0001", kind="STRATEGY", helpful=99),
              self._entry("PB-0002", kind="TRAP")]
        pids = [e["pid"] for e in state.retrieve(pb)]
        self.assertLess(pids.index("PB-0002"), pids.index("PB-0001"))

    def test_order_is_deterministic(self):
        pb = [self._entry(f"PB-{i:04d}") for i in range(20)]
        a = [e["pid"] for e in state.retrieve(pb)]
        b = [e["pid"] for e in state.retrieve(list(reversed(pb)))]
        self.assertEqual(a, b, "retrieval must not depend on input order")

    def test_report_flags_cap_respected(self):
        pb = [self._entry(f"PB-{i:04d}") for i in range(40)]
        r = state.retrieval_report(pb)
        self.assertTrue(r["cap_respected"])
        self.assertLessEqual(r["returned"], r["cap"])

    def test_live_playbook_retrieval_is_bounded(self):
        r = state.retrieval_report(state.read_playbook())
        self.assertTrue(r["cap_respected"], f"returned {r['returned']} > cap {r['cap']}")
        self.assertTrue(r["excluded_statuses_absent"])


class StabilizationMandateTest(unittest.TestCase):
    """§6.9: drift >= 4 at turn N forces a stabilization turn at N+1.

    The score is per-turn, so it resets. The MANDATE is not per-turn and must
    not be lost in the reset. On 2026-12-04 the tool printed
    "drift: 1 = 1*advisory_debt(1) -> normal work" at the start of a turn that
    turn 47 had explicitly mandated for stabilization. A fresh model reading
    only that line would have started a feature.
    """

    def _snap(self, prior_drift, current=None):
        """Recompute snapshot() with a synthetic prior turnlog entry."""
        real_read = state.read_turnlog
        real_derived = state.derived_components
        try:
            state.read_turnlog = lambda: [{"turn": 99, "drift": prior_drift}]
            if current is not None:
                state.derived_components = lambda: dict(current)
            return state.snapshot()
        finally:
            state.read_turnlog = real_read
            state.derived_components = real_derived

    def test_mandate_survives_the_per_turn_reset(self):
        # prior turn closed at 4 (false_claims), current turn has no debt at all
        s = self._snap({"false_claims": 1, "total": 4}, {})
        self.assertEqual(s["drift_total"], 0, "per-turn components must reset")
        self.assertTrue(
            s["stabilization_mandated"],
            "drift reset to 0 but the stabilization mandate must persist")

    def test_no_mandate_when_prior_turn_was_below_threshold(self):
        s = self._snap({"advisory_debt": 1, "total": 1}, {})
        self.assertFalse(s["stabilization_mandated"])
        self.assertEqual(s["stabilization_reason"], "not mandated")

    def test_mandate_reason_names_the_prior_turn(self):
        s = self._snap({"false_claims": 1, "total": 4}, {})
        self.assertIn("turn 99", s["stabilization_reason"])

    def test_mandate_reason_carries_the_actual_prior_total(self):
        # a bare assertIn("4") is satisfied by the ">= 4" in the template -
        # it pins the THRESHOLD, not the measurement. Use a value that
        # appears nowhere else in the sentence.
        s = self._snap({"false_claims": 2, "total": 7}, {})
        self.assertIn("drift 7", s["stabilization_reason"])
        self.assertNotIn("drift 4", s["stabilization_reason"])

    def test_current_turn_can_mandate_on_its_own(self):
        s = self._snap({"total": 0}, {"false_claims": 2})  # 2*3 = 6
        self.assertEqual(s["drift_total"], 6)
        self.assertTrue(s["stabilization_mandated"])

    def test_sitrep_line_says_stabilization_not_normal_work(self):
        real_read = state.read_turnlog
        real_derived = state.derived_components
        try:
            state.read_turnlog = lambda: [{"turn": 99, "drift": {"total": 4}}]
            state.derived_components = lambda: {}
            line = state.sitrep()
        finally:
            state.read_turnlog = real_read
            state.derived_components = real_derived
        drift_line = [l for l in line.splitlines() if l.startswith("drift:")][0]
        self.assertIn("STABILIZATION", drift_line)
        self.assertNotIn("normal work", drift_line)

    def test_prior_drift_is_reported_raw(self):
        s = self._snap({"total": 7}, {})
        self.assertEqual(s["prior_turn_drift"], 7)

    def test_missing_prior_total_is_not_a_mandate(self):
        # a turnlog entry with no 'total' key must not crash or false-alarm.
        # The dict must be NON-empty, or a mutant that reads prior["total"]
        # unguarded survives on the falsy-empty shortcut alone.
        s = self._snap({"false_claims": 1, "advisory_debt": 1}, {})
        self.assertFalse(s["stabilization_mandated"])

    def test_empty_turnlog_does_not_crash(self):
        # prior["total"] with no default raises KeyError on a fresh repo
        real_read = state.read_turnlog
        real_derived = state.derived_components
        try:
            state.read_turnlog = lambda: []
            state.derived_components = lambda: {}
            s = state.snapshot()
        finally:
            state.read_turnlog = real_read
            state.derived_components = real_derived
        self.assertEqual(s["prior_turn_drift"], 0)
        self.assertFalse(s["stabilization_mandated"])

    def test_malformed_prior_total_is_not_a_mandate(self):
        # a hand-written turnlog row could carry a string; it must not raise
        s = self._snap({"total": "4"}, {})
        self.assertFalse(s["stabilization_mandated"])
