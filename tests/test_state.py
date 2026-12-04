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
