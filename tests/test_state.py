"""Guards on the derived-state tool. Tools that produce the numbers that gate
work need their own tests, or the gate is decorative."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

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
