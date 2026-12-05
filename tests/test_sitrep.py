"""Guards on tools/sitrep.py and the Linux CI workflow (L6-03 / G-118).

§13.0: every SITREP field is machine-derived or UNKNOWN. These tests prove
derivation (pure parsers on synthetic input) and that the CI workflow runs
state + validator + tests with a zero-step guard (§8 S8).
"""
import json
import subprocess
import sys
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import sitrep  # noqa: E402
import state  # noqa: E402


class SitrepDerivationTest(unittest.TestCase):
    def test_sitrep_has_six_lines_with_required_prefixes(self):
        out = "\n".join(sitrep.lines(sitrep.snapshot()))
        ls = out.splitlines()
        self.assertEqual(len(ls), 6)
        for prefix in ("mode:", "cursor:", "memory:", "research:", "plan:", "unverified:"):
            self.assertTrue(any(l.startswith(prefix) for l in ls), prefix)

    def test_branch_and_head_match_git(self):
        s = sitrep.snapshot()
        self.assertEqual(s["branch"], state.snapshot()["branch"])
        self.assertEqual(s["head"], state.snapshot()["head"])
        self.assertNotEqual(s["branch"], "UNKNOWN")
        self.assertNotEqual(s["head"], "UNKNOWN")

    def test_contract_match_is_derived(self):
        s = sitrep.snapshot()
        self.assertEqual(s["contract_match"], state.contract_match())
        self.assertEqual(s["contract_version"], "3.0.0")

    def test_memory_and_guards_match_state_snapshot(self):
        s, snap = sitrep.snapshot(), state.snapshot()
        self.assertEqual(s["playbook_active"], snap["playbook_active"])
        self.assertEqual(s["playbook_high"], snap["playbook_high"])
        self.assertEqual(s["guards_total"], snap["guards_total"])
        self.assertEqual(s["drift"], snap["drift_total"])

    def test_cursor_parsed_from_maintenance(self):
        text = (ROOT / "MAINTENANCE.md").read_text(encoding="utf-8")
        self.assertEqual(sitrep.parse_cursor(text), sitrep.snapshot()["cursor"])
        self.assertEqual(sitrep.parse_cursor("cursor: **S2 / Lap 9**"), "S2 / Lap 9")
        self.assertEqual(sitrep.parse_cursor("no cursor here"), "UNKNOWN")

    def test_unknown_for_turn_local_fields_by_default(self):
        s = sitrep.snapshot()
        for k in ("watchlist", "searches_left", "budget", "plan", "unverified"):
            self.assertEqual(s[k], "UNKNOWN", k)
        s2 = sitrep.snapshot(watchlist="firmware/UEFI", plan="L6-03")
        self.assertEqual(s2["watchlist"], "firmware/UEFI")
        self.assertEqual(s2["plan"], "L6-03")


class SitrepJsonTest(unittest.TestCase):
    def test_json_mode_parses_and_has_derived_keys(self):
        r = subprocess.run([sys.executable, "tools/sitrep.py", "--json"],
                           cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0)
        d = json.loads(r.stdout)
        for k in ("mode", "repo", "branch", "head", "cursor", "drift",
                  "research_expiring", "advisory_debt"):
            self.assertIn(k, d)

    def test_expiring_count_matches_research_file(self):
        claims = state.read_research()
        expected = sitrep.count_expiring(claims, date.today(), 14)
        self.assertEqual(sitrep.snapshot()["research_expiring"], expected)
        self.assertEqual(sitrep.count_expiring(
            [{"status": "VALID", "expires_on": "2026-12-10"}], date(2026, 12, 5), 14), 1)
        self.assertEqual(sitrep.count_expiring(
            [{"status": "EXPIRED", "expires_on": "2026-12-10"}], date(2026, 12, 5), 14), 0)


class CiWorkflowTest(unittest.TestCase):
    def _wf(self) -> str:
        p = ROOT / ".github" / "workflows" / "validate.yml"
        self.assertTrue(p.is_file(), "Linux CI workflow missing")
        return p.read_text(encoding="utf-8")

    def test_workflow_exists_and_is_lf_utf8(self):
        p = ROOT / ".github" / "workflows" / "validate.yml"
        raw = p.read_bytes()
        raw.decode("utf-8")
        self.assertNotIn(b"\r", raw)
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))

    def test_workflow_runs_state_validate_and_unittest(self):
        wf = self._wf()
        self.assertIn("ubuntu-latest", wf)
        self.assertIn("tools/state.py", wf)
        self.assertIn("tools/validate.py", wf)
        self.assertIn("unittest discover", wf)

    def test_workflow_has_zero_step_guard(self):
        wf = self._wf()
        self.assertIn("Zero-step guard", wf)
        self.assertIn("steps.state.outcome", wf)
        self.assertIn("steps.validator.outcome", wf)
        self.assertIn("VERDICT: GREEN", wf)
        self.assertIn("set -euo pipefail", wf)

    def test_workflow_has_no_secret_shaped_strings(self):
        import re
        wf = self._wf()
        self.assertIsNone(re.search(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.", wf))
        self.assertIsNone(re.search(r"gh[pousr]_[A-Za-z0-9]{36,}", wf))


class ResearchRCycleLap6Test(unittest.TestCase):
    def test_r0076_present_valid_l2(self):
        rows = [
            json.loads(line)
            for line in (ROOT / "agent" / "RESEARCH.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        by_id = {r["id"]: r for r in rows}
        self.assertIn("R-0076", by_id)
        r76 = by_id["R-0076"]
        self.assertEqual(r76["status"], "VALID")
        self.assertEqual(r76["confidence"], "L2")
        self.assertGreaterEqual(len(r76["sources"]), 2)

    def test_2027_01_03_cohort_rotated(self):
        cohort = {"R-0043", "R-0047", "R-0048", "R-0060", "R-0061", "R-0067", "R-0071", "R-0075"}
        rows = [
            json.loads(line)
            for line in (ROOT / "agent" / "RESEARCH.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        for r in rows:
            if r["id"] in cohort:
                self.assertEqual(r["expires_on"], "2027-01-04", r["id"])


class RunbookLabParityTest(unittest.TestCase):
    def test_runbook_lab_covers_t0_through_t11(self):
        rb = (ROOT / "docs" / "RUNBOOK-LAB.md").read_text(encoding="utf-8")
        for step in [f"### T{i} " for i in range(12)]:
            self.assertIn(step, rb, f"Missing {step} in docs/RUNBOOK-LAB.md")

    def test_runbook_lab_documents_whatif_and_rollback(self):
        rb = (ROOT / "docs" / "RUNBOOK-LAB.md").read_text(encoding="utf-8")
        self.assertIn("-WhatIf", rb)
        self.assertIn("-Mode Audit", rb)
        self.assertIn("Get-DnsClientNrptPolicy -Effective", rb)


class CompanionActionsParityTest(unittest.TestCase):
    def test_companion_actions_covers_all_nine_rows(self):
        ca = (ROOT / "docs" / "COMPANION-ACTIONS.md").read_text(encoding="utf-8")
        for i in range(1, 10):
            self.assertIn(f"| {i} |", ca, f"Missing row {i} in docs/COMPANION-ACTIONS.md")

    def test_companion_actions_preserves_ordering_invariants(self):
        ca = (ROOT / "docs" / "COMPANION-ACTIONS.md").read_text(encoding="utf-8")
        self.assertIn("Delete rogue device objects", ca)
        self.assertIn("Unlock DFCI", ca)
        self.assertIn("BitLocker escrow verification", ca)


class ConvergenceCalibrationTest(unittest.TestCase):
    def test_pb0144_calibration_sitrep_reports_unknown_for_turn_local_fields(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "sitrep.py"), "--json"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        self.assertEqual(data["watchlist"], "UNKNOWN")
        self.assertEqual(data["searches_left"], "UNKNOWN")
        self.assertEqual(data["budget"], "UNKNOWN")

    def test_pre_lab_convergence_invariants_hold(self):
        state_proc = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "state.py"), "json"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        snap = json.loads(state_proc.stdout)
        self.assertEqual(snap["drift_total"], 0)
        self.assertEqual(snap["guards_failing"], 0)
        self.assertEqual(snap["guards_planned"], 0)


if __name__ == "__main__":
    unittest.main()
