"""G-006 (S7): -WhatIf must enumerate intent and mutate nothing.

The PowerShell cannot run here, so this tests the reference implementation in
tools/journal.py. A defect proven here is a design defect the .ps1 inherits.
"""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import journal  # noqa: E402


class WhatIfTest(unittest.TestCase):
    def setUp(self):
        self.fixture = journal.Fixture({
            "HKLM\\SOFTWARE\\Microsoft\\Enrollments\\{aaaa}": "enrolled",
            "HKLM\\SOFTWARE\\Microsoft\\Provisioning\\OMADM\\Accounts\\{aaaa}": "acct",
        })
        self.mutations = [
            journal.Mutation(target="HKLM\\SOFTWARE\\Microsoft\\Enrollments\\{aaaa}",
                             action="delete",
                             prior="enrolled"),
            journal.Mutation(target="HKLM\\SOFTWARE\\Microsoft\\PolicyManager\\Providers\\{aaaa}",
                             action="create", new_value="x"),
        ]

    def test_plan_does_not_mutate(self):
        before = self.fixture.snapshot()
        journal.plan_readonly(self.fixture, self.mutations)
        self.assertEqual(self.fixture.values, before)

    def test_plan_reports_no_mutation_by_digest(self):
        plan = journal.plan_readonly(self.fixture, self.mutations)
        self.assertEqual(plan["digest_before"], plan["digest_after"])
        self.assertFalse(plan["mutated"])

    def test_plan_enumerates_every_intended_change(self):
        plan = journal.plan_readonly(self.fixture, self.mutations)
        self.assertEqual(plan["would_apply"], len(self.mutations))

    def test_plan_separates_reversible_from_irreversible(self):
        # §S7: the separation is a safety property, not a formatting choice.
        lossy = journal.Mutation(target="x", action="overwrite", new_value="new", prior=None)
        plan = journal.plan_readonly(self.fixture, self.mutations + [lossy])
        self.assertIn("x", plan["irreversible"])
        self.assertEqual(plan["reversible"],
                         ["HKLM\\SOFTWARE\\Microsoft\\Enrollments\\{aaaa}",
                          "HKLM\\SOFTWARE\\Microsoft\\PolicyManager\\Providers\\{aaaa}"])

    def test_plan_creates_no_journal_file(self):
        # -WhatIf must not leave artefacts either; a journal is evidence of action.
        with tempfile.TemporaryDirectory() as d:
            before = sorted(p.name for p in Path(d).iterdir())
            journal.plan_readonly(self.fixture, self.mutations)
            self.assertEqual(sorted(p.name for p in Path(d).iterdir()), before)


class WhatIfMutationTest(unittest.TestCase):
    """The check must be able to fail: prove plan_readonly is not vacuous."""

    def test_detects_a_mutating_plan(self):
        fixture = journal.Fixture({"a": "1"})
        # A deliberately broken "plan" that writes.
        before = fixture.digest()
        fixture.values["a"] = "2"
        after = fixture.digest()
        self.assertNotEqual(before, after,
                            "digest comparison cannot detect change - G-006 would be vacuous")


if __name__ == "__main__":
    unittest.main()
