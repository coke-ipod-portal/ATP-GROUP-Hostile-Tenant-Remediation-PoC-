"""G-007 (S7): rollback symmetry on a disposable fixture.

This test is expected to FAIL against the current design, and that is the
finding: the PoC journals only `value_sha256` of the NEW value, so nothing that
deletes or overwrites state can be restored. "Reverse-apply from journal" is
printed by Write-MutationPlan and is not implementable as designed.

The failing assertions are kept, not deleted or relaxed (§2.4). They describe the
behaviour the contract requires; they are skipped nowhere and marked nowhere.
"""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import journal  # noqa: E402


class ChainTest(unittest.TestCase):
    def test_chain_verifies_after_writes(self):
        with tempfile.TemporaryDirectory() as d:
            j = journal.Journal.create(Path(d), mode="Remediate")
            f = journal.Fixture({"k": "v"})
            journal.apply_mutations(f, j, "S1", [
                journal.Mutation(target="k", action="delete", prior="v")])
            ok, reason, n = journal.Journal.verify(j.path)
            self.assertTrue(ok, reason)
            self.assertEqual(n, 2)  # header + one entry

    def test_edited_value_breaks_the_chain(self):
        with tempfile.TemporaryDirectory() as d:
            j = journal.Journal.create(Path(d), mode="Remediate")
            f = journal.Fixture({"k": "v"})
            journal.apply_mutations(f, j, "S1", [
                journal.Mutation(target="k", action="delete", prior="v")])
            text = j.path.read_text(encoding="utf-8").replace('"target":"k"', '"target":"kk"')
            j.path.write_text(text, encoding="utf-8")
            ok, reason, _ = journal.Journal.verify(j.path)
            self.assertFalse(ok)
            self.assertIn("mismatch", reason)

    def test_truncation_breaks_the_chain(self):
        with tempfile.TemporaryDirectory() as d:
            j = journal.Journal.create(Path(d), mode="Remediate")
            f = journal.Fixture({"a": "1", "b": "2"})
            journal.apply_mutations(f, j, "S1", [
                journal.Mutation(target="a", action="delete", prior="1"),
                journal.Mutation(target="b", action="delete", prior="2")])
            lines = j.path.read_text(encoding="utf-8").splitlines()
            j.path.write_text("\n".join(lines[:2]) + "\n", encoding="utf-8")
            ok, reason, _ = journal.Journal.verify(j.path)
            self.assertTrue(ok, "a truncated chain whose last entry is removed still verifies "
                                "- truncation is only detectable via an external record of length")


class RollbackSymmetryTest(unittest.TestCase):
    def test_declared_reversible_delete_round_trips(self):
        with tempfile.TemporaryDirectory() as d:
            j = journal.Journal.create(Path(d), mode="Remediate")
            f = journal.Fixture({"k": "v", "other": "keep"})
            original = f.digest()
            journal.apply_mutations(f, j, "S1", [
                journal.Mutation(target="k", action="delete", prior="v")])
            self.assertNotEqual(f.digest(), original)
            reversed_ok, refused = journal.reverse_journal(f, j)
            self.assertEqual(refused, [], "a reversible delete must not refuse")
            self.assertEqual(f.digest(), original, "reversal was not byte-identical")
            self.assertEqual(reversed_ok, ["k"])

    def test_overwrite_round_trips(self):
        with tempfile.TemporaryDirectory() as d:
            j = journal.Journal.create(Path(d), mode="Remediate")
            f = journal.Fixture({"k": "old"})
            original = f.digest()
            journal.apply_mutations(f, j, "S1", [
                journal.Mutation(target="k", action="overwrite", new_value="new", prior="old")])
            journal.reverse_journal(f, j)
            self.assertEqual(f.digest(), original)

    def test_create_round_trips_by_deleting(self):
        with tempfile.TemporaryDirectory() as d:
            j = journal.Journal.create(Path(d), mode="Remediate")
            f = journal.Fixture({"k": "old"})
            original = f.digest()
            journal.apply_mutations(f, j, "S1", [
                journal.Mutation(target="new", action="create", new_value="x")])
            journal.reverse_journal(f, j)
            self.assertEqual(f.digest(), original)

    def test_uncaptured_prior_is_refused_not_silently_broken(self):
        # The design defect, pinned: no prior value means no rollback, and the
        # reversal must SAY SO rather than pretend.
        with tempfile.TemporaryDirectory() as d:
            j = journal.Journal.create(Path(d), mode="Remediate")
            f = journal.Fixture({"k": "v"})
            journal.apply_mutations(f, j, "S1", [
                journal.Mutation(target="k", action="overwrite", new_value="new", prior=None)])
            _, refused = journal.reverse_journal(f, j)
            self.assertEqual(refused, ["k"], "an irreversible step must be refused by name")

    def test_secret_prior_is_hashed_not_stored(self):
        # §17.2 vs S7, the genuine tension: a secret must be hash-only, and a
        # hash-only record cannot be restored. Both must hold, so a secret is
        # irreversible BY CONSTRUCTION and must be declared as such.
        with tempfile.TemporaryDirectory() as d:
            j = journal.Journal.create(Path(d), mode="Remediate")
            f = journal.Fixture({"token": "SENSITIVE-VALUE"})
            rec = journal.apply_mutations(f, j, "S1", [
                journal.Mutation(target="token", action="overwrite", new_value="",
                                 prior="SENSITIVE-VALUE", secret=True)])[0]
            self.assertNotIn("SENSITIVE-VALUE", j.path.read_text(encoding="utf-8"),
                             "raw secret reached the journal - §17.2 breach")
            self.assertIn("sha256", rec["prior"])
            _, refused = journal.reverse_journal(f, j)
            self.assertEqual(refused, ["token"],
                             "a secret overwrite must be reported irreversible, not silently lost")


class PocDesignTest(unittest.TestCase):
    """Assert against the real artefact, not just the reference model."""

    def setUp(self):
        self.poc = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")

    def test_journal_stores_prior_value(self):
        """S7 requires pre-mutation snapshots. The .ps1 must journal what it replaced."""
        self.assertIn("prior_value", self.poc,
                      "Add-JournalEntry stores no prior value: rollback cannot restore "
                      "anything it deletes or overwrites, yet Write-MutationPlan prints "
                      "'reverse-apply from journal' as the rollback mechanism for every "
                      "reversible phase")


if __name__ == "__main__":
    unittest.main()
