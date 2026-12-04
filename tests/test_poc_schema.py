"""G-007 (S7): the reversal body must agree with the journal the PoC really writes.

The previous turn's tests proved tools/journal.py is self-consistent. That is
worthless on its own: the reference model used `prior` / `reversible` and
key-sorted JSON, while the PoC writes `prior_value` / `prior_value_restorable`
and hashes [ordered] insertion order. Nothing could read a PoC journal.

These tests pin the interop in both directions, and V-099 pins the field list
against the PowerShell source so the two cannot drift apart silently.
"""
import json
import sys
import tempfile
import unittest
from collections import OrderedDict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import journal  # noqa: E402

POC = ROOT / "Invoke-AdversarialTenantIR.ps1"


def synthetic_journal(entries):
    """Build a byte-exact PoC-format journal: insertion order, chained hashes."""
    header = OrderedDict([
        ("tool", "Invoke-AdversarialTenantIR"), ("tool_version", "0.1.0-skeleton"),
        ("contract", "3.0.0"), ("mode", "Remediate"), ("tenant_id", "t"), ("machine", "m"),
        ("started_utc", "2026-12-04T10:00:00Z"), ("seq", 0),
        ("prev_hash", journal.ZERO_HASH), ("schema", 1),
    ])
    header["this_hash"] = journal.sha256_text(journal.canonical_ps(header))
    lines, prev = [header], header["this_hash"]
    for i, e in enumerate(entries, 1):
        rec = OrderedDict([
            ("seq", i), ("utc", "2026-12-04T10:00:01Z"), ("phase", "S1"),
            ("action", e["action"]), ("target", e["target"]),
            ("irreversible", e.get("irreversible", False)),
            ("value_sha256", None), ("value_length", None),
            ("prior_value", e.get("prior_value")),
            ("prior_value_kind", e.get("kind", "raw")),
            ("prior_value_restorable", e.get("restorable", True)),
            ("sig_status", None), ("error_code", None), ("note", ""),
            ("prev_hash", prev), ("this_hash", ""),
        ])
        body = OrderedDict((k, v) for k, v in rec.items() if k != "this_hash")
        rec["this_hash"] = journal.sha256_text(journal.canonical_ps(body))
        prev = rec["this_hash"]
        lines.append(rec)
    return lines


class PocSchemaTest(unittest.TestCase):
    def test_field_list_matches_the_powershell_source(self):
        """V-099's twin: the transcribed tuple must match what the PoC builds."""
        text = POC.read_text(encoding="utf-8")
        block = text.split("$rec = [ordered]@{", 1)[1].split("}", 1)[0]
        in_source = []
        for line in block.splitlines():
            name = line.strip().split("=")[0].strip()
            if name and name.replace("_", "").isalnum():
                in_source.append(name)
        self.assertEqual(tuple(in_source), journal.POC_ENTRY_FIELDS,
                         "journal field list drifted from Add-JournalEntry")

    def test_reads_and_verifies_a_poc_style_journal(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "journal-x.jsonl"
            path.write_text("".join(json.dumps(r) + "\n" for r in synthetic_journal(
                [{"target": "k", "action": "delete", "prior_value": "v"}])), encoding="utf-8")
            records, ok, reason = journal.load_poc_journal(path)
            self.assertTrue(ok, reason)
            self.assertEqual(len(records), 2)

    def test_sorted_key_canonicalisation_rejects_a_real_journal(self):
        """Regression guard: the bug this turn fixed must stay fixed."""
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "journal-x.jsonl"
            path.write_text("".join(json.dumps(r) + "\n" for r in synthetic_journal(
                [{"target": "k", "action": "delete", "prior_value": "v"}])), encoding="utf-8")
            rec = json.loads(path.read_text().splitlines()[1], object_pairs_hook=OrderedDict)
            body = OrderedDict((k, v) for k, v in rec.items() if k != "this_hash")
            # insertion-order canonicalisation reproduces the hash...
            self.assertEqual(journal.sha256_text(journal.canonical_ps(body)), rec["this_hash"])
            # ...sorted-key canonicalisation does NOT. If this ever passes, the
            # real journal would verify twice and the distinction is gone.
            self.assertNotEqual(journal.sha256_text(journal.canonical(body)), rec["this_hash"])

    def test_edited_poc_journal_fails_verification(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "journal-x.jsonl"
            lines = synthetic_journal([{"target": "k", "action": "delete", "prior_value": "v"}])
            lines[1]["target"] = "tampered"
            path.write_text("".join(json.dumps(r) + "\n" for r in lines), encoding="utf-8")
            _, ok, reason = journal.load_poc_journal(path)
            self.assertFalse(ok)
            self.assertIn("mismatch", reason)


class ReversalPlanTest(unittest.TestCase):
    def rec(self, seq, target, action, restorable, kind="raw", irreversible=False):
        return OrderedDict([("seq", seq), ("action", action), ("target", target),
                            ("prior_value_restorable", restorable),
                            ("prior_value_kind", kind), ("irreversible", irreversible)])

    def test_plan_is_newest_first(self):
        plan = journal.plan_reversal([{"seq": 0}] + [
            self.rec(1, "a", "delete", True), self.rec(2, "b", "delete", True)])
        self.assertEqual([r["target"] for r in plan["reversible"]], ["b", "a"],
                         "reversal must be in strict reverse sequence")

    def test_secret_is_refused_by_name(self):
        plan = journal.plan_reversal([{"seq": 0}] + [
            self.rec(1, "token", "overwrite", False, kind="sha256-only")])
        self.assertEqual(plan["reversible"], [])
        self.assertEqual(plan["refused"][0]["target"], "token")
        self.assertIn("hash", plan["refused"][0]["why"])

    def test_irreversible_is_refused_by_name(self):
        plan = journal.plan_reversal([{"seq": 0}] + [
            self.rec(1, "UEFI\\DeviceLinkId", "delete", True, irreversible=True)])
        self.assertEqual([r["target"] for r in plan["refused"]], ["UEFI\\DeviceLinkId"])

    def test_non_mutation_is_skipped_not_refused(self):
        plan = journal.plan_reversal([{"seq": 0}] + [
            self.rec(1, "n/a", "phase-skipped", False, kind="none")])
        self.assertEqual(plan["refused"], [])
        self.assertEqual(plan["unsupported"][0]["target"], "n/a")

    def test_restorable_delete_is_planned(self):
        plan = journal.plan_reversal([{"seq": 0}] + [
            self.rec(1, "hk", "delete", True)])
        self.assertEqual(plan["reversible"][0]["prior_value"], None)  # value carried from record
        self.assertEqual(plan["reversible"][0]["action"], "delete")


class ReversalBodyExistsTest(unittest.TestCase):
    """Assertions against the real artefact, not the model (PB-0025)."""

    def setUp(self):
        self.text = POC.read_text(encoding="utf-8")

    def test_reversal_function_exists(self):
        self.assertIn("function Invoke-JournalReverse", self.text)

    def test_reversal_refuses_unverified_chain(self):
        body = self.text.split("function Invoke-JournalReverse", 1)[1].split("\nfunction ", 1)[0]
        self.assertIn("if (-not $ChainValid)", body,
                      "rollback must fail closed on a broken chain")

    def test_reversal_checks_irreversible_before_restoring(self):
        body = self.text.split("function Invoke-JournalReverse", 1)[1].split("\nfunction ", 1)[0]
        self.assertIn("$e.irreversible -eq $true", body)
        self.assertIn("prior_value_restorable", body)

    def test_rollback_mode_emits_a_plan_not_a_promise(self):
        self.assertIn("Write-ReversalPlan", self.text)
        self.assertNotIn("rollback/resume execution bodies do not exist yet", self.text,
                         "stale NOT IMPLEMENTED text must not survive the reversal body")

    def test_two_blocks_are_printed_separately(self):
        self.assertIn("ROLLBACK: REVERSIBLE", self.text)
        self.assertIn("NOT REVERSIBLE", self.text)


if __name__ == "__main__":
    unittest.main()
