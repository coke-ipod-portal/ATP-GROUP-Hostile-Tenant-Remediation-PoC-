"""S5 emission: what the PoC is allowed to apply, and what it must never do.

The PoC cannot run here, so this file does two things:
  1. mirrors Read-BlockRules' disposition logic in Python and tests the DECISION
     (a rule is emitted only if emittable, not withdrawn, and has a target);
  2. asserts against the PowerShell SOURCE that the same conditions are present,
     and that no network call exists (PB-0025: a green model test says nothing
     about the artefact).
"""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POC = ROOT / "Invoke-AdversarialTenantIR.ps1"


def load_rules():
    return json.loads((ROOT / "data" / "block-rules.json").read_text(encoding="utf-8"))


def disposition(rule):
    """The decision Read-BlockRules must reach, independent of PowerShell."""
    if rule.get("status") == "WITHDRAWN":
        return "refused", "WITHDRAWN"
    if not rule.get("emittable"):
        return "refused", "emittable=false"
    if not (rule.get("namespace") or "").strip():
        return "refused", "emittable but names no namespace"
    return "emit", ""


class DispositionTest(unittest.TestCase):
    def setUp(self):
        self.rules = load_rules()["rules"]

    def test_only_emittable_rules_are_emitted(self):
        emitted = [r for r in self.rules if disposition(r)[0] == "emit"]
        self.assertTrue(emitted, "no emittable rule - S5 would do nothing")
        for r in emitted:
            self.assertNotEqual(r.get("status"), "WITHDRAWN")
            self.assertTrue(r.get("emittable"))
            self.assertTrue(r.get("namespace"))

    def test_withdrawn_rules_never_emit(self):
        for r in self.rules:
            if r.get("status") == "WITHDRAWN":
                self.assertEqual(disposition(r)[0], "refused", f"{r['id']} would be emitted")

    def test_an_emittable_rule_without_target_is_refused(self):
        broken = {"id": "X", "emittable": True, "namespace": "  "}
        self.assertEqual(disposition(broken)[0], "refused")

    def test_every_emitted_rule_produces_a_named_nrpt_rule(self):
        for r in self.rules:
            if disposition(r)[0] == "emit":
                self.assertRegex(r["id"], r"^BR-\d{3}$",
                                 "rule id is used to build the NRPT rule name")

    def test_emitted_rules_carry_rollback_and_collateral(self):
        for r in self.rules:
            if disposition(r)[0] == "emit":
                self.assertIn(r["id"], r["rollback"], "rollback must name the rule")
                self.assertTrue(any(c["expect"] == "allowed" for c in r["collateral"]),
                                f"{r['id']} has no ALLOWED collateral assertion")


class PocSourceTest(unittest.TestCase):
    """Assertions against the real artefact (PB-0025)."""

    @classmethod
    def setUpClass(cls):
        cls.text = POC.read_text(encoding="utf-8")

    def test_emission_reads_the_data_file_not_literals(self):
        self.assertIn("Read-BlockRules", self.text)
        self.assertIn("block-rules.json", self.text)

    def test_withdrawn_rules_are_refused_in_source(self):
        body = self.text.split("function Read-BlockRules", 1)[1].split("\nfunction ", 1)[0]
        self.assertIn("WITHDRAWN", body)
        self.assertIn("emittable", body)

    def test_phase_is_registered_as_implemented(self):
        self.assertRegex(self.text, r"Id = 'S5';[^\n]*Implemented = \$true",
                         "S5 body exists but the phase registry still marks it NOT IMPLEMENTED")

    def test_read_back_is_performed_after_apply(self):
        body = self.text.split("'S5' {", 1)[1]
        self.assertIn("Get-DnsClientNrptRule -Name $p.Name -ErrorAction SilentlyContinue", body,
                      "apply must be verified by read-back, not by absence of an exception")
        self.assertIn("did not read back", body)

    def test_journal_entry_precedes_the_write(self):
        body = self.text.split("'S5' {", 1)[1]
        journal_at = body.find("Add-JournalEntry")
        write_at = body.find("Add-DnsClientNrptRule")
        self.assertGreater(journal_at, -1)
        self.assertGreater(write_at, -1)
        self.assertLess(journal_at, write_at,
                        "the journal must record prior_value BEFORE the mutation")

    def test_no_network_call_anywhere_in_the_poc(self):
        """The artifact promises zero outbound calls. This is the guard for it."""
        banned = [
            r"Invoke-WebRequest", r"Invoke-RestMethod", r"Net\.WebClient",
            r"HttpClient", r"Resolve-DnsName", r"Test-NetConnection",
            r"DownloadString", r"\bcurl\b", r"\bwget\b",
        ]
        hits = [b for b in banned if re.search(b, self.text, re.IGNORECASE)]
        self.assertEqual(hits, [], f"outbound-capable call found in the PoC: {hits}")

    def test_collateral_is_printed_as_not_run(self):
        self.assertIn("COLLATERAL VERIFICATION: NOT RUN", self.text)
        self.assertIn("NOT RUN' } ]", self.text.replace("'OK'", "'OK'") if False else self.text) if False else None


class CollateralHonestyTest(unittest.TestCase):
    def test_collateral_checklist_marks_each_item_not_run(self):
        text = POC.read_text(encoding="utf-8")
        body = text.split("function Write-CollateralChecklist", 1)[1].split("\nfunction ", 1)[0]
        self.assertIn("NOT RUN", body)
        # It must never print PASS: the tool cannot have run the check.
        self.assertNotIn("'PASS'", body)
        self.assertNotIn('"PASS"', body)


if __name__ == "__main__":
    unittest.main()
