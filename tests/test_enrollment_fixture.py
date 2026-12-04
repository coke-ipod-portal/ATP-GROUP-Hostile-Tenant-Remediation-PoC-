"""Guards on the S1-A1 detector's declaration surface and its test vector.

These run on Linux and never touch a registry. They cannot prove the PowerShell
detector works on Windows - only a live run can. What they can prove is that the
fixture is internally coherent, that it carries the cases the detector has to get
right, and that nobody quietly re-introduces the retracted Type-14 claim.
"""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POC = ROOT / "Invoke-AdversarialTenantIR.ps1"
FIXTURE = ROOT / "tests" / "fixtures" / "enrollment-inventory.synthetic.json"


class FixtureShapeTest(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.records = self.doc["Records"]

    def test_fixture_is_flagged_synthetic(self):
        notes = self.doc["_fixture_notes"]
        self.assertIs(notes["SYNTHETIC"], True)
        self.assertEqual(notes["EVIDENCE_CLASS"], "L0 - synthetic test vector. Never cite as a measurement.")

    def test_every_guid_is_obviously_fake(self):
        # A fixture that contains a plausible real enrollment id invites citation.
        for r in self.records:
            self.assertRegex(r["EnrollmentId"], r"^aaaa0{4}-", "fixture GUID must be obviously synthetic")

    def test_required_fields_present_on_every_record(self):
        required = {
            "EnrollmentId", "EnrollmentTypeRaw", "EnrollmentTypeLabel", "TypeConfidence",
            "EnrollmentStateRaw", "ProviderID", "DiscoveryHost", "UpnSha256",
            "UpnLength", "UpnDomain", "ValueCount", "SiblingScopes",
            "EnterpriseMgmtTask", "StaleCandidate", "StaleReasons",
        }
        for r in self.records:
            self.assertEqual(required - set(r), set(), f"record {r.get('EnrollmentId')} missing fields")

    def test_type_14_is_unverified_never_interpreted(self):
        rec = next(r for r in self.records if r["EnrollmentTypeRaw"] == 14)
        self.assertEqual(rec["TypeConfidence"], "UNVERIFIED")
        self.assertIn("UNRESOLVED", rec["EnrollmentTypeLabel"])
        # The retraction must survive in the label itself, not only in a comment.
        self.assertIn("azureAdJoinUsingAzureVmExtension", rec["EnrollmentTypeLabel"])
        self.assertIn("Graph 7", rec["EnrollmentTypeLabel"])

    def test_unknown_and_hex_values_are_carried(self):
        raw = [r["EnrollmentTypeRaw"] for r in self.records]
        self.assertIn(77, raw, "an out-of-table value must be represented")
        hexrec = next(r for r in self.records if r["EnrollmentTypeRaw"] == "0x1a")
        self.assertEqual(hexrec["TypeConfidence"], "OBSERVED", "hex form of a known value should still resolve")
        self.assertEqual(hexrec["EnrollmentTypeLabel"],
                         next(r["EnrollmentTypeLabel"] for r in self.records if r["EnrollmentTypeRaw"] == 26),
                         "0x1a and 26 must label identically")

    def test_absent_values_do_not_crash_the_shape(self):
        absent = [r for r in self.records if r["EnrollmentTypeRaw"] is None]
        self.assertTrue(absent, "a record with no EnrollmentType must be represented")
        for r in absent:
            self.assertEqual(r["TypeConfidence"], "MEASURED")

    def test_stale_candidate_carries_its_reasons(self):
        for r in self.records:
            if r["StaleCandidate"]:
                self.assertGreaterEqual(len(r["StaleReasons"]), 2,
                                        "a stale hypothesis needs >=2 stated reasons, not a verdict")

    def test_no_plaintext_upn_anywhere(self):
        blob = FIXTURE.read_text(encoding="utf-8")
        self.assertNotRegex(blob, r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.(com|org|net|onmicrosoft)",
                            "fixtures must not carry a real-looking UPN")


class DetectorSourceTest(unittest.TestCase):
    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")

    def test_s1_is_declared_implemented(self):
        self.assertRegex(self.src, r"Id = 'S1';[^\n]*Implemented = \$true")

    def test_s1_branch_contains_no_mutation_verb(self):
        # The audit-only promise must be structural, not a comment.
        start = self.src.index("'S1' {")
        end = self.src.index("'S7' {")
        branch = self.src[start:end]
        for forbidden in ("Remove-Item", "Set-ItemProperty", "New-Item", "reg export",
                          "Remove-ItemProperty", "Clear-Item", "Invoke-WebRequest", "Invoke-RestMethod"):
            self.assertNotIn(forbidden, branch, f"S1 audit branch must not contain {forbidden}")

    def test_retracted_claim_is_not_reintroduced(self):
        # 'Type 14 = account-add' was retracted (RESEARCH R-0003). It may only
        # appear inside an explicit retraction statement.
        for line in self.src.splitlines():
            if re.search(r"14", line) and re.search(r"account.?add", line, re.I):
                self.assertTrue(
                    re.search(r"NOT|retract|do not|unresolved", line, re.I),
                    f"bare Type-14/account-add claim reappeared: {line.strip()[:100]}",
                )

    def test_constants_carry_src_tags(self):
        # Every entry in the observed-type table needs provenance (contract §4.4).
        table = self.src[self.src.index("$script:EnrollmentTypeObserved"):]
        table = table[:table.index("}")]
        for line in table.splitlines():
            if re.match(r"\s*\d+\s*=", line):
                self.assertIn("# SRC:", line, f"unsourced constant: {line.strip()}")


class ReturnShapeTest(unittest.TestCase):
    """The detector's objects must carry the fields its own caller reads.

    Static review 2026-12-04: Read-EnrollmentFixture returned Ok/Reason/Records
    while the S1 branch read $src.RootPresent and $src.Note. Under
    Set-StrictMode -Version Latest that is a TERMINATING error, so every use of
    -EnrollmentFixturePath threw right after a successful parse. The tests did
    not catch it because they inspect the fixture FILE, which carried both
    fields correctly. The file was right; the object was wrong.
    """

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")

    def _returns(self, fn_name):
        body = self.src[self.src.index("function " + fn_name):]
        body = body[:body.index("\nfunction ", 10)]
        # Reuse the validator's brace-aware extractor. A `[^}]*` regex truncates
        # on a multi-line literal and on any string containing '}', which
        # reported a missing field that was present (2026-12-04).
        import sys
        sys.path.insert(0, str(ROOT / "tools"))
        from validate import _ps_object_literals
        return [set(re.findall(r"(?:^|;|\n)\s*([A-Za-z_][A-Za-z0-9_]*)\s*=[^=]", lit))
                for lit in _ps_object_literals(body)]

    def test_fixture_reader_returns_the_shape_the_caller_reads(self):
        shapes = self._returns("Read-EnrollmentFixture")
        self.assertTrue(shapes, "Read-EnrollmentFixture must return pscustomobjects")
        for key in ("Ok", "Reason", "RootPresent", "Note", "Records"):
            for i, s in enumerate(shapes):
                self.assertIn(key, s, f"Read-EnrollmentFixture return #{i} omits {key}")

    def test_inventory_returns_the_shape_the_caller_reads(self):
        for key in ("RootPresent", "Root", "Records", "Note"):
            for i, s in enumerate(self._returns("Get-EnrollmentInventory")):
                self.assertIn(key, s, f"Get-EnrollmentInventory return #{i} omits {key}")

    def test_s1_does_not_report_not_run_then_ok_for_one_phase(self):
        # A missing registry root must END the branch. Falling through printed
        # NOT RUN and then OK for the same phase, because the unconditional OK
        # does not know the inventory failed.
        branch = self.src[self.src.index("'S1' {"):self.src.index("'S5' {")]
        i = branch.index("-not $src.RootPresent")
        window = branch[i:i + 1400]
        self.assertIn("\n                    return", window,
                      "the absent-root path must return, or S1 reports NOT RUN and OK together")


if __name__ == "__main__":
    unittest.main()

class CoverageMatrixTest(unittest.TestCase):
    """The S1 coverage matrix must stay truthful as the surface changes.

    It is the §8 S1 EXIT artifact, so it is also the most tempting place to let
    a gap quietly disappear: deleting a row is easier than implementing it.
    """

    def setUp(self):
        self.data = json.loads((ROOT / "docs" / "s1-coverage.json").read_text(encoding="utf-8"))
        self.rows = self.data["rows"]

    def test_matrix_is_not_empty(self):
        self.assertGreaterEqual(len(self.rows), 10, "a coverage matrix with a handful of rows is theatre")

    def test_contract_exit_artifacts_are_all_represented(self):
        # §8 S1 names these explicitly; a row cannot be dropped by editing the file.
        blob = json.dumps(self.rows).lower()
        for needle in ("mmpc", "intunemanagementextension", "workplacejoin",
                       "dsregcmd", "pushlaunch", "dmmap", "ngc"):
            self.assertIn(needle, blob, f"{needle} vanished from the S1 coverage matrix")

    def test_generated_markdown_matches_the_data(self):
        import sys
        sys.path.insert(0, str(ROOT / "tools"))
        import s1_coverage
        gen = (ROOT / "docs" / "S1-COVERAGE.md").read_text(encoding="utf-8")
        self.assertEqual(gen, s1_coverage.render(self.data),
                         "S1-COVERAGE.md is stale - run tools/s1_coverage.py")

    def test_no_row_claims_evidence_without_attestation(self):
        rec = json.loads((ROOT / "validation" / "records.json").read_text(encoding="utf-8"))
        if rec.get("lab_attestation") is None:
            for r in self.rows:
                self.assertEqual(r["evidence"], "L0",
                                 f"{r['id']} claims {r['evidence']} with no lab attestation")
