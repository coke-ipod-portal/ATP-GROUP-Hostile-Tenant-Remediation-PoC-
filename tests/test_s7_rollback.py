"""§8 S7 EXIT — installation binding, multi-store rollback symmetry, and fail-closed Rollback/Resume gates.

Covers all four §8 S7 EXIT clauses on Linux (L1 reference model + structural PoC assertions):
  1. Hash chain verified before any rollback action (fail-closed on tampered chain).
  2. Installation binding rejects foreign journals (machine, tool, build version, tenant_id).
  3. Byte-identical multi-store rollback symmetry (registry, file, NRPT, watch task) including
     strict newest-first reversal for repeated writes to the same target.
  4. Irreversible operations (UEFI/DFCI/TPM/BitLocker/secret-hash-only) labelled separately in
     -WhatIf and refused by name during reversal rather than silently dropped.
"""
from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import journal  # noqa: E402

POC_PATH = ROOT / "Invoke-AdversarialTenantIR.ps1"


def _extract_ps_function(src: str, name: str) -> str:
    m = re.search(rf"(?m)^function\s+{re.escape(name)}\s*\{{", src)
    assert m is not None, f"function {name} not found in PoC"
    start = m.start()
    depth = 0
    in_sq = False
    in_dq = False
    i = m.end() - 1
    while i < len(src):
        ch = src[i]
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq and (i == 0 or src[i - 1] != "`"):
            in_dq = not in_dq
        elif not in_sq and not in_dq:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return src[start : i + 1]
        i += 1
    raise AssertionError(f"unclosed braces in function {name}")


class S7InstallationBindingTest(unittest.TestCase):
    """Foreign-installation journals must be refused fail-closed with zero mutation."""

    TENANT_A = "11111111-2222-3333-4444-555555555555"
    TENANT_B = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

    def _make_journal_and_fixture(self, d: Path, machine: str = "HOST-A", tenant: str | None = None):
        j = journal.Journal.create(d, mode="Remediate", tenant_id=tenant, machine=machine)
        f = journal.Fixture({
            "HKLM\\SOFTWARE\\Microsoft\\Enrollments\\{guid-1}": "active",
            "NRPT:\\enterpriseregistration.windows.net": "unset",
        })
        original = f.digest()
        journal.apply_mutations(f, j, "S1", [
            journal.Mutation(target="HKLM\\SOFTWARE\\Microsoft\\Enrollments\\{guid-1}", action="delete", prior="active"),
            journal.Mutation(target="NRPT:\\enterpriseregistration.windows.net", action="overwrite", new_value="0.0.0.0", prior="unset"),
        ])
        return j, f, original

    def test_matching_installation_binding_reverses_byte_identically(self):
        with tempfile.TemporaryDirectory() as td:
            j, f, original = self._make_journal_and_fixture(Path(td), machine="HOST-A", tenant=self.TENANT_A)
            ok, reason, rev, ref = journal.reverse_journal_bound(
                f, j, expected_machine="host-a", expected_tenant_id=self.TENANT_A.upper()
            )
            self.assertTrue(ok, reason)
            self.assertEqual(ref, [])
            self.assertEqual(len(rev), 2)
            self.assertEqual(f.digest(), original)

    def test_foreign_machine_journal_is_refused_with_zero_mutation(self):
        with tempfile.TemporaryDirectory() as td:
            j, f, _ = self._make_journal_and_fixture(Path(td), machine="HOST-A", tenant=self.TENANT_A)
            mutated_digest = f.digest()
            ok, reason, rev, ref = journal.reverse_journal_bound(
                f, j, expected_machine="HOST-OTHER", expected_tenant_id=self.TENANT_A
            )
            self.assertFalse(ok)
            self.assertIn("machine-mismatch", reason)
            self.assertEqual(rev, [])
            self.assertEqual(ref, ["*"])
            self.assertEqual(f.digest(), mutated_digest, "refused foreign journal must not mutate fixture")

    def test_foreign_tenant_journal_is_refused_with_zero_mutation(self):
        with tempfile.TemporaryDirectory() as td:
            j, f, _ = self._make_journal_and_fixture(Path(td), machine="HOST-A", tenant=self.TENANT_A)
            mutated_digest = f.digest()
            ok, reason, rev, ref = journal.reverse_journal_bound(
                f, j, expected_machine="HOST-A", expected_tenant_id=self.TENANT_B
            )
            self.assertFalse(ok)
            self.assertIn("tenant-mismatch", reason)
            self.assertEqual(rev, [])
            self.assertEqual(ref, ["*"])
            self.assertEqual(f.digest(), mutated_digest)

    def test_missing_confirm_tenant_against_tenant_bound_journal_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            j, f, _ = self._make_journal_and_fixture(Path(td), machine="HOST-A", tenant=self.TENANT_A)
            mutated_digest = f.digest()
            ok, reason, rev, ref = journal.reverse_journal_bound(
                f, j, expected_machine="HOST-A", expected_tenant_id=None
            )
            self.assertFalse(ok)
            self.assertIn("tenant-mismatch", reason)
            self.assertEqual(rev, [])
            self.assertEqual(ref, ["*"])
            self.assertEqual(f.digest(), mutated_digest)

    def test_foreign_tool_or_build_version_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            j, f, _ = self._make_journal_and_fixture(Path(td), machine="HOST-A", tenant=self.TENANT_A)
            mutated_digest = f.digest()
            ok_tool, reason_tool, _, _ = journal.reverse_journal_bound(
                f, j, expected_machine="HOST-A", expected_tenant_id=self.TENANT_A,
                expected_tool="ForeignTool"
            )
            self.assertFalse(ok_tool)
            self.assertIn("tool-mismatch", reason_tool)

            ok_ver, reason_ver, _, _ = journal.reverse_journal_bound(
                f, j, expected_machine="HOST-A", expected_tenant_id=self.TENANT_A,
                expected_tool_version="9.9.9-other"
            )
            self.assertFalse(ok_ver)
            self.assertIn("tool-version-mismatch", reason_ver)
            self.assertEqual(f.digest(), mutated_digest)

    def test_broken_hash_chain_is_refused_even_when_binding_matches(self):
        with tempfile.TemporaryDirectory() as td:
            j, f, _ = self._make_journal_and_fixture(Path(td), machine="HOST-A", tenant=self.TENANT_A)
            mutated_digest = f.digest()
            tampered = j.path.read_text(encoding="utf-8").replace("0.0.0.0", "1.1.1.1")
            j.path.write_text(tampered, encoding="utf-8")
            ok, reason, rev, ref = journal.reverse_journal_bound(
                f, j, expected_machine="HOST-A", expected_tenant_id=self.TENANT_A
            )
            self.assertFalse(ok)
            self.assertIn("chain-invalid", reason)
            self.assertEqual(rev, [])
            self.assertEqual(ref, ["*"])
            self.assertEqual(f.digest(), mutated_digest)

    def test_missing_header_is_refused_fail_closed(self):
        bound, reason, mismatches = journal.verify_installation_binding(None, expected_machine="HOST-A")
        self.assertFalse(bound)
        self.assertEqual(reason, "header-missing")
        self.assertEqual(mismatches, ["header-missing"])


class S7MultiStoreRollbackSymmetryTest(unittest.TestCase):
    """Disposable multi-store symmetry (registry + file + NRPT + watch task) and irreversible separation."""

    def test_multi_store_repeated_writes_reverse_newest_first_to_byte_identical_digest(self):
        with tempfile.TemporaryDirectory() as td:
            j = journal.Journal.create(Path(td), mode="Remediate", tenant_id="t-1", machine="WS-01")
            f = journal.Fixture({
                "REG:Enrollments\\{e1}": "classic-v0",
                "FILE:ProgramData\\IME\\state.json": "ime-v0",
                "NRPT:*.dm.microsoft.com": "inherit",
            })
            original = f.digest()

            # Apply multi-phase mutations including TWO sequential overwrites of the same key
            journal.apply_mutations(f, j, "S1", [
                journal.Mutation(target="REG:Enrollments\\{e1}", action="overwrite", new_value="classic-v1", prior="classic-v0"),
                journal.Mutation(target="REG:Enrollments\\{e1}", action="overwrite", new_value="classic-v2", prior="classic-v1"),
                journal.Mutation(target="FILE:ProgramData\\IME\\state.json", action="delete", prior="ime-v0"),
            ])
            journal.apply_mutations(f, j, "S5", [
                journal.Mutation(target="NRPT:*.dm.microsoft.com", action="overwrite", new_value="0.0.0.0", prior="inherit"),
                journal.Mutation(target="FW:DoT-853-Block", action="create", new_value="BLOCK-TCP-UDP-853"),
            ])
            journal.apply_mutations(f, j, "S6", [
                journal.Mutation(target="TASK:\\AdversarialTenantIR-Watch", action="create", new_value="AtStartup-24h"),
            ])
            self.assertNotEqual(f.digest(), original)

            ok, reason, rev, ref = journal.reverse_journal_bound(
                f, j, expected_machine="WS-01", expected_tenant_id="t-1"
            )
            self.assertTrue(ok, reason)
            self.assertEqual(ref, [])
            self.assertEqual(len(rev), 6)
            self.assertEqual(f.values["REG:Enrollments\\{e1}"], "classic-v0")
            self.assertEqual(f.digest(), original, "multi-store newest-first reversal must be byte-identical")

    def test_mixed_reversible_irreversible_and_secret_entries_refuse_lossy_items_by_name(self):
        with tempfile.TemporaryDirectory() as td:
            j = journal.Journal.create(Path(td), mode="Remediate", tenant_id="t-2", machine="WS-02")
            f = journal.Fixture({
                "NRPT:login.microsoftonline.com": "default",
                "UEFI:DeviceLinkId": "nvram-bytes",
                "SECRET:WamCache": "opaque-secret-material",
            })
            journal.apply_mutations(f, j, "S5", [
                journal.Mutation(target="NRPT:login.microsoftonline.com", action="overwrite", new_value="0.0.0.0", prior="default"),
            ])
            journal.apply_mutations(f, j, "S2", [
                journal.Mutation(target="UEFI:DeviceLinkId", action="delete", prior=None),
            ])
            journal.apply_mutations(f, j, "S1", [
                journal.Mutation(target="SECRET:WamCache", action="overwrite", new_value="", prior="opaque-secret-material", secret=True),
            ])

            # Raw secret must never appear on disk in journal
            self.assertNotIn("opaque-secret-material", j.path.read_text(encoding="utf-8"))

            ok, reason, rev, ref = journal.reverse_journal_bound(
                f, j, expected_machine="WS-02", expected_tenant_id="t-2"
            )
            self.assertTrue(ok, reason)
            self.assertEqual(rev, ["NRPT:login.microsoftonline.com"])
            self.assertEqual(set(ref), {"UEFI:DeviceLinkId", "SECRET:WamCache"})
            self.assertEqual(f.values["NRPT:login.microsoftonline.com"], "default")

    def test_whatif_plan_separates_reversible_and_irreversible_without_mutation(self):
        f = journal.Fixture({
            "NRPT:enterpriseregistration.windows.net": "default",
            "UEFI:DeviceLinkJwtCompressed": "gzip-blob",
        })
        muts = [
            journal.Mutation(target="NRPT:enterpriseregistration.windows.net", action="overwrite", new_value="0.0.0.0", prior="default"),
            journal.Mutation(target="UEFI:DeviceLinkJwtCompressed", action="delete", prior=None),
        ]
        plan = journal.plan_readonly(f, muts)
        self.assertFalse(plan["mutated"])
        self.assertEqual(plan["digest_before"], plan["digest_after"])
        self.assertEqual(plan["reversible"], ["NRPT:enterpriseregistration.windows.net"])
        self.assertEqual(plan["irreversible"], ["UEFI:DeviceLinkJwtCompressed"])


class S7PocContractTest(unittest.TestCase):
    """Pin PoC S7 installation-binding, fail-closed Rollback/Resume, and -WhatIf separation."""

    @classmethod
    def setUpClass(cls):
        cls.src = POC_PATH.read_text(encoding="utf-8")
        cls.bind_fn = _extract_ps_function(cls.src, "Test-JournalInstallationBinding")
        cls.plan_fn = _extract_ps_function(cls.src, "Write-MutationPlan")
        cls.rev_fn = _extract_ps_function(cls.src, "Invoke-JournalReverse")

    def test_poc_defines_installation_binding_checking_all_four_axes_fail_closed(self):
        for token in (
            "header-missing",
            "machine-mismatch",
            "tool-mismatch",
            "tool-version-mismatch",
            "tenant-mismatch",
            "Bound              = $bound",
        ):
            self.assertIn(token, self.bind_fn, f"Test-JournalInstallationBinding missing {token}")

    def test_poc_rollback_resume_verifies_chain_and_binding_contiguously_before_reverse(self):
        idx_mode = self.src.index("if ($Mode -eq 'Rollback' -or $Mode -eq 'Resume')")
        block = self.src[idx_mode : idx_mode + 2200]
        idx_chain = block.index("Test-JournalChain")
        idx_bind = block.index("Test-JournalInstallationBinding")
        idx_rev = block.index("Invoke-JournalReverse")
        self.assertLess(idx_chain, idx_bind, "chain must be verified before installation binding")
        self.assertLess(idx_bind, idx_rev, "installation binding must gate Invoke-JournalReverse")

        # Contiguous fail-closed refusal assertion (PB-0137 / V-113)
        self.assertRegex(
            block,
            r"if\s*\(-not\s+\$chain\.Valid\)\s*\{\s*Write-Status\s+-Status\s+'REFUSED'\s+-PhaseId\s+'S7'[\s\S]{0,160}?exit\s+4\s*\}",
            "broken chain must fail closed with REFUSED and exit 4",
        )
        self.assertRegex(
            block,
            r"if\s*\(-not\s+\$binding\.Bound\)\s*\{\s*Write-Status\s+-Status\s+'REFUSED'\s+-PhaseId\s+'S7'[\s\S]{0,200}?exit\s+4\s*\}",
            "foreign installation binding must fail closed with REFUSED and exit 4",
        )

    def test_poc_invoke_journal_reverse_fails_closed_on_invalid_chain_and_irreversible_entries(self):
        self.assertRegex(
            self.rev_fn,
            r"if\s*\(-not\s+\$ChainValid\)\s*\{[\s\S]{0,240}?Action\s*=\s*'refuse-all'",
            "Invoke-JournalReverse must refuse-all on invalid chain",
        )
        self.assertRegex(
            self.rev_fn,
            r"if\s*\(\$e\.irreversible\s+-eq\s+\$true\)\s*\{[\s\S]{0,240}?IRREVERSIBLE",
            "Invoke-JournalReverse must refuse irreversible entries explicitly",
        )
        self.assertRegex(
            self.rev_fn,
            r"if\s*\(-not\s+\$e\.prior_value_restorable\)\s*\{[\s\S]{0,240}?\$result\.Refused\s*\+=",
            "Invoke-JournalReverse must refuse non-restorable prior values",
        )

    def test_poc_write_mutation_plan_separates_reversible_and_irreversible_blocks(self):
        self.assertIn("=== PLANNED MUTATIONS: REVERSIBLE", self.plan_fn)
        self.assertIn("=== PLANNED MUTATIONS: IRREVERSIBLE", self.plan_fn)
        self.assertLess(
            self.plan_fn.index("=== PLANNED MUTATIONS: REVERSIBLE"),
            self.plan_fn.index("=== PLANNED MUTATIONS: IRREVERSIBLE"),
        )

    def test_poc_shouldprocess_count_remains_exactly_one(self):
        hits = re.findall(r"\$PSCmdlet\.ShouldProcess\s*\(", self.src)
        self.assertEqual(len(hits), 1, f"expected exactly 1 $PSCmdlet.ShouldProcess gate, found {len(hits)}")

    def test_poc_s7_header_and_entry_fields_match_journal_reference_model(self):
        for fld in journal.POC_HEADER_FIELDS:
            self.assertIn(fld, self.src, f"PoC missing journal header field {fld}")
        for fld in journal.POC_ENTRY_FIELDS:
            self.assertIn(fld, self.src, f"PoC missing journal entry field {fld}")


if __name__ == "__main__":
    unittest.main()
