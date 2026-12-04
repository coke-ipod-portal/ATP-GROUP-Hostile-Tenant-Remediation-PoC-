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


class MmpcChannelTest(unittest.TestCase):
    """MMP-C / Declared Configuration is a second management channel (R-0008).

    The contract calls a surviving MMP-C enrollment a first-class persistence:
    clearing the classic enrollment while the linked one lives on leaves an
    active channel. So the detector must be able to SEE it, and the fixture must
    carry the shape - otherwise the code is untested even by proxy.

    R-0008 is INFERENCE, not DOCUMENTED FACT: the registry value names are
    community-reverse-engineered. These tests therefore assert that the PoC
    reads the NAMES and refuses to interpret them, not that the names are right.
    Whether the names are right is a Windows question and stays NOT RUN.
    """

    def setUp(self):
        self.src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")
        self.doc = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def test_detector_function_exists_and_is_called(self):
        self.assertIn("function Get-MmpcChannelState", self.src)
        self.assertIn("Get-MmpcChannelState -EnrollmentGuid", self.src,
                      "the MMP-C helper is defined but never invoked (PB-0037)")

    def test_all_known_linked_value_names_are_read(self):
        for v in ("EnrollStatus", "LastError", "MMPCLocked",
                   "LinkedEnrollmentId", "DiscoveryEndpoint"):
            self.assertIn(v, self.src, f"{v} is not read - MMP-C detection is incomplete")
            self.assertIn(f"'{v}'", self.src, f"{v} must be a quoted constant, not prose")

    def test_every_mmpc_constant_carries_a_live_source(self):
        # §4.4: a path or value name without provenance is a rumour.
        block = self.src[self.src.index("$script:MmpcLinkedValues"):]
        block = block[:block.index(")")]
        for line in block.splitlines():
            if line.strip().startswith("'"):
                self.assertIn("# SRC: R-", line, f"unsourced MMP-C constant: {line.strip()}")

    def test_last_error_is_never_interpreted(self):
        # LastError semantics are unsourced (R-0008). Reading it is allowed;
        # deciding what it means is not.
        #
        # The first version of this test grepped for four specific phrasings, and
        # a comparison written as `$linkedKey.GetValue($v) -eq 0` walked straight
        # past all four (mutation D, 2026-12-04). Invert the check: LastError may
        # appear ONLY in the constant list and in a bare read. Any line that both
        # mentions LastError and carries a comparison or a branch is a finding.
        fn = self.src[self.src.index("function Get-MmpcChannelState"):]
        fn = fn[:fn.index("\nfunction ", 10)]
        for line in fn.splitlines():
            if "LastError" not in line:
                continue
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            for op in (" -eq ", " -ne ", " -gt ", " -lt ", " -like ", " -match ", "if ("):
                self.assertNotIn(op, stripped,
                                 f"LastError is being interpreted: {stripped[:90]}")

    def test_fixture_carries_a_dual_enrollment_case(self):
        linked = [r for r in self.doc["Records"] if r.get("MmpcLinked")]
        self.assertTrue(linked, "no record exercises the MMP-C link; the shape is untested")
        self.assertTrue(all("MmpcEvidence" in r for r in self.doc["Records"]))

    def test_detection_does_not_remove_anything(self):
        # S1-A1 is audit-only. A detector that grew a delete is a scope breach.
        fn = self.src[self.src.index("function Get-MmpcChannelState"):]
        fn = fn[:fn.index("\nfunction ", 10)]
        for forbidden in ("Remove-Item", "Remove-ItemProperty", "Set-ItemProperty", "New-Item"):
            self.assertNotIn(forbidden, fn, f"MMP-C detector must not mutate: {forbidden}")


class DsregStatusTest(unittest.TestCase):
    """S1-13: parse a SAVED `dsregcmd /status` capture (R-0009).

    The artifact never runs dsregcmd - Microsoft documents that DeviceAuthStatus
    requires network connectivity to Entra under the system context, so invoking
    it can dial the hostile tenant (V-105 enforces this). These tests treat the
    parser as what it is: a pure text function over operator-supplied output.
    """

    def setUp(self):
        self.src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")

    def _fn(self):
        i = self.src.index("function ConvertFrom-DsregStatus")
        return self.src[i:i + self.src[i:].index("\nfunction ", 10)]

    def test_parser_is_pure_and_does_not_shell_out(self):
        fn = self._fn()
        for forbidden in ("& ", "Start-Process", "Invoke-Expression", "New-Object System.Diagnostics.Process"):
            self.assertNotIn(forbidden, fn, f"parser must stay pure; found {forbidden!r}")

    def test_parser_declares_every_contract_identity_field(self):
        # §8 S1 names these explicitly; a missing one is an unread field.
        for f in ("TenantId", "TenantName", "MdmUrl", "MdmTouUrl",
                  "DeviceAuthStatus", "KeySignTest", "NgcSet", "WorkplaceJoined"):
            self.assertIn(f, self.src, f"{f} is never read")

    def test_identity_fields_carry_live_sources(self):
        block = self.src[self.src.index("$script:DsregIdentityFields"):]
        block = block[:block.index(")")]
        for line in block.splitlines():
            if line.strip().startswith("'"):
                self.assertIn("# SRC: R-", line, f"unsourced identity field: {line.strip()}")

    def test_parser_refuses_to_treat_an_mdm_url_as_management(self):
        # R-0009: a present MdmUrl proves tenant configuration, not management.
        # If the parser ever exposes a field named for "managed", it is lying.
        fn = self._fn()
        for lie in ("IsManaged", "Managed = $true", "DeviceIsManaged"):
            self.assertNotIn(lie, fn, f"MdmUrl is being read as proof of management: {lie}")

    def test_parser_flags_system_context_as_untrusted(self):
        # Asserting the tokens exist let a mutant replace the condition with
        # `if ($false)` and still pass (mutation D, 2026-12-04). What matters is
        # that the SYSTEM case SETS the flag: test the assignment, bound to the
        # comparison, not the presence of a word.
        fn = self._fn()
        self.assertIn("UntrustedContext", fn)
        m = re.search(r"\$unt.*?-match\s+'\^\(SYSTEM\)\$'.*?\{[^}]*\$untrusted\s*=\s*\$true", fn, re.DOTALL)
        self.assertIsNotNone(m, "the SYSTEM comparison must set $untrusted = $true in the same branch")

    def test_parser_hashes_tenant_identifiers(self):
        # Presence of a field named *Sha256 proves nothing about its value;
        # assigning the raw value to it passed the first version (mutation B).
        fn = self._fn()
        self.assertIn("TenantIdSha256", fn)
        self.assertIn("TenantNameSha256", fn)
        self.assertRegex(fn, r"\$tenantIdHash\s*=\s*Get-StringSha256",
                         "TenantId must be assigned THROUGH the hash helper")
        self.assertRegex(fn, r"\$tenantNameHash\s*=\s*Get-StringSha256",
                         "TenantName must be assigned THROUGH the hash helper")
        # A raw TenantName is an organisation's real name; §17.2 forbids emitting it.
        self.assertNotIn("TenantName = $values", fn)

    def test_absent_fields_are_reported_absent_not_healthy(self):
        fn = self._fn()
        self.assertIn("FieldsAbsent", fn)
        self.assertIn("UNKNOWN", fn)
        # An empty capture must not read as a healthy device.

    def test_sha_helper_encodes_explicitly(self):
        # Get-Sha256Hex takes [byte[]]; passing a string coerces per-character and
        # digests the wrong bytes. A string helper must exist and be what is used.
        self.assertIn("function Get-StringSha256 {", self.src)
        # Bind the encoding to the actual hash call. Asserting only that the
        # encoding object exists let a mutant swap in [byte[]][char[]] coercion
        # and still pass (mutation F) - the file still mentioned UTF8Encoding.
        helper = self.src[self.src.index("function Get-StringSha256 {"):]
        helper = helper[:helper.index("\n}")]
        self.assertIn("$enc.GetBytes($Text)", helper,
                      "the helper must encode the string explicitly before hashing")
        # Get-Sha256Hex takes [byte[]]; a -Text call against it is a type error.
        self.assertNotIn("Get-Sha256Hex -Text", self.src)
        # And the one pre-existing caller passed a nonexistent -Value parameter.
        self.assertNotIn("Get-StringSha256 -Value", self.src)


class WorkplaceJoinInventoryTest(unittest.TestCase):
    """S1-12: multi-account work/school bindings (R-0010).

    The contract makes multi-account an explicit S1 EXIT requirement, and it was
    the last path with no detector at all. Design constraint from R-0010: Windows
    caps Entra accounts at 3 per user session, so a COUNT is not a verdict - the
    function must report evidence and refuse to pronounce health.
    """

    def setUp(self):
        self.src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")

    def _fn(self):
        i = self.src.index("function Get-WorkplaceJoinInventory")
        return self.src[i:i + self.src[i:].index("\nfunction ", 10)]

    def test_every_scope_constant_carries_a_live_source(self):
        for block_name in ("$script:WorkplaceJoinScopes", "$script:WorkplaceJoinUserScopes"):
            block = self.src[self.src.index(block_name):]
            block = block[:block.index(")")]
            for line in block.splitlines():
                if line.strip().startswith("'"):
                    self.assertIn("# SRC: R-", line, f"unsourced scope in {block_name}: {line.strip()}")
        limit = re.search(r"\$script:WorkplaceJoinAccountLimit\s*=\s*3\s*#\s*SRC: R-", self.src)
        self.assertIsNotNone(limit, "the documented account limit must carry its source")

    def test_both_joininfo_and_tenantinfo_are_read(self):
        fn = self._fn()
        # JoinInfo holds the per-account binding; TenantInfo holds its tenant.
        # Reading only one half cannot detect the cross-tenant shape.
        self.assertIn("JoinInfo", self._fn() + self.src)
        self.assertIn("TenantInfo", self.src)

    def test_identifiers_are_hashed_not_emitted(self):
        # Subkey names are thumbprints and tenant GUIDs. They go through the
        # hash helper; the raw name must never reach a result field.
        fn = self._fn()
        # Bind per-accumulator, not per-file: a mutation that de-hashed the
        # MACHINE loop still passed while the USER loop's hash call satisfied a
        # global search (mutation A, 2026-12-04). Each accumulation must hash.
        for accum in ("$machineTenantHashes", "$userTenantHashes"):
            m = re.search(re.escape(accum) + r"\s*\+=\s*(\(Get-StringSha256\s+-Text\s+\$n\)|\$n)\s*\}?\s*\n",
                          fn)
            self.assertIsNotNone(m, f"{accum} is never assigned")
            self.assertIn("Get-StringSha256", m.group(1),
                          f"{accum} accumulates a RAW subkey name instead of a hash")
        self.assertNotRegex(fn, r"(TenantHash|Thumbprint)\s*=\s*\$n\b",
                            "a raw subkey name must never be assigned to a result field")

    def test_absence_is_not_reported_as_unbound(self):
        # The failure mode that matters: SYSTEM cannot see HKCU, so "0 bindings"
        # from a SYSTEM run means "not visible", never "not present".
        fn = self._fn()
        self.assertIn("NOT proof the device is unbound", fn)

    def test_user_hive_is_optional_and_undercount_is_disclosed(self):
        fn = self._fn()
        self.assertIn("IncludeUserHive", fn)
        self.assertIn("UNDERCOUNTS", fn,
                      "a machine-only run must say it undercounts, not imply a total")

    def test_count_is_not_turned_into_a_verdict(self):
        # AtOrOverLimit is allowed (it is a documented boundary). A field that
        # asserts the device is healthy/clean is not: 1 account proves nothing.
        fn = self._fn()
        for lie in ("IsClean", "IsHealthy", "SingleAccount = ", "DeviceIsBound = "):
            self.assertNotIn(lie, fn, f"a count is being reported as a verdict: {lie}")

    def test_inventory_does_not_remove_anything(self):
        # S1-A1 is audit-only; and R-0010 warns a blind delete forces
        # re-registration and can strand authentication.
        fn = self._fn()
        for forbidden in ("Remove-Item", "Remove-ItemProperty", "Set-ItemProperty", "New-Item", "Remove-ItemProperty"):
            self.assertNotIn(forbidden, fn, f"binding inventory must not mutate: {forbidden}")

    def test_machine_and_user_hives_are_distinguished(self):
        # The cross-tenant shape is "device in one tenant, signed-in account from
        # another". Detecting it requires the two hives to stay separable.
        fn = self._fn()
        # The literal is 'HKLM:\' - the backslash sits INSIDE the quotes. An
        # assertion on "'HKLM:'" fails against correct code; check the real form.
        self.assertIn("'HKLM:\\'", fn)
        self.assertIn("'HKCU:\\'", fn)
        # And bind the mismatch flag to the comparison that sets it, rather than
        # asserting the field merely exists (PB-0052).
        self.assertRegex(fn, r"\$overlap\s*=\s*@\(\$userTenantHashes[^\n]*\)\s*\n\s*\$tenantMismatch\s*=\s*\(\$overlap\.Count\s*-eq\s*0\)",
                         "TenantHiveMismatch must be assigned from the overlap comparison")


class _PsFunctionAssertions(unittest.TestCase):
    """Assertions that bind to a field's PROBE, not to a word appearing somewhere.

    Five separate times in this repo a test has asserted that a token exists and
    a mutation has removed the behaviour while keeping the token (PB-0035,
    PB-0049, PB-0052, PB-0053, and again on 2026-12-04). The common cause is
    `assertIn("FieldName", fn)`: a result object initialises every field to
    $null, so the name is always present and the assertion is vacuous.

    These helpers require the expression that PRODUCES the value.
    """

    def probe_rhs(self, fn, field):
        """Return the right-hand side of the LAST assignment to $result.<field>,
        excluding the object-initialiser block.

        Skipping initialisers matters: every field is declared as `<Field> = $null`
        (or `= 0`) inside the [pscustomobject] literal, so a check that accepts any
        assignment is satisfied by the initialiser alone. Deleting the only real
        probe then still passed - found by mutating LogFileCount on 2026-12-04.
        A probe must be an assignment that actually computes something.
        """
        ms = re.findall(r"\$result\." + re.escape(field) + r"\s*=\s*([^\n]+)", fn)
        real = [m for m in ms if m.strip() not in ("$null", "$false", "$true", "0", "''", '""')]
        self.assertTrue(real,
                        f"$result.{field} has no computing assignment - only an initialiser"
                        + (f" (found {len(ms)})" if ms else " (never assigned)"))
        return real[-1].strip()

    @staticmethod
    def code_strings_stripped(fn):
        """Strip comments AND string literals before scanning for forbidden APIs.

        code_only() removes comments, and that was enough until a detector put
        its warnings in STRING LITERALS: Get-NgcKeyState's Note text says
        "certutil -DeleteHelloContainer is a gated human action", so the
        forbidden name is in a string the operator is meant to read. Fourth
        sighting of the same trap (PB-0054/PB-0060): the token lives anywhere
        except the code, so scan only the code. Single-quoted PowerShell literals
        have no escapes except '' , so the pattern is deliberately conservative.
        """
        import re as _re
        out = _PsFunctionAssertions.code_only(fn)
        out = _re.sub(r"'(?:[^']|'')*'", "''", out)
        return out

    @staticmethod
    def code_only(fn):
        """Strip PowerShell comments so forbidden-API scans check CODE, not prose.

        Third appearance of the same trap in this file (PB-0054, PB-0053): a
        function that documents "this never calls CryptUnprotectData" contains
        the string CryptUnprotectData, so a naive assertNotIn fails on the
        prohibition rather than on a violation. Strip <# #> blocks and # lines
        first, then scan. A detector's own warning text is not a capability.
        """
        import re as _re
        out = _re.sub(r"<#.*?#>", "", fn, flags=_re.DOTALL)
        return "\n".join(l for l in out.splitlines() if not l.strip().startswith("#"))

    def probe_literal_rhs(self, fn, field):
        """RHS of `Field = ...` inside a [pscustomobject]@{} / @{} literal.

        probe_rhs only sees `$result.Field =` assignments; fields computed as
        literal members (`Expired = ($c.NotAfter -lt $now)`) are invisible to it.
        Same oracle as probe_rhs: the RHS must actually compute the field, not
        merely name it (PB-0054). Exactly one match, or the probe is ambiguous
        and therefore worthless.
        """
        hits = re.findall(r"^\s*" + re.escape(field) + r"\s*=\s*(.+?)\s*$",
                          fn, re.MULTILINE)
        hits = [h for h in hits if not h.strip() in ("$null", "0", "''", '""', "[]")
                and "Get-Date" not in h]
        self.assertEqual(len(hits), 1,
                         f"$result.{field} literal member: expected exactly 1 computing "
                         f"assignment, found {hits}")
        return hits[0]

    def assert_literal_probe(self, fn, field, pattern, why):
        rhs = self.probe_literal_rhs(fn, field)
        self.assertRegex(rhs, pattern, f"$result.{field}: {why} (RHS was: {rhs})")

    def assert_probe(self, fn, field, pattern, why):
        rhs = self.probe_rhs(fn, field)
        self.assertRegex(rhs, pattern, f"{field}: {why} (got {rhs!r})")

    def assert_never_assigns(self, fn, field, value, why):
        self.assertNotRegex(fn, r"\$result\." + re.escape(field) + r"\s*=\s*" + re.escape(value),
                            f"{field}: {why}")


class ImeChannelTest(_PsFunctionAssertions):
    """S1-08: the Intune Management Extension (R-0011).

    This is the sharpest surface in S1: the IME runs PowerShell, Win32 installs
    and remediations as SYSTEM, so its presence is a code-execution channel. Two
    constraints drive these tests - log CONTENT must never be read (AgentExecutor
    carries script output), and absence must not be reported as "never managed".
    """

    def setUp(self):
        self.src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")

    def _fn(self):
        i = self.src.index("function Get-ImeChannelState")
        return self.src[i:i + self.src[i:].index("\nfunction ", 10)]

    def test_all_four_witnesses_are_probed(self):
        # R-0011: service, binaries, logs and registry are independent witnesses.
        # Checking one can miss an agent whose service stopped but files remain.
        # Each must be PROBED, not merely declared - substituting $null for the
        # registry probe passed the first version (mutation H).
        fn = self._fn()
        self.assert_probe(fn, "RegistryPresent", r"Test-Path", "must probe the registry key")
        self.assert_probe(fn, "InstallDirPresent", r"Test-Path", "must probe the install directory")
        self.assert_probe(fn, "LogDirPresent", r"Test-Path", "must probe the log directory")
        self.assertRegex(fn, r"\$svc\s*=\s*Get-Service", "the service must be probed with Get-Service")
        for key in ("ServiceName", "InstallDir", "LogDir", "RegKey"):
            self.assertIn(key, self.src, f"{key} constant missing")

    def test_log_file_count_comes_from_the_directory_enumeration(self):
        # A field that no test consumes is a field nobody guards: removing the
        # only assignment of LogFileCount escaped every other assertion (mutation
        # J), because nothing read it. Consume it here.
        fn = self._fn()
        self.assert_probe(fn, "LogFileCount", r"\$logs\.Count",
                          "count must come from the enumerated log file list")

    def test_service_status_comes_from_the_service_object(self):
        # A hardcoded status string would report a stopped agent as running, or
        # hide a running one (mutation C).
        fn = self._fn()
        self.assert_probe(fn, "ServiceStatus", r"\[string\]\$svc\.Status",
                          "status must be read from the service object")

    def test_ime_constants_carry_live_sources(self):
        block = self.src[self.src.index("$script:ImePaths"):]
        block = block[:block.index("}")]
        sourced = [l for l in block.splitlines() if "# SRC: R-" in l]
        self.assertGreaterEqual(len(sourced), 6, f"expected the 6 IME constants to be sourced, got {len(sourced)}")

    def test_log_contents_are_never_read(self):
        # The whole point: hash and size the file, never open it. A Get-Content
        # here would put PowerShell script output into a report.
        fn = self._fn()
        for forbidden in ("Get-Content", "Select-String", "Import-Csv", "ReadAllText", "ReadAllBytes", "StreamReader"):
            self.assertNotIn(forbidden, fn, f"IME log CONTENT is being read: {forbidden}")

    def test_file_hashes_bind_to_hash_and_length(self):
        # Bind per field, not by presence: a mutant that sets Sha256 = $null while
        # leaving the field name intact must fail (PB-0052/PB-0053).
        fn = self._fn()
        self.assertRegex(fn, r"\$h\s*=\s*\(Get-FileHash[^\n]*SHA256",
                         "the hash must come from Get-FileHash with SHA256")
        self.assertRegex(fn, r"Sha256\s*=\s*\$h\b", "Sha256 must be assigned the computed hash")
        self.assertRegex(fn, r"Length\s*=\s*\$f\.Length\b", "Length must come from the file object")

    def test_running_service_is_reported_as_a_contradiction(self):
        # Microsoft removes the IME when the device is no longer managed, so a
        # running IME must be surfaced against any "we ended management" claim.
        fn = self._fn()
        self.assertRegex(fn, r"\$result\.ServiceStatus\s*-eq\s*'Running'",
                         "the running_service branch must test the actual status")
        self.assertIn("contradicts", fn)

    def test_absence_is_not_reported_as_never_managed(self):
        fn = self._fn()
        self.assertIn("absence alone does not prove the device was never managed", fn)

    def test_detector_does_not_mutate(self):
        # S1-A1 is audit-only. Stopping or removing the IME service here would be
        # a scope breach and would also destroy the evidence being collected.
        fn = self._fn()
        for forbidden in ("Stop-Service", "Start-Service", "Set-Service", "Remove-Item",
                          "Restart-Service", "Unregister-ScheduledTask", "New-Item"):
            self.assertNotIn(forbidden, fn, f"IME detector must not mutate: {forbidden}")

    def test_unknown_task_state_is_not_reported_as_absent(self):
        # Get-ScheduledTask may be unavailable; that is UNKNOWN, not "no task".
        # The first version asserted the `= $null` string existed - which the
        # catch branch alone satisfies, so changing the else branch to $false
        # still passed (mutation G). Assert the absence of the false assignment.
        fn = self._fn()
        self.assert_never_assigns(fn, "HealthTaskPresent", "$false",
                                  "an unavailable ScheduledTasks module must read UNKNOWN, not 'no task'")
        self.assertIn("($tasks.Count -gt 0)", fn, "the probe result must come from the task count")


class MdmCertificateTest(_PsFunctionAssertions):
    """S1-09: MDM management certificates (R-0012).

    The hazard this guards against is a FALSE NEGATIVE, not a false positive: the
    classic channel and the MMP-C channel use different issuing CAs, so a
    single-issuer matcher silently misses the second channel's certificate.
    """

    def setUp(self):
        self.src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")

    def _fn(self):
        i = self.src.index("function Get-MdmCertificateInventory")
        return self.src[i:i + self.src[i:].index("\nfunction ", 10)]

    def test_both_channel_issuers_are_known(self):
        # R-0012: one issuer = one channel seen, the other ignored.
        block = self.src[self.src.index("$script:MdmCertIssuers"):]
        block = block[:block.index(")")]
        self.assertIn("Microsoft Intune MDM Device CA", block)
        self.assertIn("Microsoft Intune Device Management Device CA", block,
                      "the MMP-C issuer is missing - the second channel would be invisible")
        for line in block.splitlines():
            if line.strip().startswith("'"):
                self.assertIn("# SRC: R-", line, f"unsourced issuer: {line.strip()}")

    def test_ms_organization_access_is_excluded_not_matched(self):
        # R-0012: deleting MS-Organization-Access breaks device auth. It must be
        # counted as context and skipped BEFORE issuer matching, never removed.
        fn = self._fn()
        self.assertIn("NonMdmDeviceCertIssuer", fn)
        self.assertRegex(fn, r"\$result\.MsOrgaAccessCount\+\+\s*\n\s*continue",
                         "the MS-Organization-Access branch must skip before MDM matching")

    def test_private_key_presence_is_its_own_fact(self):
        # A cert without a usable key authenticates nothing (R-0012), so
        # presence alone must never be read as healthy.
        fn = self._fn()
        self.assert_literal_probe(fn, "HasPrivateKey", r"\$c\.HasPrivateKey", "must read the real key flag")
        self.assertIn("PrivateKeyPresent", fn.replace("HasPrivateKey", "PrivateKeyPresent"))

    def test_thumbprints_are_hashed_not_emitted(self):
        fn = self._fn()
        self.assertRegex(fn, r"ThumbprintSha256\s*=\s*\[pscustomobject\]|ThumbprintSha256\s*=\s*\(?Get-StringSha256",
                         "thumbprint must be hashed")
        self.assertNotRegex(fn, r"Thumbprint\s*=\s*\[string\]\$c\.Thumbprint",
                            "a raw thumbprint must never be assigned")

    def test_expired_is_computed_not_assumed(self):
        fn = self._fn()
        self.assert_literal_probe(fn, "Expired", r"\$c\.NotAfter\s*-lt\s+\$now", "expiry must compare NotAfter to now")

    def test_registry_cross_reference_is_read(self):
        # The enrollment can point at a certificate that is not in the store -
        # a mismatch that presents as a sync fault (R-0012).
        fn = self._fn()
        # Name presence is worthless here: both strings also appear in the
        # function's comment, so assertIn passes even with the read deleted
        # (PB-0054 in a new costume - caught by mutation M10). Assert the
        # assignment actually reads the registry property.
        self.assertRegex(fn, r"\$dmp\s*=\s*\$props\.DMPCertThumbPrint",
                         "DMPCertThumbPrint must be READ from the enrollment key, not just named")
        self.assertRegex(fn, r"\$ssl\s*=\s*\$props\.SslClientCertReference",
                         "SslClientCertReference must be READ from the enrollment key, not just named")
        self.assert_probe(fn, "ThumbprintMismatch", r"\$hit\.Count\s*-eq\s*0",
                          "mismatch must come from the thumbprint lookup result")

    def test_both_channels_flag_follows_issuer_count(self):
        # M12 survivor: nothing asserted this, so hardcoding $false went unseen.
        fn = self._fn()
        self.assert_probe(fn, "BothChannelsConfig", r"Count\s*-ge\s*2",
                          "the two-channel signal must derive from how many issuers matched")

    def test_unavailable_store_is_unknown_not_empty(self):
        # A closed store means UNKNOWN. Reporting CertCount 0 would read as
        # "no certificates", which is a different and false claim.
        fn = self._fn()
        self.assertIn("UNKNOWN, not \"no certificates\"", fn)

    def test_absent_issuer_match_is_not_reported_as_unmanaged(self):
        fn = self._fn()
        self.assertIn("does NOT prove the device is unmanaged", fn)

    def test_store_is_opened_read_only(self):
        # M13 survivor: §2.4 read-only posture. Opening LocalMachine\My writable
        # would let a later edit mutate certificates, and needs privileges this
        # PoC must not request.
        fn = self._fn()
        self.assertRegex(fn, r"\$store\.Open\(\s*'ReadOnly'\s*\)",
                         "the certificate store must be opened with OpenFlags ReadOnly")
        self.assertNotIn("'ReadWrite'", fn, "the store must never be opened writable")

    def test_no_key_material_is_ever_read(self):
        # No export, no key blob, no PFX. §17.2 and §2.4 are absolute here.
        fn = self._fn()
        for forbidden in ("Export", "PrivateKey.Export", "Get-PrivateKey", "ToXmlString", "Remove-Item", "X509Certificate2"):
            self.assertNotIn(forbidden, fn, f"certificate handling reaches key material or mutates: {forbidden}")


class PrtWamStateTest(_PsFunctionAssertions):
    """S1-14: PRT / WAM sign-in cache inventory (R-0013).

    The hazard here is not missing a cache - it is claiming a verdict from one.
    A PRT is opaque and useless without a TPM-held session key, and a live PRT
    is in LSASS rather than on disk, so both "present" and "absent" are weak
    evidence. These tests pin the wording and forbid the offensive step.
    """

    def setUp(self):
        self.src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")

    def _fn(self):
        i = self.src.index("function Get-PrtWamState")
        return self.src[i:i + self.src[i:].index("\nfunction ", 10)]

    def test_contents_are_never_read(self):
        # A .tbres file is DPAPI ciphertext around a token response. Reading it is
        # the offensive step; §2.4 and §17.2 forbid it outright.
        fn = self.code_only(self._fn())
        for forbidden in ("Get-Content", "ReadAllText", "ReadAllBytes", "StreamReader",
                          "Import-Csv", "Select-String", "[IO.File]"):
            self.assertNotIn(forbidden, fn, f"reads cache contents: {forbidden}")

    def test_no_token_or_crypto_api_is_called(self):
        # CryptUnprotectData unwraps the session key; the PoP cookie COM interface
        # mints a PRT cookie. Either would turn an IR tool into a credential tool.
        fn = self.code_only(self._fn())
        for forbidden in ("CryptUnprotectData", "ProtectedData", "IProofOfPossessionCookieInfoManager",
                          "A9927F85-A304-4390-8B23-A75F1C668600", "GetCookieInfoForUri",
                          "x-ms-RefreshTokenCredential", "New-Object -ComObject"):
            self.assertNotIn(forbidden, fn, f"credential API reachable: {forbidden}")

    def test_no_network_call(self):
        fn = self.code_only(self._fn())
        for forbidden in ("Invoke-WebRequest", "Invoke-RestMethod", "Resolve-DnsName",
                          "Test-NetConnection", "Net.WebClient"):
            self.assertNotIn(forbidden, fn, f"network call in detector: {forbidden}")

    def test_absence_is_not_reported_as_no_prt(self):
        # The dangerous direction: "we found no file" must never become "no PRT".
        fn = self._fn()
        self.assertIn("does NOT establish that no PRT exists", fn,
                      "the absence branch must refuse the stronger claim")
        # LSASS must be in the NOTE the operator reads, not merely in the
        # docstring - mutation M5 removed it from the note and the docstring
        # satisfied the assertion (PB-0054, fourth appearance in this file).
        note_lines = [l for l in self.code_only(fn).splitlines() if "does NOT establish" in l or "LSASS" in l]
        self.assertTrue(any("LSASS" in l for l in note_lines),
                        "the absence NOTE must name LSASS as where a live PRT lives")

    def test_presence_is_not_reported_as_usable_access(self):
        fn = self._fn()
        self.assertIn("NOT a usable remote-access path", fn,
                      "a present cache must not be read as working remote access")
        self.assertIn("session key", fn, "the reason must be the session-key binding")

    def test_verdict_is_not_derived_from_a_file_count_alone(self):
        # A verdict that is 'present/absent' from two integers is the over-read
        # this function exists to avoid. Both branches must be labelled.
        fn = self._fn()
        self.assertIn("NONE-OBSERVED", fn)
        self.assertIn("CACHE-OBSERVED", fn)
        self.assert_never_assigns(fn, "Verdict", "'PRESENT'", "must not assert a bare PRESENT verdict")

    def test_tpm_state_is_read_not_assumed(self):
        # probe_rhs returns the LAST assignment to the field, and the fail-closed
        # catch branch legitimately assigns $null - so the last assignment is not
        # the interesting one. Assert the CIM read is among the assignments, and
        # that the catch path sets UNKNOWN rather than false.
        fn = self.code_only(self._fn())
        # Scan for the assignment ANYWHERE in a line: a single-line `if` puts it
        # after the brace, so a startswith filter finds nothing and the probe
        # fails vacuously in the opposite direction (it did, on first run).
        import re as _re
        assignments = [m.group(1).strip() for m in
                       _re.finditer(r"\$result\.TpmProtected\s*=\s*([^}\n]+)", fn)]
        self.assertTrue(any("$tpm.IsEnabled_InitialValue" in a for a in assignments),
                        f"TPM protection must be READ from the provider; assignments were {assignments}")
        self.assertTrue(any("$null" in a for a in assignments),
                        "an unavailable TPM must fail closed to UNKNOWN, not to false")

    def test_dsregcmd_is_not_invoked(self):
        # V-105 forbids invoking it; this pins it inside this function too.
        fn = self.code_only(self._fn())
        self.assertNotIn("dsregcmd", fn,
                         "the detector must consume a parsed result, never run dsregcmd")

    def test_cloud_boundary_is_stated(self):
        fn = self._fn()
        self.assertIn("Cloud records are unaffected", fn,
                      "a local inventory must say plainly what it cannot fix")

    def test_cache_counts_come_from_enumerated_files(self):
        # M13 survivor: nothing consumed UserCacheFiles, so '+=' -> '+= 0' was
        # invisible. An unasserted field is an unguarded field (PB-0054 line).
        fn = self.code_only(self._fn())
        self.assertRegex(fn, r"\$result\.UserCacheFiles\s*\+=\s*\$files\.Count",
                         "the user cache count must come from the enumerated file count")
        self.assertRegex(fn, r"\$result\.UserCacheDirsFound\+\+",
                         "the directory counter must be incremented on a real hit")
        self.assertRegex(fn, r"\$result\.MachineCloudApCacheFiles\s*=\s*\$mf\.Count",
                         "the machine cache count must come from the enumerated file count")

    def test_user_profiles_are_enumerated_when_not_supplied(self):
        # M15 survivor: removing the profile enumeration left every counter at
        # zero, which reads as 'no user caches' - a false negative dressed as a
        # clean result. The default path must actually discover profiles.
        fn = self.code_only(self._fn())
        self.assertIn("ContainsKey('UserProfiles')", fn,
                      "must detect whether the caller supplied profiles")
        self.assertRegex(fn, r"Get-ChildItem -LiteralPath \$root -Directory",
                         "the default path must enumerate profile directories")
        self.assertRegex(fn, r"\$env:SystemDrive",
                         "profiles live under the system drive, not a hardcoded path")

    def test_newest_write_is_recorded_as_a_timing_fact(self):
        # A stale cache after late remediation is the finding; the timestamp is
        # how it becomes visible without reading anything.
        fn = self._fn()
        self.assert_probe(fn, "UserCacheLatestWrite", r"\$f\.LastWriteTime|\$newest",
                          "cache recency must come from file timestamps")


class NgcKeyStateTest(_PsFunctionAssertions):
    """S1-15: Windows Hello for Business credential surface (R-0014).

    The headline is a CONTRACT DISCREPANCY: the contract names the
    Cryptography/Ngc registry path as the key location, and Microsoft states
    Hello has no physical container anywhere. A detector written to the contract
    literally would report "no NGC keys" on every healthy device.
    """

    def setUp(self):
        self.src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")

    def _fn(self):
        i = self.src.index("function Get-NgcKeyState")
        return self.src[i:i + self.src[i:].index("\nfunction ", 10)]

    def test_contract_path_is_probed_and_labelled_a_discrepancy(self):
        fn = self.code_only(self._fn())
        self.assertRegex(fn, r"\$result\.ContractNgcPathExists\s*=\s*Test-Path",
                         "the contract path must still be probed, not silently dropped")
        self.assertIn("EXPECTED and must not be read as", fn,
                      "absence of the contract path must be explained, not just reported")

    def test_absence_of_contract_path_is_not_no_hello_keys(self):
        # The false negative this whole function exists to prevent. Assert the
        # PROHIBITION is present in the operator-facing string: mutation M2
        # rewrote the caveat into the false claim and nothing noticed, because
        # the previous version only checked that the words "no physical
        # container" existed somewhere in the docstring.
        fn = self._fn()
        self.assertIn("must not be read as", fn,
                      "the absence branch must forbid the false reading explicitly")
        self.assertIn("no physical container", fn,
                      "the NOTE must carry Microsoft's logical-container statement")

    def test_policy_surface_is_read(self):
        fn = self.code_only(self._fn())
        for field in ("UsePassportForWork", "RequireSecurityDevice", "EnablePinRecovery", "GpoEnabled"):
            self.assertIn(field, fn, f"policy value {field} must be read")
        self.assertIn("PassportForWork", self.src)
        self.assertNotIn("SOFTWARE\\Policies\\Microsoft\\PassportForWork\\DisablePostLogonProvisioning",
                         fn)

    def test_trigger_started_services_are_not_reported_as_faults(self):
        # R-0014: NgcCtnrSvc and WbioSrvc are trigger-started by design. Treating
        # their Stopped state as a fault flags every healthy device.
        fn = self.code_only(self._fn())
        self.assertIn("NgcServicesAlwaysOn", fn)
        self.assertIn("NgcServicesTrigger", fn)
        self.assertIn("normal resting state and NOT a fault", fn)
        # and the two sets must not be the same data
        always = self.src[self.src.index("$script:NgcServicesAlwaysOn"):]
        always = always[:always.index("\n")]
        trigger = self.src[self.src.index("$script:NgcServicesTrigger"):]
        trigger = trigger[:trigger.index("\n")]
        self.assertIn("NgcSvc", always)
        self.assertIn("KeyIso", always)
        self.assertIn("NgcCtnrSvc", trigger)
        self.assertIn("WbioSrvc", trigger)
        self.assertNotIn("NgcCtnrSvc", always, "a trigger-started service must not be in the always-on set")

    def test_system_context_invalidates_per_user_state(self):
        # R-0014: under SYSTEM, NgcSet/AzureAdPrt describe the SYSTEM context.
        # M13 survivor: asserting only that $isSystem is assigned let
        # `$isSystem = $false` pass. The expression itself must be checked.
        fn = self.code_only(self._fn())
        # The derivation moved into a SHARED helper when S1-10 started asking the
        # same question. The assertion follows the behaviour rather than the old
        # inline text: S1-15 must call the one helper, and the helper itself must
        # derive from the identity. Two independent copies of this check would
        # let the two detectors disagree about which partition they read.
        self.assertRegex(fn, r"\$isSystem\s*=\s*\[bool\]\(\s*Test-IsSystemContext\s*\)",
                         "the SYSTEM context must be DERIVED, not defaulted to false")
        helper = self.src[self.src.index("function Test-IsSystemContext"):]
        helper = self.code_only(helper[:helper.index("\nfunction ", 10)])
        self.assertRegex(helper, r"S-1-5-18",
                         "the helper must test the well-known SYSTEM SID, not only a localised name")
        self.assertRegex(helper, r"WindowsIdentity",
                         "the helper must read the real identity")
        # Token presence is not reachability: prefixing `return $true` before the
        # identity read leaves SID and WindowsIdentity both present and makes the
        # helper a constant (P14). Assert the ORDER, and that the constant is
        # reached only after the identity was read.
        first_return_true = helper.find("return $true")
        ident = helper.find("WindowsIdentity")
        self.assertGreater(first_return_true, ident,
                           "no unconditional return may precede the identity read")
        # The helper legitimately has TWO true-returns: the SID value branch and
        # the localised-name fallback. Both must sit after the identity read,
        # which is what the order assertion above proves; a count assertion was
        # testing the wrong invariant (caught running the suite, 2026-12-04).
        self.assertGreaterEqual(helper.count("return $true"), 2,
                                "both the SID and name branches must be able to answer true")
        self.assertRegex(fn, r"\$result\.StateReadIsUserScoped\s*=\s*\$false",
                         "a SYSTEM-context read must DOWNGRADE the flag, not keep it true")
        self.assertIn("treat those values as UNKNOWN", fn)

    def test_ngcset_is_not_treated_as_a_functional_test(self):
        fn = self.code_only(self._fn())
        self.assertRegex(fn, r"\$result\.NgcSet\s*-eq\s*'YES'.*KeySignTest",
                         "the NgcSet-vs-KeySignTest contradiction must be computed")
        self.assertIn("not a functional test", self._fn())

    def test_stale_credential_after_policy_removal_is_reported(self):
        fn = self.code_only(self._fn())
        self.assertRegex(fn, r"-not \$policySaysOn.*NgcSet",
                         "a credential surviving policy removal must be surfaced")

    def test_no_key_export_or_container_deletion(self):
        fn = self.code_strings_stripped(self._fn())
        for forbidden in ("Export", "DeleteHelloContainer", "remove-item", "Remove-Item",
                          "takeown", "icacls", "certutil", "NCryptExportKey"):
            self.assertNotIn(forbidden, fn, f"reaches key export or container deletion: {forbidden}")

    def test_trigger_service_sets_are_disjoint(self):
        # M4 survivor: adding NgcCtnrSvc to the always-on set made a
        # trigger-started service report as a fault, and the test only checked
        # that the const NAME appeared in the function body. Compare the actual
        # sets the script declares.
        import re as _re
        def setvals(name):
            # LAST declaration wins, because that is what PowerShell does at
            # runtime. M4 survived a findall-first version by appending a second
            # assignment that re-added NgcCtnrSvc to the always-on set: the test
            # read the original line and saw a correct set that no longer applied.
            hits = _re.findall(r"\$script:" + name + r"\s*=\s*@\(([^)]*)\)", self.src)
            self.assertTrue(hits, f"{name} not declared")
            return {x.strip().strip("'") for x in hits[-1].split(",") if x.strip()}
        always = setvals("NgcServicesAlwaysOn")
        trigger = setvals("NgcServicesTrigger")
        self.assertEqual(always, {"NgcSvc", "KeyIso"})
        self.assertEqual(trigger, {"NgcCtnrSvc", "WbioSrvc"})
        self.assertFalse(always & trigger,
                         f"a service cannot be both always-on and trigger-started: {always & trigger}")

    def test_policy_values_reach_the_result(self):
        # M11 survivor: assigning $null instead of $props.$name left every policy
        # field permanently unset, and the test only checked the NAMES appeared.
        fn = self.code_only(self._fn())
        self.assertRegex(fn, r"\$result\.\$name\s*=\s*\$props\.\$name",
                         "the policy value must be copied from the registry property, not a constant")

    def test_destructive_remediation_is_named_as_gated(self):
        fn = self._fn()
        self.assertIn("gated human action", fn,
                      "the destructive delete path must be described as gated, not automatic")

    def test_policy_values_are_not_written_back(self):
        # R-0014 warns that editing policy keys directly is reverted by the next
        # sync and hides the real misconfiguration. This detector must not try.
        fn = self.code_only(self._fn())
        for forbidden in ("Set-ItemProperty", "New-ItemProperty", "Remove-ItemProperty", "reg add"):
            self.assertNotIn(forbidden, fn, f"writes policy: {forbidden}")

    def test_dsregcmd_is_never_invoked(self):
        fn = self.code_strings_stripped(self._fn())
        self.assertNotIn("dsregcmd", fn, "the detector must not invoke dsregcmd (V-105)")


if __name__ == "__main__":
    unittest.main()

class MdmPushTaskTest(_PsFunctionAssertions):
    """S1-05: the push task result must be classified by VALUE, never by zero-ness.

    The contract warns that 0x82AC0204 means 'queued', and the warning is easy
    to "satisfy" in a way that does not work: a detector that tests
    `-ne 0 -and -ne 0x82AC0204` still calls the next unknown OMA-DM code a
    failure. R-0017 is the reason the classifier has an UNRECOGNISED bucket and
    a sourced table, so these tests bind to the classification logic rather than
    to the presence of a constant.
    """

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        self.fn = self._fn()

    def _fn(self):
        i = self.src.index("function Get-MdmPushTaskState")
        return self.src[i:i + self.src[i:].index("\nfunction ", 10)]

    def _classifier(self):
        i = self.src.index("function Get-MdmTaskResultClass")
        return self.src[i:i + self.src[i:].index("\nfunction ", 10)]

    def test_queued_code_is_defined_and_documented_as_not_a_scheduler_code(self):
        # The CONSTANTS are declared at file scope, above the functions; the
        # first draft of this test sliced the classifier body and then asserted
        # a file-level declaration inside it, which fails for the right reason
        # but for the wrong author (fixed 2026-12-04).
        # findall(...)[-1], not index(): a mutation that APPENDS a second
        # declaration is executed by PowerShell while index() reads the first,
        # so the guard passes on the original and the file runs the mutant
        # (same trap as PB-0060's M4, and M16 reproduced it here 2026-12-04).
        decls = re.findall(r"^\$script:OmadmQueuedResult\s*=\s*\[uint32\](0x[0-9A-Fa-f]+)", self.src, re.MULTILINE)
        self.assertEqual(len(decls), 1,
                         f"$script:OmadmQueuedResult must be declared exactly once, found {decls}")
        self.assertEqual(decls[-1].upper(), "0X82AC0204")
        k = self.src[self.src.index("$script:OmadmQueuedResult"):self.src.index("function Get-MdmTaskResultClass")]
        self.assertRegex(k, r"\$script:OmadmQueuedResult\s*=\s*\[uint32\]0x82AC0204",
                         "the queued value must be pinned verbatim, not matched by range")
        # The whole finding: 0x82AC0204 is absent from the Task Scheduler table
        # because every SCHED_S_ constant begins 0x0004. If someone 'tidies' the
        # comment away, the next reader re-introduces the non-zero test.
        # The scheduler's own queued code must be IN THE TABLE, distinct from
        # the OMA-DM value above; if the two ever merge, the table has quietly
        # accepted a code Microsoft does not publish.
        self.assertRegex(k, r"0x00041325\s*=\s*'QUEUED'",
                         "SCHED_S_TASK_QUEUED (0x00041325) must be a table row, not a comment")
        self.assertRegex(k, r"0x00041325[^\n]*not 0x82AC0204",
                         "the table must say which queued value it is NOT")
        # The queued branch must compare against the CONSTANT. Comparing the
        # masked value to a bare literal (or to 0) is a mutation that keeps every
        # other assertion true while the documented code stops being recognised.
        self.assertRegex(self.code_only(self._classifier()),
                         re.escape("if ($u -eq $script:OmadmQueuedResult)"),
                         "the queued verdict must be keyed on the constant, not a literal")

    def test_result_is_masked_before_comparison(self):
        # LastTaskResult is Int32; 0x82AC0204 arrives as -2102656508. Comparing
        # the signed value to an unsigned constant silently never matches, and
        # the detector would then report the healthy code as UNRECOGNISED - a
        # quieter failure than calling it broken, but still wrong.
        k = self._classifier()
        self.assertRegex(k, r"\$u\s*=\s*\[uint32\]\s*\(\s*\$Code\s*-band\s*0xFFFFFFFF\s*\)",
                         "the code must be masked to 32 bits before it is compared")

    def test_failure_requires_a_sourced_table_not_a_nonzero_test(self):
        rhs = self.probe_literal_rhs(self._classifier(), "FailurePerSourcedTable")
        self.assertIn("MENROLL-ERROR", rhs,
                      "failure must be asserted only for the MENROLL family, whose codes "
                      "come from Microsoft's published table")
        for bad in ("-ne 0", "-gt 0", "-lt 0", "-ne $null"):
            self.assertNotIn(bad, rhs, f"a zero-ness test is not a classification: {bad}")

    def test_unknown_oma_dm_code_is_not_reported_as_failure(self):
        # code_strings_stripped() blanks every literal, so searching the
        # stripped text for a VERDICT NAME can never succeed - the first draft
        # did exactly that and proved nothing (fixed 2026-12-04). Ask the
        # structure instead: which verdict does each elseif branch assign?
        fn = self.code_only(self._classifier())
        # Built by concatenation on purpose: in a RAW string "\\$" is an
        # escaped backslash followed by an end-of-string anchor, not a literal
        # dollar, so the hand-written pattern below silently matched nothing and
        # the test passed vacuously on an empty dict (found 2026-12-04).
        pat = (re.escape("elseif (($u -band $script:ResultFamilyMask) -eq $script:")
               + r"(\w+)\) \{\s*\$family = '([^']*)'\s*\$verdict = '([^']*)'")
        branches = re.findall(pat, fn)
        got = {const: (fam, verdict) for const, fam, verdict in branches}
        self.assertIn("OmadmResultPrefix", got, "the OMA-DM family branch must exist")
        self.assertEqual(got["OmadmResultPrefix"][1], "OMADM-UNRECOGNISED",
                         "an undocumented OMA-DM code gets its own verdict")
        self.assertEqual(got["MenrollResultPrefix"][1], "MENROLL-ERROR",
                         "only the published MENROLL family carries the failure verdict")
        self.assertNotEqual(got["OmadmResultPrefix"][1], got["MenrollResultPrefix"][1],
                            "the OMA-DM family must not borrow the MENROLL failure verdict")


    def test_registration_family_is_not_folded_into_enrollment(self):
        # 0x8019xxxx is MREGISTER_* (facility 0x19), NOT MENROLL_* (0x18) - R-0018.
        # Before this test both branches were absent, so 0x80190190 fell through
        # to the ACTION branch: a real HRESULT in a known family was reported as
        # a program exit code, which sends the reader to the wrong docs.
        fn = self.code_only(self._classifier())
        # The CONSTANT is file-scope; only the branch is inside the function body.
        # re.escape on a file-scope declaration and searching the sliced body was
        # the same mistake as the queued-constant test earlier this turn - fixed
        # here before it cost another cycle.
        # Plain substring: re.escape() output contains literal backslashes and
        # assertIn does NOT unescape them, so escaping here searched the file for
        # "\$script:..." and could never match (2026-12-04).
        self.assertIn("$script:MregisterResultPrefix = [uint32]0x80190000", self.src,
                      "the registration facility must have its own sourced constant")
        pat = (re.escape("(($u -band $script:ResultFamilyMask) -eq $script:")
               + r"(\w+)\) \{\s*\$family = '([^']*)'\s*\$verdict = '([^']*)'")
        got = {c: (f, v) for c, f, v in re.findall(pat, fn)}
        self.assertIn("MregisterResultPrefix", got, "the MREGISTER branch must exist")
        self.assertEqual(got["MregisterResultPrefix"][1], "MREGISTER-UNRECOGNISED",
                         "an undocumented facility-0x19 value must not be given a name")
        self.assertNotEqual(got["MregisterResultPrefix"][0], got["MenrollResultPrefix"][0],
                            "registration and enrollment are different facilities")
        self.assertEqual(got["MenrollResultPrefix"][1], "MENROLL-ERROR",
                         "the enrollment failure verdict must survive the new branch")

    def test_unknown_high_bit_code_is_not_called_an_action_exit_code(self):
        # R-0019: LastTaskResult carries the action's exit code when the
        # scheduler ran it, so a high-bit code is an HRESULT from somewhere the
        # field cannot name. Calling it ACTION-NONZERO is a wrong-docs bug.
        fn = self.code_only(self._classifier())
        tail = fn[fn.index("$family = 'ACTION'"):]
        self.assertIn("HRESULT-UNRECOGNISED", tail,
                      "an unknown high-bit code needs its own verdict")
        self.assertLess(tail.index("HRESULT-UNRECOGNISED"), tail.index("ACTION-NONZERO"),
                        "the high-bit test must precede the action-exit-code verdict, "
                        "or the HRESULT branch is unreachable")
        self.assertRegex(tail, r"\$u -ge \[uint32\]0x80000000",
                         "the split must be on the documented high-bit boundary")

    def test_contract_error_code_defects_are_pinned(self):
        # The contract lists 0x8018000a and 2149056522 as DIFFERENT codes with
        # DIFFERENT meanings; they are the same integer. And it labels
        # 0x80180014 "Device Association Tag is not valid", while Microsoft
        # defines that value as MENROLL_E_DEVICENOTSUPPORTED. Test, not prose,
        # so a future turn cannot quietly re-import the contract's readings.
        self.assertEqual(2149056522, 0x8018000A,
                         "the contract's two codes are one code; any table keyed on "
                         "both would report one condition twice")
        menroll = json.loads((ROOT / "agent" / "RESEARCH.jsonl").read_text(encoding="utf-8")
                             .splitlines()[0] if False else
                             [l for l in (ROOT / "agent" / "RESEARCH.jsonl").read_text(encoding="utf-8").splitlines()
                              if json.loads(l)["id"] == "R-0018"][0])
        blob = menroll["claim"]
        self.assertIn("DEVICENOTSUPPORTED = 0x80180014", blob.replace("MENROLL_E_", ""),
                      "0x80180014's documented name must be recorded verbatim")
        # The PoC must not ship the contract's invented meaning - and this scan
        # deliberately runs over the RAW source, comments included. Stripping
        # comments (as the forbidden-API scans must) hides exactly the place a
        # false claim lives: prose. Mutation N7 put the claim in a comment and
        # survived every stripped scan (2026-12-04). A genuine retraction is
        # still allowed, the way the Type-14 guard allows one.
        for line in self.src.splitlines():
            if "0x80180014" in line and "Device Association Tag" in line:
                # NOT an allowance for the word "not": "is NOT valid" is the
                # claim itself, and a first draft accepted it because "not"
                # appeared inside it. Only an explicit retraction marker passes.
                self.assertTrue(re.search(r"retract|unsourced|do not cite|not documented|"
                                          r"never documented|contract (lists|says|claims)",
                                          line, re.I),
                                f"the contract's unsourced meaning for 0x80180014 "
                                f"reappeared as fact: {line.strip()[:110]}")

    def test_no_management_verb_anywhere_in_the_detector(self):
        code = self.code_strings_stripped(self.fn)
        for forbidden in ("Start-ScheduledTask", "Stop-ScheduledTask", "Register-ScheduledTask",
                          "Unregister-ScheduledTask", "Set-ScheduledTask", "schtasks",
                          "deviceenroller", "omadmclient", "Set-Service", "Start-Service",
                          "Stop-Service", "sc.exe", "Set-ItemProperty", "New-Item"):
            self.assertNotIn(forbidden, code, f"the push detector must not {forbidden}")

    def test_task_inventory_is_scoped_to_the_enrollment_folders(self):
        fn = self.code_only(self.fn)
        self.assertRegex(fn, r"Get-ScheduledTask\s+-TaskPath\s+\$script:EnterpriseMgmtTaskRoot",
                         "the scan must be scoped to EnterpriseMgmt, or every task on the box matches")
        self.assertIn("$script:EnterpriseMgmtQueueRoot", fn,
                      "the queue folder is the corroborating observable for a queued push")

    def test_absent_tasks_are_given_a_cause_or_left_explicitly_unexplained(self):
        # The dangerous middle is "no task, no comment": an absence with no
        # explanation reads as a clean bill of health.
        # The derivation lives in the IF CONDITIONS, not in the assignment
        # right-hand sides - those are just three string literals. A first draft
        # searched the RHS list and so could never pass (fixed 2026-12-04).
        # Each consequence must be gated on the service read, so that a fixed
        # string can never be emitted for a service state nobody measured.
        fn = self.code_only(self.fn)
        gates = re.findall(r"if \(([^\n]*)\)\s*\{\s*\$result\.TasksAbsentCause\s*=\s*'([^']+)'", fn)
        self.assertGreaterEqual(len(gates), 2, "attribution must be a chain, not one guess")
        for cond, cause in gates:
            self.assertTrue("PushServiceDisabled" in cond or "PushServicePresent" in cond
                            or "EnrollmentFolders" in cond,
                            f"cause {cause} is not gated on anything measured (cond: {cond.strip()})")
        # Cause and condition must ALSO be paired correctly. Both causes are
        # service-related strings, so a mutation that swaps them satisfies the
        # loop above while telling the operator the opposite of the truth - the
        # same class of error as rewording a caveat (M2, PB-0060).
        pairs = dict((cause, cond.strip()) for cond, cause in gates)
        self.assertIn("PushServiceDisabled -eq $true", pairs.get("SERVICE-DISABLED", ""),
                      "SERVICE-DISABLED must require a measured Disabled start type")
        self.assertIn("PushServicePresent -eq $false", pairs.get("SERVICE-MISSING", ""),
                      "SERVICE-MISSING must require a measured absent service")
        # A cause is only honest when the tasks are genuinely absent AND the
        # scan actually ran; an unloadable module must not manufacture a cause.
        self.assertRegex(self.code_only(self.fn),
                         r"PushTaskCount -eq 0 -and \$result\.ScheduledTasksAvailable",
                         "cause attribution must require an absence that was actually observed")
        self.assertIn("'SERVICE-DISABLED'", self.code_only(self.fn),
                      "a disabled dmwappushservice must be named as the cause it is")
        self.assertIn("'SERVICE-MISSING'", self.code_only(self.fn),
                      "a missing service is recorded by Intune as a failed start-type change (R-0016)")

    def test_absent_task_is_stated_to_be_non_evidence(self):
        # Both directions of the wrong inference are already in this repo's
        # history (PB-0058): absence of a witness is not evidence of health, and
        # presence of a witness is not proof the channel works.
        self.assertRegex(self.code_only(self.fn), r"NOT evidence of a working",
                         "an absent task must be labelled non-evidence in the code, not only in docs")

    def test_every_cause_has_an_operator_explanation(self):
        # A cause that is computed but never explained is a label with no
        # meaning in the output: the operator sees "absentCause=SERVICE-DISABLED"
        # and nothing that tells them what it implies. Renaming the switch case
        # is a perfectly plausible edit and nothing above notices it - mutation
        # M7 survived until this test (2026-12-04).
        fn = self.code_only(self.fn)
        causes = set(re.findall(r"\$result\.TasksAbsentCause\s*=\s*'([A-Z-]+)'", fn))
        self.assertGreaterEqual(len(causes), 3, "the three attribution branches must exist")
        switch = fn[fn.index("switch ($result.TasksAbsentCause)"):]
        explained = set(re.findall(r"^\s+'([A-Z-]+)'\s*\{", switch, re.MULTILINE))
        self.assertEqual(causes, explained,
                         f"cause(s) {sorted(causes - explained)} are emitted with no explanation")

    def test_service_is_three_valued_not_two(self):
        # PushServiceDisabled must be $null when the start type is unreadable.
        # A naive `= ($_.StartType -eq 'Disabled')` on a $null start type yields
        # $false, which asserts 'not disabled' about something never read.
        fn = self.code_only(self.fn)
        self.assertNotRegex(fn, r"\$result\.PushServiceDisabled\s*=\s*\(\s*\$svc\.StartType\s+-eq",
                            "reading the start type off $svc skips the null guard")
        self.assertRegex(fn, r"else\s*\{\s*\$result\.PushServiceDisabled\s*=\s*\$null\s*\}",
                         "an unreadable start type must be $null, not 'not disabled'")
        # The branch existing is not the same as the branch being reachable.
        # Mutating the condition to $true leaves the else present but dead, and
        # every assertion above still passes - found by mutation 2026-12-04.
        self.assertRegex(fn, re.escape("if ($null -ne $result.PushServiceStartType)"),
                         "the three-valued guard must test the start type for null")

    def test_missing_scheduledtasks_module_is_unknown_not_absent(self):
        fn = self.code_only(self.fn)
        self.assertRegex(fn, r"Get-Command\s+-Name\s+Get-ScheduledTask\s+-ErrorAction\s+SilentlyContinue",
                         "module availability must be probed, not assumed")
        # Probing and then discarding the probe is worse than not probing: the
        # field would read $true while the module is absent. Mutation M10
        # replaced the derivation with a literal and survived until 2026-12-04.
        rhs = self.probe_rhs(self.fn, "ScheduledTasksAvailable")
        self.assertIn("$taskCmd", rhs, "the availability field must derive from the probe result")
        # The probe is written null-first ($null -ne $taskCmd), so accept the
        # comparison in either order. A first draft demanded "test -ne $null"
        # and failed on correct code (2026-12-04).
        self.assertRegex(rhs, r"\$null\s+-ne\s+\$taskCmd|\$taskCmd\s+-ne\s+\$null|\[bool\]",
                         "the probe result must be tested, not assumed")
        self.assertIn("ScheduledTasks module unavailable", self.fn,
                      "an unloadable module must be reported UNKNOWN in the operator-visible note")

    def test_constants_carry_provenance(self):
        for line in self.src.splitlines():
            if re.search(r"\$script:(EnterpriseMgmt|MdmPushServiceName|Omadm|Menroll|TaskSched|ResultFamily)\w*\s*=", line):
                if line.strip().startswith("#"):
                    continue
                self.assertIn("# SRC: R-00", line, f"unsourced MDM constant: {line.strip()[:90]}")

    def test_every_row_of_the_scheduler_table_is_sourced(self):
        # A table is a declaration: every entry needs provenance, or an entry
        # can be invented by anyone who edits the hash. Mirrors the rule the
        # enrollment-type table already obeys.
        start = self.src.index("$script:TaskSchedResultTable")
        table = self.src[start:self.src.index("}", start)]
        rows = [l for l in table.splitlines() if re.match(r"\s*0x[0-9A-Fa-f]{8}\s*=", l)]
        self.assertGreaterEqual(len(rows), 10, "the scheduler table must enumerate the documented codes")
        for line in rows:
            self.assertIn("# SRC: R-0017", line, f"unsourced scheduler constant: {line.strip()[:80]}")

    def test_detector_is_wired_into_the_live_s1_path(self):
        branch = self.src[self.src.index("'S1' {"):self.src.index("'S5' {")]
        self.assertIn("Get-MdmPushTaskState", branch, "S1-05 has no detector if it is never called")
        # A fixture replay cannot carry a live task result, so the call must be
        # guarded - otherwise a replayed run prints live-looking task data.
        guard = branch[branch.index("Get-MdmPushTaskState") - 400:branch.index("Get-MdmPushTaskState")]
        self.assertIn("EnrollmentFixturePath", guard,
                      "the push read must be skipped on a fixture replay and say so")

class EnrollmentTaskProbeTest(_PsFunctionAssertions):
    """S1-04: the per-GUID EnterpriseMgmt task probe.

    The row had no test, and writing one found two defects in the shipped code:
    a hardcoded task path where a # SRC: constant existed, and
    -ErrorAction SilentlyContinue INSIDE the try, which made the catch
    unreachable so a failed enumeration reported "no task installed".
    """

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")

    def _inv(self):
        i = self.src.index("function Get-EnrollmentInventory")
        return self.src[i:i + self.src[i:].index("\nfunction ", 10)]

    def test_the_sourced_constant_is_used_not_a_literal_copy(self):
        # Traceability (§4.4) only works if the constant is actually referenced.
        # A literal copy in the body looks sourced and is not.
        fn = self._inv()
        self.assertIn("Get-ScheduledTask -TaskPath $script:EnterpriseMgmtTaskRoot", fn)
        self.assertIn("$script:EnterpriseMgmtTaskRoot  = '\\Microsoft\\Windows\\EnterpriseMgmt\\'", self.src)
        # The literal may appear ONLY in its own definition lines.
        lit = "'\\Microsoft\\Windows\\EnterpriseMgmt\\'"
        self.assertEqual(self.src.count(lit), 1,
                         "a literal copy of the task path survives outside the sourced constant")

    def test_enumeration_failure_is_unknown_not_absent(self):
        # The defect: SilentlyContinue inside try => empty array => $false, so
        # an unreadable task store read as "no task installed" (R-0030).
        fn = self._inv()
        self.assertIn("-ErrorAction Stop", fn[fn.index("Get-ScheduledTask -TaskPath $script:EnterpriseMgmtTaskRoot"):][:120],
                      "the enumeration must be able to throw, or the catch below is dead code")
        # The call must not carry a silencing switch.
        call = fn[fn.index("$t = @(Get-ScheduledTask"):]
        call = call[:call.index("}")]
        self.assertNotIn("SilentlyContinue", call,
                         "SilentlyContinue inside the try makes the catch unreachable")
        # And the catch must leave it three-valued.
        catch = fn[fn.index("$t = @(Get-ScheduledTask"):]
        catch = catch[:catch.index("$taskPresent.Count") if "$taskPresent.Count" in catch else catch.index("$mmpc = ")]
        self.assertIn("$taskPresent = $null", catch,
                      "an unreadable task store must stay null, never become false")

    def test_cmdlet_absent_is_also_null(self):
        # The branch the row named: no ScheduledTasks module is UNKNOWN, not
        # "no task". $taskPresent starts null and is only set inside the guard.
        fn = self._inv()
        self.assertIn("$taskPresent = $null", fn)
        guard = fn[fn.index("$taskPresent = $null"):]
        guard = guard[:guard.index("$mmpc = ")]
        self.assertIn("if ($null -ne $taskCmd)", guard,
                      "the probe must be guarded on the cmdlet's existence")


class DeclaredConfigurationTest(_PsFunctionAssertions):
    """S1-07: the Declared Configuration half of the MMP-C channel.

    R-0029 documents the RefreshInterval URI and the 4-hour default, so the row
    can state the INTENT. It documents no on-device location for the EFFECTIVE
    interval, so the applied cadence stays UNKNOWN - the distinction this class
    exists to pin.
    """

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        self.fn = self._fn()

    def _fn(self):
        i = self.src.index("function Get-MmpcChannelState")
        return self.src[i:i + self.src[i:].index("\nfunction ", 10)]

    def test_refresh_uri_is_the_documented_one(self):
        self.assertRegex(
            self.src,
            r"\$script:DcRefreshIntervalUri\s*=\s*'\./Device/Vendor/MSFT/DeclaredConfiguration/ManagementServiceConfiguration/RefreshInterval'")
        self.assertRegex(self.src, r"\$script:DcRefreshDefaultHours\s*=\s*4\b")

    def test_intent_and_effect_are_separate_fields(self):
        # The whole trap of this row: a documented URI is not a measured value.
        self.assertIn("DcRefreshUri            = $script:DcRefreshIntervalUri", self.fn)
        self.assertIn("$result.DcRefreshAppliedValue = $null", self.fn)
        self.assertNotRegex(self.fn, r"\$result\.DcRefreshAppliedValue\s*=\s*\$(?!null)",
                            "the applied cadence must never be asserted from a documented default")
        self.assertIn("CONFIGURATION INTENT", self.fn)
        self.assertIn("the applied cadence is UNKNOWN", self.fn)

    def test_partial_read_stays_true_because_half_the_channel_is_unread(self):
        self.assertIn("$result.IsPartialRead = $true", self.fn)
        self.assertNotIn("$result.IsPartialRead = $false", self.fn)

    def test_the_registry_field_is_named_for_what_it_measures(self):
        # It tested a registry key while being called ...TaskFolderPresent.
        self.assertIn("LinkedGuidKeyPresent", self.fn)
        self.assertNotIn("MmpcTaskFolderPresent", self.fn)
        self.assertIn("$result.LinkedGuidKeyPresent = [bool](Test-Path -LiteralPath $linkedGuidKey)", self.fn)


class RogueDeviceArtifactTest(_PsFunctionAssertions):
    """S1-17: rogue-device / device-code tooling artifacts.

    R-0027/R-0028 give filename defaults but NOT a location: both tools write
    relative to their working directory, so the search space is unbounded. The
    guards below pin the three things that follow: signature not extension, no
    content ever read, and a negative result scoped in words.
    """

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        self.fn = self._fn()

    def _fn(self):
        i = self.src.index("function Get-RogueDeviceArtifactSurface")
        return self.src[i:i + self.src[i:].index("\nfunction ", 10)]

    def test_signatures_are_the_first_party_tool_defaults(self):
        # Each one is a tool's documented default filename, not a guess.
        for name in ('.roadtools_auth', 'roadtx.prt', 'database.db'):
            self.assertIn(f"Name = '{name}'", self.src,
                          f"signature {name} missing - the whole discrimination rests on these")
        # Bound each to its tool so attribution cannot drift.
        self.assertRegex(self.src, r"Name = '\.roadtools_auth';\s+Tool = 'roadtx'")
        self.assertRegex(self.src, r"Name = 'database\.db';\s+Tool = 'GraphSpy'")
        # Attribution must be copied from the matched signature. Replacing it
        # with a constant keeps every file and loses the only field that says
        # WHICH tool left it (P12).
        self.assertIn("Tool       = $sig.Tool", self.fn)
        self.assertIn("ArtifactKind = $sig.Kind", self.fn)

    def test_extension_alone_is_not_a_signature(self):
        # The contract's .json/.pfx list is NOT implemented: those extensions are
        # ordinary admin files. .pem/.key survive only as the roadtx defaults.
        code = self.code_only(self.src)
        self.assertNotIn("'*.json'", code, "json is not a tool signature")
        self.assertNotIn("'*.pfx'", code, "pfx is not a tool signature")

    def test_unsourced_device_names_are_not_shipped(self):
        # GraphSpy-Device is sourced; the others in the contract's L1 register
        # are not, and an operator will trust a name list. Assert the exclusion.
        self.assertIn("$script:RogueDeviceNameDefaults = @('GraphSpy-Device')", self.src)
        for unsourced in ('iAuthFlow-Device', 'MH-[0-9A-F]', 'DESKTOP-'):
            self.assertNotIn(unsourced, self.code_only(self.src),
                             f"unsourced device name shipped as a constant: {unsourced}")
        self.assertIn("§7.4 forbids shipping an L1 claim", self.src)

    def test_content_is_never_read(self):
        # These files are live credential stores. Metadata only.
        code = self.code_only(self.fn)
        for forbidden in ("Get-Content", "ReadAllBytes", "ReadAllText", "Import-Csv",
                          "ConvertFrom-Json", "OpenRead", "sqlite", "Select-String"):
            self.assertNotIn(forbidden, code,
                             f"reads credential material instead of hashing it: {forbidden}")
        self.assertIn("ContentRead = $false", self.fn)
        self.assertIn("Get-FileHash", self.fn)

    def test_a_clean_result_is_scoped_to_the_roots_actually_searched(self):
        # The load-bearing sentence. Unbounded search space + confident negative
        # is the failure mode this row exists to avoid.
        self.assertIn("NOT IN THE ROOTS SEARCHED, which is not the same as no artifacts", self.fn)
        self.assertIn("the location is unbounded", self.fn)
        # IsPartialRead must stay true: a named-root scan is never complete.
        self.assertIn("$result.IsPartialRead = $true", self.fn)
        self.assertIn("LocationIsUnbounded   = $true", self.fn)
        self.assertNotRegex(self.fn, r"\$result\.IsPartialRead = \$false")

    def test_scan_is_bounded_and_skips_unsafe_roots(self):
        # Depth-bounded so this is an inventory, not a filesystem crawl, and a
        # wildcard-bearing root must not widen -Filter into a pattern.
        # The value, not the token: -Depth 20 also "contains -Depth".
        self.assertRegex(self.fn, r"-Depth 2(?![0-9])")
        self.assertNotRegex(self.fn, r"-Depth (?:[3-9]|[1-9][0-9])",
                            "the scan is an inventory, not a filesystem crawl")
        self.assertIn("$result.RootsSkipped += $root", self.fn)
        self.assertIn("$badChars = @('[', ']', '{', '}')", self.fn)

    def test_graphspy_state_directory_is_checked_even_without_the_database_file(self):
        # The directory is specific where the file inside it is not, so it is
        # checked directly. P13 deleted the whole branch and nothing failed.
        self.assertIn("$gspy = Join-Path $root $script:GraphSpyStateSuffix", self.fn)
        self.assertIn("if (Test-Path -LiteralPath $gspy) {", self.fn)
        gspy = self.fn[self.fn.index("if (Test-Path -LiteralPath $gspy) {"):]
        # Slice to the closing brace LINE, not the first newline: the body is on
        # the following lines and a one-line slice asserts nothing (found by
        # running the guard against the real source).
        gspy = gspy[:gspy.index("'GraphSpy'") + len("'GraphSpy'")]
        self.assertIn("'GraphSpy'", gspy, "the branch must attribute to GraphSpy")
        self.assertIn("presence of the directory is itself the finding", self.fn)

    def test_remediation_order_is_cloud_after_local_hash(self):
        # Deleting the file does not invalidate the token it held.
        self.assertIn("deleting the local file does not invalidate the token it held", self.fn)
        self.assertIn("revoke sessions and reset credentials", self.fn)

    def test_detector_is_read_only(self):
        code = self.code_only(self.fn)
        for forbidden in ("Remove-Item", "Move-Item", "Copy-Item", "Set-Content", "Out-File"):
            self.assertNotIn(forbidden, code, f"mutates evidence: {forbidden}")


class ProvisioningSurfaceTest(_PsFunctionAssertions):
    """S1-16: provisioning packages and the MDM diagnostic channel.

    R-0024 makes the four folders nameable (Microsoft documents them) while
    R-0026 makes the PackageLocations tree NOT nameable (undocumented, one
    source). R-0025 gives two event IDs a published meaning and nothing else.
    Every guard below pins one of those three limits.
    """

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        self.fn = self._fn()

    def _fn(self):
        i = self.src.index("function Get-ProvisioningSurface")
        return self.src[i:i + self.src[i:].index("\nfunction ", 10)]

    def test_only_documented_folders_are_named(self):
        # Each folder is bound to a literal, and the role travels with it so a
        # caller cannot lose the distinction between "applied every boot" and
        # "processed in background" (deleting the Role key is mutation P3).
        for path, role in (
            ("C:\\Recovery\\Customizations", "applied-by-engine-each-boot"),
            ("C:\\ProgramData\\Microsoft\\Provisioning", "processed-in-background-past-OOBE"),
            ("Provisioning\\Packages", "system-context-apply-location"),
            ("C:\\Windows\\Provisioning", "image-provisioning-location"),
        ):
            self.assertIn(path, self.src, f"documented folder missing: {path}")
            self.assertIn(f"Role = '{role}'", self.src,
                          f"folder {path} lost its engine role, which decides whether it is a boot re-apply surface")

    def test_the_undocumented_package_locations_tree_is_never_read(self):
        # R-0026: undocumented, single non-Microsoft source, L1 -> record only.
        # A detector that read it would be guessing at a persistence surface.
        code = self.code_only(self.src)
        self.assertNotIn("PackageLocations", code,
                         "the undocumented Provisioning\PackageLocations tree must not be read (R-0026)")
        # And the refusal must be stated, not merely absent from code.
        self.assertIn("UNDOCUMENTED", self.src)
        self.assertIn("R-0026", self.src)

    def test_engine_role_decides_the_boot_reapply_count(self):
        # The discriminating computation: only the boot folder increments it.
        self.assertIn("if ($f.Role -eq 'applied-by-engine-each-boot') { $result.RecoveryPackageCount = $found.Count }",
                      self.fn)
        self.assertIn("-Filter ('*' + $script:ProvisioningPackageExtension)", self.fn,
                      "the engine globs *.ppkg; matching anything else invents packages")
        self.assertIn("-File -Force", self.fn,
                      "a package in a hidden folder is still applied by the engine")

    def test_background_apply_risk_is_derived_not_constant(self):
        self.assertIn("$bg = @($result.Packages | Where-Object { $_.EngineRole -eq 'processed-in-background-past-OOBE' })",
                      self.fn)
        self.assertIn("$result.BackgroundApplyRisk = ($bg.Count -gt 0)", self.fn)

    def test_engine_role_travels_from_folder_into_each_package_record(self):
        # P3: role -> package record is what makes the where-it-came-from
        # question answerable per file. Asserting only that the FOLDER table has
        # Role keys left the wiring mutation alive; the assignment is the guard.
        self.assertIn("EngineRole = $f.Role", self.fn)
        self.assertNotIn("EngineRole = $f.Path", self.fn)

    def test_channel_is_the_documented_admin_channel_not_the_debug_one(self):
        # P13: the Debug channel is disabled by default and is NOT the one that
        # logs by default. Only the Admin channel may be named (R-0025).
        self.assertRegex(
            self.src,
            r"\$script:MdmDiagnosticChannel\s*=\s*'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin'")
        self.assertNotIn("/Debug", self.src,
                         "the Debug channel is off by default and must not be read as the primary source")

    def test_only_two_event_ids_carry_a_published_meaning(self):
        # R-0025. Swapping either constant inverts the reading.
        self.assertRegex(self.src, r"\$script:MdmDiagEnrollSucceeded\s*=\s*75\b")
        self.assertRegex(self.src, r"\$script:MdmDiagEnrollFailed\s*=\s*76\b")
        self.assertIn("$result.UnrecognisedEventIds = @($ids |", self.fn)
        # The exclusion must name BOTH documented IDs, or recognised IDs leak
        # into the unrecognised list.
        excl = self.fn[self.fn.index("$result.UnrecognisedEventIds = @($ids |"):]
        excl = excl[:excl.index("Sort-Object -Unique")]
        self.assertIn("$_ -ne $script:MdmDiagEnrollSucceeded", excl)
        self.assertIn("$_ -ne $script:MdmDiagEnrollFailed", excl)

    def test_never_triggered_is_a_third_state_not_a_failure(self):
        # Microsoft documents that no 75 and no 76 means autoenrollment never
        # ran. Collapsing that into "failed" is the whole trap of this row.
        self.assertIn("$result.AutoEnrollNeverRan = (($result.AutoEnrollSucceeded + $result.AutoEnrollFailed) -eq 0)",
                      self.fn)
        self.assertIn("never having TRIGGERED", self.fn)
        self.assertIn("not as a failure and not as success", self.fn)

    def test_a_dead_channel_cannot_report_an_empty_but_healthy_log(self):
        # P10: reporting present=true with zero records turns "could not read"
        # into "read it, nothing there". The catch must not set presence TRUE,
        # and the verdict text must say UNKNOWN.
        catch = self.fn[self.fn.index("catch {\n            # A channel that does not exist"):]
        catch = catch[:catch.index("if ($result.EventChannelPresent")]
        self.assertIn("$result.EventChannelPresent = $false", catch)
        self.assertNotIn("$result.EventRecordCount", catch,
                         "a failed channel read must not write a record count")

    def test_in_dead_channel_it_is_unknown_not_empty(self):
        # A channel that cannot be read is UNKNOWN. Only "No events were found"
        # is zero records; any other error must not become a zero.
        self.assertIn("if ($_.Exception.Message -match 'No events were found') { $ids = @() }", self.fn)
        self.assertIn("MDM history is UNKNOWN, not empty", self.fn)
        self.assertIn("$result.EventChannelPresent = [bool]$log.IsEnabled", self.fn)

    def test_event_messages_are_never_read(self):
        # §17.2: messages embed OMA-URI values, tenant ids and error text. Only
        # metadata and IDs leave this function.
        code = self.code_only(self.fn)
        # $_.Exception.Message is a diagnostic string, not event body content,
        # so a bare "Message" ban would fail on the error path itself. What must
        # not appear is a read of the EVENT RECORD's message or property bag.
        for forbidden in (".Properties", "ToXml()", "Get-WinEventData",
                          "$_.Message", "$evt.Message", "-ExpandProperty Message"):
            self.assertNotIn(forbidden, code,
                             f"reads event body content, not metadata: {forbidden}")
        # The record projection must keep ID only.
        self.assertIn("[int]$_.Id", self.fn)

    def test_partial_read_is_derived_from_a_real_condition(self):
        # Both failure modes count: an unreadable channel, or every folder
        # absent (nothing was actually inspected).
        self.assertIn("$result.IsPartialRead = [bool](($null -ne $result.EventReadError) -or ($result.FoldersAbsent -eq $result.FoldersChecked))",
                      self.fn)
        self.assertIn("IsPartialRead         = $true", self.fn)

    def test_absence_is_never_worded_as_a_clean_result(self):
        # P18: the words are the finding here. A zero-package note that says
        # "clean" would hand an operator a verdict the read never supported.
        self.assertIn("absence here is inventory, not a clean bill", self.fn)
        note_text = self.fn[self.fn.index("$bits = @()"):]
        for claim in ("this device is clean", "no packages found: this device"):
            self.assertNotIn(claim, note_text)

    def test_presence_is_not_a_verdict(self):
        self.assertIn("package presence is not itself evidence of hostility", self.fn)
        self.assertIn("Settings > Accounts > Access work or school", self.fn)
        for word in ("malicious", "attacker", "compromised"):
            self.assertNotIn(word, self.code_only(self.fn),
                             f"states a verdict from inventory: {word}")

    def test_detector_is_read_only(self):
        code = self.code_only(self.fn)
        for forbidden in ("Remove-Item", "Remove-ProvisioningPackage", "Set-ItemProperty",
                          "New-ItemProperty", "Add-ProvisioningPackage", "Clear-WinEvent"):
            self.assertNotIn(forbidden, code, f"mutates provisioning state: {forbidden}")


class MdmPushServiceStateTest(_PsFunctionAssertions):
    """S1-11: dmwappushservice, and the two start mechanisms Get-Service cannot see.

    R-0022 is the load-bearing fact: Status plus StartType is an incomplete
    measurement, because DelayedAutoStart and TriggerInfo are separate registry
    facts. R-0023 is the load-bearing restraint: an unquoted ImagePath is a
    CWE-428 candidate only when the space is in the DIRECTORY portion, and a
    candidate is not a vulnerability.
    """

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        self.fn = self._fn()

    def _fn(self):
        i = self.src.index("function Get-MdmPushServiceState")
        return self.src[i:i + self.src[i:].index("\nfunction ", 10)]

    def test_service_key_is_the_services_hive_entry_for_the_service(self):
        # Bind the path to a literal. A typo or a wrong hive fails closed to
        # "not installed", which reports a healthy device as BLOCKED-SERVICE-MISSING.
        self.assertRegex(
            self.src,
            r"\$script:MdmPushServiceRegPath\s*=\s*'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\dmwappushservice'")
        # The root must be the real hive, not a guessed one.
        self.assertRegex(self.src, r"\$script:ServiceRegistryRoot\s*=\s*'HKLM:\\SYSTEM\\CurrentControlSet\\Services'")

    def test_start_codes_are_the_five_documented_values(self):
        fn = self.fn
        for code, name in (("0", "Boot"), ("1", "System"), ("2", "Automatic"),
                           ("3", "Manual"), ("4", "Disabled")):
            self.assertIn(f"{code} = '{name}'", fn,
                          f"Start code {code} must map to {name}, not to a guess")

    def test_delayed_start_only_modifies_an_automatic_service(self):
        # DelayedAutoStart=1 on a Disabled service is true of the value and
        # false of the service. The guard must test Start=2 FIRST.
        self.assertIn('-eq 2) {', self.fn)
        self.assertRegex(
            self.fn,
            r"\$null -ne \$props\.Start -and \[int\]\$props\.Start -eq 2",
            "delayed start must be conditional on Start=2, not read unconditionally")

    def test_trigger_start_comes_from_the_triggerinfo_subkey(self):
        # R-0022: this is the only place trigger start is observable.
        self.assertIn("Join-Path $script:MdmPushServiceRegPath 'TriggerInfo'", self.fn)
        self.assertRegex(self.fn, r"\$result\.TriggerInfoPresent\s*=\s*\$true")
        # The decisive expression, not the token: trigger start OR delayed start
        # is what may put a service to rest. A constant $true here would tell
        # every Stopped service that resting is fine (P4).
        self.assertIn(
            "$canRest = ($result.TriggerInfoPresent -eq $true) -or ($result.DelayedAutoStart -eq $true)",
            self.fn)
        # Delayed start alone must still count, so neither side may be dropped.
        self.assertIn("($result.DelayedAutoStart -eq $true)", self.fn)
        self.assertIn("'PRESENT-EXPECTED-RUNNING'", self.fn,
                      "the no-reason-to-rest verdict must exist, or nothing can be flagged")

    def test_trigger_blob_is_never_parsed(self):
        # Microsoft does not document the on-disk layout, so presence is
        # observable and contents are not. Only the VALUE NAMES may be counted.
        self.assertIn("GetValueNames()", self.fn)
        for forbidden in ("GetValue('", 'GetValue("', "BinaryToString", "BitConverter",
                          "-split '0'", "SERVICE_TRIGGER_TYPE"):
            self.assertNotIn(forbidden, self.fn,
                             f"parses the undocumented trigger blob: {forbidden}")

    def test_unquoted_path_only_matters_when_the_space_is_in_the_directory(self):
        # The discriminating computation: slice to the LAST backslash, then
        # count spaces in what remains. Counting spaces in the WHOLE string -
        # or in the file name - flags every `svchost.exe -k netsvcs` service.
        self.assertIn("$lastSlash = $img.LastIndexOf", self.fn)
        # Literal RHS. `$dirPart = $img` keeps the variable and the substring
        # token present while counting spaces in the FILENAME as well, which
        # flags .exe-with-arguments paths - P1 killed it only after the slice
        # itself was pinned (2026-12-04).
        self.assertIn("$dirPart = $img.Substring(0, $lastSlash)", self.fn)
        self.assertIn("$spaces = @($dirPart -split ' ').Count - 1", self.fn)
        # The quoted branch has to be a real test, not a stub: deleting the
        # condition (P2) left every assertion above satisfied.
        self.assertIn('if ($img -match \'^\\s*"\') {', self.fn)
        quoted = self.fn[self.fn.index('if ($img -match \'^\\s*"\') {'):]
        quoted = quoted[:quoted.index("}")]
        self.assertIn("$result.QuoteState = 'QUOTED'", quoted)
        self.assertIn("$result.HijackCandidateCount = 0", quoted)

    def test_a_space_after_the_executable_is_not_a_candidate(self):
        self.assertIn("'UNQUOTED-NO-DIRECTORY-SPACE'", self.fn)
        self.assertIn("$result.SvcHostHosted = ($img -match '(?i)svchost\\.exe')", self.fn,
                      "svchost hosting must be computed from the ImagePath, not inverted or stubbed")
        # R-0023: MSRC found Defender's own unquoted paths not exploitable, so
        # the detector must not call a quoted-shape candidate a finding.
        self.assertIn("CANDIDATE ONLY", self.fn)

    def test_writability_is_never_measured_or_guessed(self):
        # No ACL read is performed, so no writability claim may be produced.
        self.assertIn("Writability            = 'UNKNOWN'", self.fn)
        # Not "assigned to something other than UNKNOWN" - never assigned. A
        # version that assigns VULNERABLE inside the candidate branch kept the
        # initialiser and survived the narrower check (P10).
        self.assertNotRegex(self.fn, r"\$result\.Writability\s*=",
                            "writability has no measurement behind it and must not be assigned")
        for forbidden in ("Get-Acl", "icacls", "vulnerable"):
            # Code only: the docstring explicitly says it will never use this
            # word, so scanning prose fails on the promise itself.
            self.assertNotIn(forbidden, self.code_only(self.fn),
                             f"claims exploitability without an ACL read: {forbidden}")

    def test_the_image_path_string_is_never_returned(self):
        # A service path can carry a user profile path; §17.2 keeps strings out.
        self.assertNotRegex(self.fn, r"\$result\.ImagePath\s*=\s*\$(img|props)")
        self.assertNotRegex(self.fn, r"ImagePath\s*=\s*\$img")

    def test_missing_key_is_absence_and_unreadable_values_are_unknown(self):
        # The distinction the whole detector turns on: no key = not installed;
        # key present but unreadable = UNKNOWN, never "not disabled".
        self.assertIn("$result.SyncChannelVerdict = 'BLOCKED-SERVICE-MISSING'", self.fn)
        # Must RETURN. Without the return the function continues with $props
        # still $null and falls through to a clean-looking verdict (P7).
        self.assertRegex(
            self.fn,
            r"catch \{\s*#[^\n]*\n\s*\$result\.Note = [^\n]*\n\s*return \$result\s*\n\s*\}",
            "the unreadable-values catch must set UNKNOWN and return, not fall through")
        # Every early return must leave the verdict UNKNOWN or BLOCKED, never
        # the clean-looking PRESENT-* value.
        for lit in ("'BLOCKED-SERVICE-MISSING'", "'UNKNOWN'"):
            self.assertIn(lit, self.fn)
        self.assertNotRegex(self.fn, r"catch \{[^}]*PRESENT-")

    def test_disabled_is_a_blocked_verdict_not_a_clean_one(self):
        self.assertIn("if ($result.StartValue -eq 4) {", self.fn)
        block = self.fn[self.fn.index("if ($result.StartValue -eq 4) {"):]
        block = block[:block.index("elseif")]
        self.assertIn("$result.SyncChannelVerdict = 'BLOCKED-DISABLED'", block)
        self.assertIn("$result.IsPartialRead      = $false", block)

    def test_an_unknown_start_value_is_not_read_as_healthy(self):
        # An UNRECOGNISED Start must not be named 'Automatic', which would read
        # as a healthy channel (P17).
        # An unknown code must fall out of the table as UNRECOGNISED. It must
        # NOT default to a name, and 'Automatic' is the lethal default because
        # it reads as a healthy channel (P17).
        self.assertIn("$startName.ContainsKey($result.StartValue)", self.fn)
        self.assertIn("else { 'UNRECOGNISED' }", self.fn)
        self.assertNotIn("'Automatic' }", self.fn.replace("'Automatic';", ""))
        self.assertIn("elseif ($null -eq $result.StartValue) {", self.fn)

    def test_a_completed_read_clears_partial_but_only_three_ways(self):
        # IsPartialRead defaults $true and is cleared on exactly the three
        # verdicts that rest on a real read. Dropping one clear leaves a fully
        # read channel reported as partial (P18).
        self.assertIn("IsPartialRead          = $true", self.fn)
        # Four: the three measured verdicts plus BLOCKED-SERVICE-MISSING, which
        # is a real answer about the build rather than a failed read.
        self.assertEqual(self.fn.count("$result.IsPartialRead      = $false"), 4,
                         "every measured verdict clears the partial flag; a dropped "
                         "clear reports a completed read as partial")

    def test_detector_is_read_only(self):
        code = self.code_only(self.fn)
        for forbidden in ("Set-ItemProperty", "New-ItemProperty", "Remove-ItemProperty",
                          "Start-Service", "Stop-Service", "Set-Service", "New-Item"):
            self.assertNotIn(forbidden, code, f"modifies the service: {forbidden}")

    def test_push_task_detector_will_not_infer_trigger_start_from_silence(self):
        # The S1-05 defect this row found: the old code concluded "it is
        # trigger-started" from the mere absence of Disabled, with no
        # measurement. It must now consult the registry, and the claim must
        # require PushCanRest = $true.
        push = self.src[self.src.index("function Get-MdmPushTaskState"):]
        push = push[:push.index("\nfunction ", 10)]
        self.assertNotIn("it is trigger-started, so stopped at rest is normal",
                         push, "the unsupported inference is back")
        self.assertIn("$svcReg = Get-MdmPushServiceState", push)
        self.assertIn("$result.PushCanRest = [bool]", push)
        self.assertRegex(push, r"-and \$result\.PushCanRest -eq \$true")

    def test_unknown_trigger_state_is_not_cast_to_false(self):
        # [bool]$null is $false, which would turn "unreadable" into the positive
        # claim "not trigger started". Both fields must be assigned or null.
        push = self.src[self.src.index("function Get-MdmPushTaskState"):]
        push = push[:push.index("\nfunction ", 10)]
        self.assertNotIn("$result.PushTriggerStartKnown = [bool]", push)
        self.assertIn("PushTriggerStartKnown = $svcReg.TriggerInfoPresent", push)


class MdmPolicySurfaceTest(_PsFunctionAssertions):
    """S1-10: the MDM Bridge view of applied policy, and its two blind spots.

    R-0020/R-0021 make this a detector that must argue against its own output:
    the provider silently omits partitions, only bridged CSPs appear at all, and
    Config records the request rather than the outcome. Every guard below pins
    one of those three so a future "simplification" cannot turn a partial read
    into a clean bill of health.
    """

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        self.fn = self._fn()

    def _fn(self):
        i = self.src.index("function Get-MdmPolicySurface")
        return self.src[i:i + self.src[i:].index("\nfunction ", 10)]

    def test_namespace_and_node_paths_are_the_documented_ones(self):
        # A wrong namespace fails closed to "unknown", which is safe; a wrong
        # ParentID path silently mis-sorts Config and Result, which is not.
        self.assertIn("root\\cimv2\\mdm\\dmmap", self.src)
        # Bind each path to its OWN constant. Swapping them keeps both strings
        # present and inverts the Config/Result split - P12 survived until the
        # assignment, not just the literal, was asserted (2026-12-04).
        self.assertRegex(self.src, r"\$script:MdmPolicyConfigPath\s*=\s*'\./Vendor/MSFT/Policy/Config'")
        self.assertRegex(self.src, r"\$script:MdmPolicyResultPath\s*=\s*'\./Vendor/MSFT/Policy/Result'")

    def test_zero_instances_is_reported_as_partial_not_as_no_policy(self):
        # The whole detector exists to prevent this inference. A device enrolled
        # in a hostile tenant whose bridge read returns nothing is UNKNOWN.
        fn = self.code_only(self.fn)
        self.assertIn("$result.IsPartialRead = [bool]", fn,
                      "partiality must be COMPUTED from the counts, not asserted")
        self.assertRegex(fn, r"NOT as an unmanaged device",
                         "the zero-instance note must refuse the 'unmanaged' reading in words")
        # Only the no-classes path needs to SET it; the no-namespace path returns
        # early and the field is already $true from the initialiser. Asserting a
        # count of 2 was me testing an imagined implementation, not the code.
        self.assertIn("$result.IsPartialRead = $true", fn,
                      "the no-classes path must still mark the read partial")
        self.assertIn("IsPartialRead       = $true", self.src,
                      "partial must be the DEFAULT, so an early return cannot report a complete read")

    def test_unreachable_namespace_is_unknown_never_clean(self):
        fn = self.code_only(self.fn)
        self.assertIn("UNKNOWN, not absent", self.fn,
                      "an unreachable bridge must be stated as UNKNOWN, not as absence")
        self.assertIn("$result.NamespacePresent = $false", fn,
                      "the failure path must record the namespace as not present")
        # A fail-closed catch that only sets $null leaves the caller unable to
        # tell 'no bridge' from 'not read yet' (PB-0056 in a new costume).
        self.assertIn("$result.EnumerationError = $_.Exception.Message", fn,
                      "the enumeration error must be captured, or the reason is lost")

    def test_config_and_result_are_counted_separately(self):
        # They are different CSP nodes: Config is the request, Result the applied
        # record. Summing them would report one policy as two, or treat a request
        # as proof of effect.
        fn = self.code_only(self.fn)
        for field in ("ConfigInstanceCount", "ResultInstanceCount"):
            self.assert_probe(self.fn, field, r"^\$config$|^\$resultSet$|\+=|Get-CimInstance",
                              f"{field} must be accumulated from a read, not hardcoded")
        self.assertNotIn("$config + $resultSet", fn.replace("($config + $resultSet) -eq 0", ""),
                         "the two counts must not be summed into one verdict")
        # The discriminator must test the REAL class-name shape. `$isResult = $true`
        # keeps every other assertion true while classifying a Config class as an
        # applied Result - a request reported as evidence of effect (P5).
        self.assertIn("$isResult = $name -like 'MDM_Policy_Result01_*'", fn,
                      "the split must test the Result class-name shape, not a constant")
        self.assertIn("$script:MdmPolicyResultPath", fn,
                      "ParentID is the second discriminator")

    def test_partition_is_named_in_the_operator_text(self):
        # Same family as the S1-15 bug: a per-user read under SYSTEM describes
        # SYSTEM. Here the PROVIDER does it, silently, so the note must say which
        # partition produced the numbers.
        # re.escape on the literal PowerShell text (PB-0065): hand-written
        # backslash escaping in a raw string produced a pattern that matched
        # nothing, three times in a row on 2026-12-04.
        self.assertIn("$result.ContextIsSystem = [bool](Test-IsSystemContext)",
                      self.code_only(self.fn),
                      "the partition must come from the shared identity helper")
        # Both notes must interpolate the partition. A generic word "context"
        # satisfies a substring check on "partition" while telling the operator
        # nothing - the P6 survivor (2026-12-04).
        self.assertIn("$ctx = $(if ($result.ContextIsSystem) { 'SYSTEM partition' } else { 'user partition' })",
                      self.code_only(self.fn),
                      "the partition label must be derived from the measured context")
        # Both note branches end with `-f $ctx, ...`, so the partition is
        # interpolated rather than merely present somewhere in the function.
        self.assertGreaterEqual(self.fn.count("-f $ctx"), 2,
                                "both the partial and complete notes must name the partition")

    def test_no_write_or_invoke_verb(self):
        code = self.code_strings_stripped(self.fn)
        for forbidden in ("Set-CimInstance", "New-CimInstance", "Remove-CimInstance",
                          "Invoke-CimMethod", "Remove-CimClass", "Set-ItemProperty",
                          "New-Item", "Remove-Item"):
            self.assertNotIn(forbidden, code, f"a policy READ must not call {forbidden}")

    def test_no_property_value_is_emitted(self):
        # 17.2: a policy value can carry a tenant id, a URL, a thumbprint or a
        # path. Property NAMES are recorded; values never are.
        fn = self.code_only(self.fn)
        self.assertIn("$propNames += $p.Name", fn,
                      "property names are what get collected")
        for line in fn.splitlines():
            if "Properties" in line:
                self.assertNotIn(".Value", line,
                                 f"property VALUES must never enter the output object: {line.strip()[:80]}")

    def test_detector_is_wired_into_the_live_s1_path_and_guarded(self):
        branch = self.src[self.src.index("'S1' {"):self.src.index("'S5' {")]
        self.assertIn("Get-MdmPolicySurface", branch, "S1-10 has no detector if it is never called")
        # The guard sits above the whole live-read block, which now contains
        # S1-05's task walk as well; 500 chars was too short to reach it.
        head = branch[:branch.index("Get-MdmPolicySurface")]
        self.assertIn("if (-not $script:EnrollmentFixturePath) {", head,
                      "a fixture replay cannot carry a live WMI read, so the call must be guarded")

    def test_system_context_helper_is_shared_not_duplicated(self):
        # Two copies of 'is this SYSTEM' would let S1-10 and S1-15 disagree.
        self.assertEqual(self.src.count("function Test-IsSystemContext"), 1,
                         "exactly one definition of the SYSTEM-context test")
        self.assertNotIn("-like '*SYSTEM*'", self.src.split("function Test-IsSystemContext")[0],
                         "no second inline SYSTEM check may exist outside the helper")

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
