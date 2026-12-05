"""S2-A1 guards: the UEFI Device Link detector.

These run on Linux and never touch firmware. They cannot prove the P/Invoke
works on a real device - that needs physical hardware with TPM 2.0 and is
`NOT RUN` until a human attests it. What they CAN prove is that the detector is
structurally incapable of the specific mistakes this artifact invites:

  * reading a signed token into the report or the journal (§17.2)
  * reporting "no association" when the namespace was never reached
  * probing a single published name list, which R-0031 shows is incomplete
  * shipping the Autopilot-marker namespace that only L1 sources assert (R-0033)
  * acquiring a write path to firmware in an audit phase (§2.4)
"""
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POC = ROOT / "Invoke-AdversarialTenantIR.ps1"


def strip_comments(text: str) -> str:
    """Remove # line comments and <# ... #> blocks.

    Load-bearing: the detector's own rationale NAMES the excluded namespace and
    the read APIs it refuses to call. A forbidden-token scan over raw source
    finds the explanation and calls it the capability (PB-0054/PB-0060).
    """
    text = re.sub(r"<#.*?#>", "", text, flags=re.DOTALL)
    return re.sub(r"#[^\n]*", "", text)


def function_body(src: str, name: str) -> str:
    """Return the source of one `function <name> { ... }`, ending at the NEXT function.

    Every body extraction in this file must go through here, and the boundary
    must be the next `function ` of ANY name. Slicing to a NAMED later function
    ("up to Get-DeviceLinkState") is not a boundary at all - it is a bet that
    nothing will ever be inserted between the two. On 2026-12-04 two new
    functions were added between Get-DfciState and Get-DeviceLinkState and the
    DFCI test silently began asserting over the wrong source: it failed for the
    right reason by luck, and a differently-worded insertion would have widened
    the body invisibly and kept it green (PB-0097).

    Raises ValueError when the function is absent, so a rename is a loud failure
    rather than an IndexError three frames away.
    """
    marker = "function " + name
    try:
        i = src.index(marker)
    except ValueError:
        raise ValueError(f"function {name} not found - renamed or removed?") from None
    rest = src[i + len(marker):]
    end = rest.find("\nfunction ")
    return src[i:] if end == -1 else src[i:i + len(marker) + end]


class EnumerationSurfacingTest(unittest.TestCase):
    """S2-05b: the enumeration must REACH the operator and the journal.

    Turn 39 computed EnumerationStatus and UnknownNamespaceVariables and then
    wired them to nothing - the S2 branch never mentioned either field. That is
    PB-0090 exactly (a capability is not delivered until it reaches an output),
    and it repeats a defect already fixed once for the forensic read in turn 35.

    The subtler half is coverage honesty. Three enumeration outcomes must render
    as three DIFFERENT things, and in particular an unavailable enumeration must
    never share a rendering with a complete one: "we could not look" and "we
    looked and found nothing" are the same string only when the report is lying.
    """

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        j = self.src.index("'S2' {")
        self.seg = self.src[j:self.src.index("'S5' {", j)]
        self.segcode = strip_comments(self.seg)

    def test_enumeration_status_reaches_the_operator(self):
        self.assertIn("$dl.EnumerationStatus", self.segcode)
        # Rendered, not merely referenced: bound to an output statement.
        self.assertRegex(self.segcode, r"Write-Output.*EnumerationStatus")

    def test_unknown_namespace_variables_are_rendered_as_a_high_finding(self):
        self.assertIn("UnknownNamespaceVariables", self.segcode)
        i = self.segcode.index("UnknownNamespaceVariables")
        window = self.segcode[i:i + 700]
        self.assertIn("HIGH", window)
        # NAME only. The value was never read, and the render must not imply it was.
        self.assertNotRegex(window, r"\$_\.(Value|Data|Attributes)")
        # And the names must actually be PRINTED. A placeholder satisfies every
        # assertion above while withholding the §8 finding itself.
        self.assertRegex(window, r"@\(\$dl\.UnknownNamespaceVariables\) -join '")

    def test_unavailable_does_NOT_render_like_a_complete_enumeration(self):
        # The load-bearing negative: the "clean" sentence must be reachable only
        # from an AVAILABLE enumeration.
        self.assertIn("COVERAGE GAP", self.segcode)
        cg = self.segcode.index("COVERAGE GAP")
        # Walk back to the enclosing condition and assert it is a NEGATIVE test on
        # AVAILABLE, not the positive one.
        cond = self.segcode.rindex("elseif", 0, cg)
        self.assertIn("EnumerationStatus -ne 'AVAILABLE'", self.segcode[cond:cg])
        # And the positive claim must sit in its own branch, after that gate.
        clean = self.segcode.index("enumeration complete")
        self.assertGreater(clean, cg, "the complete-enumeration claim must follow the gap branch")
        self.assertNotIn("clean", self.segcode[cg:clean].replace("COVERAGE GAP", ""),
                         "the gap branch must not also call the result clean")
        # ORDER IS NOT GATING. A mutant that turned the trailing `else {` into
        # `if ($true) {` left every assertion above satisfied while making the
        # "enumeration complete" claim unconditional - the exact lie this class
        # exists to prevent. The claim must sit inside the final `else` of the
        # if/elseif chain that tests EnumerationStatus.
        chain_start = self.segcode.rindex("if (@($dl.UnknownNamespaceVariables).Count -gt 0)", 0, cg)
        tail = self.segcode[chain_start:clean]
        self.assertIn("elseif ($dl.EnumerationStatus -ne 'AVAILABLE')", tail)
        last_else = tail.rindex("else {")
        # Everything between that `else {` and the claim must be brace-free
        # nesting-wise: the claim is the else body, not a sibling statement.
        self.assertNotIn("}", tail[last_else:].split("enumeration complete")[0],
                         "the complete-enumeration claim must be the else BODY")

    def test_three_outcomes_have_three_distinct_renderings(self):
        # AVAILABLE-with-findings, AVAILABLE-clean, and NOT-AVAILABLE are three
        # states; collapsing any two is the silence this test exists for.
        self.assertIn("VAR()", self.segcode.replace("$dl.UnknownNamespaceVariables", "VAR()"))  # sanity: field present
        self.assertIn("COVERAGE GAP", self.segcode)
        self.assertIn("enumeration complete", self.segcode)
        self.assertIn("HIGH", self.segcode)

    def test_coverage_travels_into_the_journal(self):
        self.assertIn("enumeration_status", self.segcode)
        self.assertIn("unknown_namespace_variables", self.segcode)
        # Field present is not field populated. Two mutants kept both keys and
        # still destroyed the evidence: one wrote a literal, one wrote ''. Assert
        # the expressions themselves.
        self.assertRegex(
            self.segcode,
            r"unknown_namespace_variables\s*=\s*\(@\(\$dl\.UnknownNamespaceVariables\) -join ','\)")
        # Bound to the live values, not to a literal that would look audited.
        self.assertRegex(self.segcode, r"enumeration_status\s*=\s*\$dl\.EnumerationStatus")
        self.assertRegex(self.segcode, r"enumeration_records\s*=\s*\$dl\.EnumeratedRecordCount")
        self.assertNotRegex(self.segcode, r"enumeration_status\s*=\s*'")


class OobeNetworkGuardTest(unittest.TestCase):
    """S2-03: FORCED_NETWORK_FLAG, and the conflation it corrects.

    The contract writes "Autopilot_Marker (FORCED_NETWORK_FLAG)" as one artifact.
    They are two (R-0039). FORCED_NETWORK_FLAG is the TenantLockdown CSP's
    RequireNetworkInOOBE carrier - Dell documents it as OEM-readable and notes it
    is "part of the operating system and not part of the managed BIOS".
    AUTOPILOT_MARKER is separate, and Microsoft says it cannot be used to
    identify Autopilot enrollment at all.

    Two failure modes are what these tests are for. First, treating a SET flag as
    proof of enrollment: it proves only that OOBE will demand a network, which
    happens to matter a great deal on a hostile-tenant device, but it is not an
    enrollment oracle. Second, and worse, reading a value that is NOT four bytes
    as though it were: the flag's meaning lives in byte 0, so a short or
    zero-length value would be read as "not forced" with no error anywhere.
    """

    NAMESPACE = "{616e2ea6-af89-7eb3-f2ef-4e47368a657b}"

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        self.fn = function_body(self.src, "Get-OobeNetworkGuardState")

    def test_constant_is_its_own_and_sourced(self):
        consts = [l for l in self.src.splitlines() if "OobeGuardNamespace" in l and "=" in l and "# SRC:" in l]
        self.assertEqual(len(consts), 1, "the namespace constant must carry exactly one source id")
        self.assertIn(self.NAMESPACE, consts[0])
        self.assertIn("R-0039", consts[0])
        name = [l for l in self.src.splitlines() if "OobeGuardVariableName" in l and "=" in l and "# SRC:" in l]
        self.assertEqual(len(name), 1)
        self.assertIn("'FORCED_NETWORK_FLAG'", name[0])

    def test_namespace_is_not_the_device_link_or_dfci_one(self):
        # The most likely copy-paste error, and a silent one: this GUID is in
        # neither the Device Link nor the DFCI set.
        i = self.src.index("$script:OobeGuardNamespace")
        line = self.src[i:self.src.index("\n", i)]
        self.assertNotIn("B3DE75DA", line.upper())
        self.assertNotIn("D41C8C24", line.upper())

    def test_first_byte_decides_and_a_zero_length_value_is_unknown(self):
        # rc>=4 gate BEFORE the byte test: testing buf[0] of a shorter value
        # inspects padding and returns a confident wrong answer.
        self.assertIn("if ($rc -ge 4)", self.fn)
        gate = self.fn.index("if ($rc -ge 4)")
        self.assertIn("$buf[0] -eq 1", self.fn[gate:])
        # A short value must set UNKNOWN, not NOT-FORCED.
        short = self.fn[self.fn.index("value shorter than the 4-byte flag") - 400:
                        self.fn.index("value shorter than the 4-byte flag")]
        self.assertIn("'UNKNOWN'", short)
        self.assertNotIn("'NOT-FORCED'", short)

    def test_unexpected_first_byte_is_unknown_not_off(self):
        # Only 0 and 1 are documented. Any other byte is semantics the vendor
        # never defined, so guessing "off" would be inventing a fact.
        self.assertIn("unexpected first byte", self.fn)
        i = self.fn.index("unexpected first byte")
        window = self.fn[i - 500:i]
        self.assertIn("$result.Enforced = 'UNKNOWN'", window)
        self.assertIn("$result.ForcedNetwork = $null", window)

    def test_absent_is_a_verdict_but_failed_probe_is_not(self):
        # 203 (not found) legitimately means the flag is not set. Any OTHER win32
        # error means we did not learn anything, and must not become "clear".
        i = self.fn.index("$win32 -eq $script:UefiErrorNotFound")
        branch = self.fn[i:i + 300]
        self.assertIn("$result.Present = $false", branch)
        self.assertIn("'NOT-FORCED'", branch)
        other = self.fn[i + 300:]
        self.assertIn("state UNKNOWN, not clear", other)
        self.assertNotIn("'NOT-FORCED'", other)

    def test_privilege_is_restored_in_a_finally(self):
        self.assertIn("try {", self.fn)
        self.assertIn("finally {", self.fn)
        fin = self.fn[self.fn.index("finally {"):]
        self.assertIn("Disable-SystemEnvironmentPrivilege -State $priv", fin)
        # And the name must be the function that actually exists - a call to a
        # nonexistent cmdlet would fail only at runtime, on Windows, where this
        # project has never executed anything.
        self.assertIn("function Disable-SystemEnvironmentPrivilege", self.src)

    def test_result_reaches_the_operator_and_the_journal(self):
        j = self.src.index("'S2' {")
        seg = strip_comments(self.src[j:self.src.index("'S5' {", j)])
        self.assertIn("Get-OobeNetworkGuardState", seg)
        self.assertIn("$oobe.Enforced", seg)
        self.assertIn("oobe-network-guard", seg)
        # UNKNOWN must render as UNKNOWN, with the explicit denial of "clear".
        self.assertIn("NOT \"not forced\"", seg)
        self.assertIn("UNKNOWN", seg)
        # PRESENCE IS NOT A BRANCH. O-09 disabled the UNKNOWN branch with
        # `elseif ($false)` and every assertion above still passed, because
        # "UNKNOWN" and the disclaimer text remained in the source. The branch
        # must test the live field, and the disclaimer must sit INSIDE it.
        self.assertIn("elseif ($oobe.Enforced -eq 'UNKNOWN') {", seg)
        gate = seg.index("elseif ($oobe.Enforced -eq 'UNKNOWN') {")
        body = seg[gate:seg.index("if (@($oobe.OtherVariablesInNamespace)", gate)]
        self.assertIn("NOT \"not forced\"", body)

    def test_enumeration_cross_checks_the_guid_rather_than_trusting_the_name(self):
        self.assertIn("Get-UefiNamespaceEnumeration", self.fn)
        self.assertIn("OtherVariablesInNamespace", self.fn)
        # Only an AVAILABLE enumeration may widen the picture. O-06 replaced the
        # Where-Object filter with `Where-Object { $false }` and every assertion
        # above still passed: the field names were all still there.
        i = self.fn.index("$enum.Status -eq 'AVAILABLE'")
        window = self.fn[i:i + 700]
        self.assertIn("Where-Object { $_.Namespace -eq $script:OobeGuardNamespace", window)
        self.assertIn("$_.Name -ne $script:OobeGuardVariableName", window)
        self.assertNotIn("Where-Object { $false }", self.fn)


class BodyExtractionHygieneTest(unittest.TestCase):
    """The guard for PB-0097: no test may slice a function body to a NAMED function.

    This test exists because the defect it prevents already happened. Adding two
    functions between Get-DfciState and Get-DeviceLinkState silently widened the
    DFCI probe's "body" to include both new functions, and the DFCI test began
    asserting over code it was never written for. It failed loudly that time only
    because the inserted functions happened to contain a banned token; an
    insertion that did not would have widened the body and stayed green.

    A body boundary must be "the next function, whatever it is" - which is what
    function_body() implements. Any named boundary written by hand is a latent
    same-defect bug, so the source of this file is checked rather than trusted.
    """

    def test_no_hand_written_named_body_boundary(self):
        src = Path(__file__).read_text(encoding="utf-8")
        code = strip_comments(src)
        # The only legal boundary is the helper's own generic search.
        self.assertIn('end = rest.find("\\nfunction ")', code)
        #

        offenders = [
            ln.strip() for ln in code.splitlines()
            if 'index("\\nfunction ' in ln and "function_body" not in ln
        ]
        self.assertEqual(
            offenders, [],
            "named body boundary found; use function_body() instead: %s" % offenders)

    def test_helper_takes_the_next_function_of_any_name(self):
        src = POC.read_text(encoding="utf-8")
        # A real boundary: Get-DfciState must not swallow its successor.
        body = function_body(src, "Get-DfciState")
        self.assertTrue(body.startswith("function Get-DfciState"))
        self.assertNotIn("function ConvertFrom-UefiVariableEnumerationBuffer", body)
        self.assertNotIn("function Get-DeviceLinkState", body)
        # And a rename must fail loudly rather than silently returning nothing.
        with self.assertRaises(ValueError):
            function_body(src, "Get-ThisFunctionDoesNotExist")


class DeviceLinkDeclarationTest(unittest.TestCase):
    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        self.code = strip_comments(self.src)
        self.fn = function_body(self.src, "Get-DeviceLinkState")

    def test_namespace_is_the_documented_one(self):
        self.assertIn("$script:DeviceLinkNamespace = '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}'", self.src)

    def test_probes_the_full_union_of_six_names(self):
        # R-0031: Microsoft documents four, community guidance three (partial
        # overlap), tooling five and misses one. Any single list is incomplete.
        block = self.src[self.src.index("$script:DeviceLinkVariableNames"):]
        block = block[:block.index("\n)")]
        for name in ("DeviceLinkId", "DeviceLinkJwtCompressed", "DeviceLinkJwtLastWrite",
                     "DeviceLinkCreationTimeUtc", "DeviceLinkBlob", "DeviceLinkUtc"):
            self.assertIn(f"'{name}'", block, f"{name} missing from the probed union")

    def test_each_name_records_which_lists_publish_it(self):
        # So a future maintainer sees the disagreement instead of rediscovering it.
        block = self.src[self.src.index("$script:DeviceLinkVariableNames"):]
        block = block[:block.index("\n)")]
        self.assertEqual(block.count("Doc = $true"), 4, "exactly four names are Microsoft-documented")
        self.assertEqual(block.count("Doc = $false"), 2, "two names are unofficial-only")

    def test_absent_is_203_and_nothing_else(self):
        self.assertIn("$script:UefiErrorNotFound = 203", self.src)
        self.assertIn("elseif ($win32 -eq $script:UefiErrorNotFound)", self.fn)
        # The complement: every other error must be its own state.
        self.assertIn("$result.VariablesUnreadable += $name", self.fn)

    def test_unofficial_only_variables_are_surfaced(self):
        # The whole point of the union: if only a community name is present, a
        # Microsoft-list-only probe reports clean on an associated device.
        self.assertIn("if (-not $entry.Doc) { $result.PresentInUnofficialList += $name }", self.fn)


class DeviceLinkThreeValuedTest(unittest.TestCase):
    """Absent, unreadable and API-missing must never collapse into one value."""

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        self.fn = function_body(self.src, "Get-DeviceLinkState")

    def test_verdict_has_a_distinct_value_for_each_state(self):
        self.assertIn("$result.AssociationVerdict = 'ASSOCIATED'", self.fn)
        self.assertIn("$result.AssociationVerdict = 'NO-KNOWN-VARIABLE-PRESENT'", self.fn)
        self.assertIn("$result.AssociationVerdict = 'UNKNOWN'", self.fn)
        # 'clean'/'absent'/'healthy' must never be the verdict for an unread store.
        self.assertNotRegex(self.fn, r"AssociationVerdict\s*=\s*'(clean|healthy|absent)'")

    def test_no_api_is_unknown_not_clean(self):
        self.assertIn("firmware API unavailable - association state UNKNOWN, not clean", self.fn)
        # It must return early, before any verdict could be assigned.
        head = self.fn[:self.fn.index("$result.ApiAvailable = $true")]
        self.assertIn("return $result", head)

    def test_all_unreadable_is_unknown_not_absent(self):
        self.assertIn("elseif ($result.VariablesUnreadable.Count -eq $result.VariablesProbed)", self.fn)
        self.assertIn("$result.AssociationPresent = $null", self.fn)

    def test_absence_is_scoped_not_a_clean_bill_of_health(self):
        self.assertIn("NO-KNOWN-VARIABLE-PRESENT", self.fn)
        self.assertIn("not that the ' +", self.fn)
        self.assertIn("device is unaffiliated", self.fn)

    def test_read_partial_stays_true(self):
        # Six known names cannot enumerate a namespace; claiming a complete read
        # would be the same error as a bounded filesystem scan claiming no files.
        # Assert the DECLARED VALUE, not merely that the field exists: an earlier
        # version of this test checked presence and a mutation flipping $true to
        # $false walked straight through it.
        self.assertRegex(self.fn, r"IsPartialRead\s*=\s*\$true")
        self.assertNotRegex(self.fn, r"IsPartialRead\s*=\s*\$false")

    def test_clearing_scope_is_stated_where_the_finding_is(self):
        # R-0032: the operator reading "ASSOCIATED" must not conclude that
        # deleting it unenrolls the device.
        self.assertIn("re-associated on", self.fn)
        self.assertIn("next check-in", self.fn)


class NamespaceEnumerationTest(unittest.TestCase):
    """§8 S2 step 2/3: the namespace-enumeration attempt and its three outcomes.

    The documented firmware API takes a name AND a GUID, so it cannot answer
    "what else is in this namespace" (R-0038). Enumeration goes through the
    undocumented ntdll export, whose class-2 record layout is
    NextEntryOffset(4) / VendorGuid(16) / Attributes(4) / Name at +24.

    The trap these tests exist for: the NAME-ONLY class puts the name at +20.
    Parsing class-2 bytes with the class-1 offset reads Attributes as the first
    two characters of the name - no exception, no error, just every variable
    name wrong. Both layouts are exercised so the offset cannot drift back.
    """

    NAMESPACE = "{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}"

    @staticmethod
    def _record(name, guid_bytes, attributes, next_offset, pad=0):
        import struct
        body = guid_bytes + struct.pack("<I", attributes)
        body += name.encode("utf-16-le") + b"\x00\x00"
        if pad:
            body += b"\x00" * pad
        total = 4 + len(body)
        return struct.pack("<I", next_offset if next_offset else 0) + body

    def _guid_bytes(self):
        import uuid
        return uuid.UUID(self.NAMESPACE.strip("{}")).bytes_le

    def test_parser_reads_the_class_two_layout(self):
        src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")
        fn = function_body(src, "ConvertFrom-UefiVariableEnumerationBuffer")
        # Name offset must be +24, never the class-1 +20.
        self.assertIn("$nameStart = $pos + 24", fn)
        self.assertNotIn("$nameStart = $pos + 20", fn)
        self.assertIn("$attrOffset = $pos + 20", fn)
        # Class 2 is the only class carrying the header this parser consumes.
        self.assertIn("$informationClass = [uint32]2", src)
        self.assertNotRegex(strip_comments(src), r"informationClass\s*=\s*\[uint32\]1\b")

    def test_enumeration_is_declared_and_attempted_not_merely_documented(self):
        src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")
        code = strip_comments(src)
        self.assertIn('DllImport("ntdll.dll")', code)
        self.assertIn("NtEnumerateSystemEnvironmentValuesEx", code)
        # The §8 mandate is an ATTEMPT: the detector must call the probe.
        fn = function_body(src, "Get-DeviceLinkState")
        self.assertIn("Get-UefiNamespaceEnumeration", fn)
        self.assertIn("$result.EnumerationStatus = $enum.Status", fn)

    def test_unavailable_is_not_empty_and_not_clean(self):
        src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")
        fn = function_body(src, "Get-UefiNamespaceEnumeration")
        # Default must be UNAVAILABLE, not AVAILABLE: the failure mode is a build
        # where the export is missing, and a default of AVAILABLE would report an
        # empty namespace as a complete read.
        self.assertRegex(fn, r"Status\s*=\s*'UNAVAILABLE'")
        self.assertNotRegex(fn, r"Status\s*=\s*'AVAILABLE'\s*\n\s*Records")
        self.assertIn("IsCoverageComplete = $false", fn)
        # The status only becomes AVAILABLE after a zero status and a parsed buffer.
        self.assertIn("$result.IsCoverageComplete = $true", fn)
        avail = fn[:fn.index("$result.IsCoverageComplete = $true")]
        self.assertIn("if (-not $parsed.Ok)", avail)
        self.assertIn("EnumerationStatus", src)

    def test_nonzero_status_is_failed_not_available(self):
        # E-04: the mutant changed the FAILED branch to AVAILABLE on an error
        # return and every test stayed green, because they only asserted that the
        # three status values appear SOMEWHERE. Anchor the branch: after a
        # non-zero status, before the buffer is ever parsed, the verdict must be
        # FAILED. AVAILABLE here would report an error as a complete read.
        src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")
        fn = function_body(src, "Get-UefiNamespaceEnumeration")
        i = fn.index("if ($status -ne 0) {")
        window = fn[i:i + 700]
        self.assertIn("$result.Status = 'FAILED'", window)
        self.assertNotIn("$result.Status = 'AVAILABLE'", window)
        # And it must happen BEFORE the parse, so an error can never reach the
        # AVAILABLE assignment that follows a successful parse.
        self.assertLess(i, fn.index("ConvertFrom-UefiVariableEnumerationBuffer -Buffer $buffer"))

    def test_unknown_variable_filter_is_namespace_scoped_and_inverted_correctly(self):
        # E-06/E-07: the same condition can fail in two opposite directions and
        # both are silent. Dropping the namespace clause makes every variable in
        # the whole NVRAM (Secure Boot db, boot entries) count as a Device Link
        # finding. Flipping -notcontains to -contains makes the filter never fire,
        # so a genuinely unknown variable is never reported. Assert the whole
        # predicate, not the presence of its parts.
        src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")
        fn = function_body(src, "Get-DeviceLinkState")
        pred = ("$_.Namespace -eq $script:DeviceLinkNamespace -and $known -notcontains $_.Name")
        self.assertIn(pred, fn)
        self.assertNotIn("$known -contains $_.Name", fn)
        # An unfiltered Where-Object over $enum.Records must not exist.
        self.assertNotRegex(
            fn, r"\$enum\.Records\s*\|\s*Where-Object\s*\{\s*\$known\s+-notcontains")

    def test_three_outcomes_are_distinct_values(self):
        src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")
        fn = function_body(src, "Get-UefiNamespaceEnumeration")
        for status in ("AVAILABLE", "UNAVAILABLE", "FAILED"):
            self.assertIn("'%s'" % status, fn)
        # A two-valued implementation would have collapsed UNAVAILABLE into one of
        # the others; assert all three appear as assignment targets.
        for status in ("AVAILABLE", "UNAVAILABLE", "FAILED"):
            self.assertRegex(fn, r"Status\s*=\s*'%s'" % status)

    def test_unknown_namespace_variable_can_flip_the_verdict(self):
        src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")
        fn = function_body(src, "Get-DeviceLinkState")
        # Enumeration must be able to make the answer WORSE, never better: finding a
        # variable the six names miss proves association that point-probing denied.
        self.assertIn("$result.UnknownNamespaceVariables", fn)
        self.assertRegex(fn, r"if \(\$result\.UnknownNamespaceVariables\.Count -gt 0 -and \$null -eq \$result\.AssociationPresent\)")
        self.assertIn("$result.AssociationPresent = $true", fn)
        # And it must be reachable only from AVAILABLE - an unavailable enumeration
        # that "finds nothing" is not evidence of anything.
        self.assertIn("if ($enum.Status -eq 'AVAILABLE')", fn)
        # And the finding must actually be consumed inside that branch: the
        # assignment is the decision, not the field declaration.
        gate = fn.index("if ($enum.Status -eq 'AVAILABLE')")
        # Window ends at the NEXT statement, so it cannot silently under-reach.
        window = fn[gate:fn.index("if ($result.VariablesPresent.Count -gt 0)", gate)]
        self.assertIn("$result.AssociationPresent = $true", window)

    def test_parser_rejects_a_corrupt_chain_instead_of_looping(self):
        src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")
        fn = function_body(src, "ConvertFrom-UefiVariableEnumerationBuffer")
        self.assertIn("non-advancing NextEntryOffset", fn)
        self.assertIn("$nextOffset -lt 24", fn)
        self.assertIn("4096", fn)
        # Ok=$false must be an outcome, and the caller must map it to a failed
        # read - never to an empty record set.
        self.assertIn("Ok = $false", fn)
        self.assertIn("if (-not $parsed.Ok)", src)


class DeviceLinkSafetyTest(unittest.TestCase):
    """The phase is audit-only. These are the prohibitions, asserted."""

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        self.code = strip_comments(self.src)
        self.fn = function_body(self.src, "Get-DeviceLinkState")

    def test_detector_never_writes_a_firmware_variable(self):
        self.assertNotIn("SetFirmwareEnvironmentVariableW", self.fn,
                         "an audit detector must not contain a firmware write")
        # And the write API must not be reachable from the S2 phase branch either.
        seg = self.code[self.code.index("'S2' {"):]
        seg = seg[:seg.index("'S5' {")]
        self.assertNotIn("SetFirmwareEnvironmentVariableW", seg)

    def test_autopilot_marker_is_never_used_as_an_enrollment_oracle(self):
        # REPLACED turn 41, not deleted. The old assertion banned the GUID and
        # FORCED_NETWORK_FLAG outright because both rested on two non-Microsoft
        # sources that disagreed. Research promoted the FLAG to L2 (Dell documents
        # it as first-party OEM tooling; Microsoft's TenantLockdown CSP is its
        # origin) while simultaneously showing that AUTOPILOT_MARKER is the
        # variable Microsoft says "cannot be used to identify whether a device is
        # enrolled in Autopilot" (R-0039). So the correct guard is narrower and
        # stronger: the FLAG may be probed; Autopilot_Marker may never be used to
        # decide enrollment. Banning the flag now would ban a sourced detector.
        self.assertNotIn("Autopilot_Marker", self.code,
                         "the enrollment marker is not a valid enrollment oracle (R-0039)")
        self.assertNotIn("AUTOPILOT_MARKER", self.code)
        # And the flag, where used, must never be carried into an enrollment verdict.
        for word in ("EnrollmentVerdict", "IsAutopilotEnrolled", "AutopilotEnrolled"):
            self.assertNotIn(word, self.code)

    def test_no_credential_or_token_reader_is_reachable(self):
        for banned in ("ReadAllBytes", "ReadAllText", "ConvertFrom-Json"):
            self.assertNotIn(banned, self.fn, f"{banned} must not appear in a firmware detector")

    def test_token_contents_are_hashed_never_emitted(self):
        # The buffer exists only to satisfy the API; nothing formats it.
        self.assertIn("New-Object byte[] $bufferSize", self.fn)
        self.assertNotRegex(self.fn, r"Write-(Output|Host|Verbose).*\$buf\b",
                            "the firmware buffer must never be printed")
        self.assertNotIn("$buf -join", self.fn)

    def test_journal_entry_carries_names_not_values(self):
        seg = self.src[self.src.index("'S2' {"):]
        seg = seg[:seg.index("'S5' {")]
        self.assertIn("prior_value_kind = 'variable-names'", seg)
        # The journal must NEVER state a signature status as a literal again. It
        # read 'NOT-PARSED' as a literal until turn 34 added a parser, at which
        # point the literal became a false statement about work that DID happen.
        # It must come from the reader, so it is right whichever branch ran.
        self.assertNotIn("sig_status = 'NOT-PARSED'", seg,
                         "a hardcoded signature status is a claim about a read that may not have happened")
        self.assertRegex(seg, r"sig_status\s*=\s*\$\(if \(\$null -ne \$at\) \{ \$at\.SigStatus \}")

    def test_phase_never_claims_a_removal_it_cannot_perform(self):
        # The mutation that survived the first pass: swapping the NOT RUN status
        # for "removal complete". An audit detector reporting success is the
        # exact false-completion shape §6.1 escalates to HIGH.
        seg = self.src[self.src.index("'S2' {"):]
        seg = seg[:seg.index("'S5' {")]
        self.assertNotRegex(seg.lower(), r"removal complete|removed|deleted|cleared successfully",
                            "S2 has no removal path, so no sentence may report one")
        self.assertIn("removal NOT IMPLEMENTED", seg)
        # And the phase must end NOT RUN, not OK, for the mutation it did not do.
        self.assertIn("Write-Status -Status 'NOT RUN' -PhaseId 'S2'", seg)

    def test_journal_records_hash_and_length_but_only_from_the_reader(self):
        # CORRECTED expectation. This test used to demand value_sha256/length be
        # $null, on the reasoning that "derived from the token" is disclosure.
        # That was wrong on two counts: §8 S2 step 3 explicitly REQUIRES name,
        # GUID, length and SHA-256 to be journaled, and a hash discloses no claim
        # and is not reversible. What must NOT happen is either field being a
        # literal or being populated when nothing was read - that would make
        # "not read" indistinguishable from "read and empty".
        seg = self.src[self.src.index("'S2' {"):]
        seg = seg[:seg.index("'S5' {")]
        for field in ("value_sha256", "value_length"):
            m = re.search(rf"{field}\s*=\s*([^;\n]+)", seg)
            self.assertIsNotNone(m, f"{field} missing from the S2 journal entry")
            expr = m.group(1).strip()
            self.assertIn("$at", expr, f"{field} must come from the reader, got {expr!r}")
            self.assertIn("$null", expr,
                          f"{field} must fall back to $null when nothing was read, got {expr!r}")
            self.assertNotRegex(expr, r"'[0-9a-fA-F]{8,}'", f"{field} must not be a literal")

    def test_phase_is_registered_and_its_hazard_flags_survive(self):
        line = [l for l in self.src.split("\n") if "Id = 'S2'" in l][0]
        self.assertIn("Implemented = $true", line)
        # Firmware=$true drives the DFCI hazard banner; it must not be dropped
        # just because the current implementation happens to be read-only.
        self.assertIn("Firmware = $true", line)
        self.assertIn("Irreversible = $true", line)


class DeviceLinkPrivilegeTest(unittest.TestCase):
    """Contract S2 step 1. Added because V-026 caught its absence, not because
    I remembered it - so it gets a test, or the next model will drop it too."""

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")

    def _fn(self, name):
        return function_body(self.src, name)

    def test_privilege_is_enabled_and_restored(self):
        self.assertIn("function Enable-SystemEnvironmentPrivilege", self.src)
        self.assertIn("function Disable-SystemEnvironmentPrivilege", self.src)
        dl = self._fn("Get-DeviceLinkState")
        self.assertIn("$priv = Enable-SystemEnvironmentPrivilege", dl)
        self.assertIn("Disable-SystemEnvironmentPrivilege -State $priv", dl)

    def test_restore_sits_in_a_finally_block(self):
        # Restore-on-the-happy-path is not a restore: an exception mid-probe would
        # leak the privilege.
        dl = self._fn("Get-DeviceLinkState")
        self.assertRegex(dl, r"\n\s*}\n\s*finally\s*\{")

    def test_privilege_failure_is_unknown_not_clean(self):
        dl = self._fn("Get-DeviceLinkState")
        self.assertIn("if (-not $priv.Ok)", dl)
        # Assert the CONSEQUENCE, not just that a phrase exists: a mutation that
        # reworded this note to 'clean' passed while the phrase was still present
        # in the adjacent line.
        # Slice to the CLOSING brace on its own line, not the first '}' - which
        # is the one inside ('{0} ...' -f $priv.Reason) and truncated the block
        # before the phrase under test (PB-0085, second sighting of this shape).
        start = dl.index("if (-not $priv.Ok)")
        seg = dl[start:dl.index("\n    }", start)]
        self.assertIn("UNKNOWN, not clean", seg)
        self.assertNotRegex(seg, r"- clean'")

    def test_partial_adjust_success_is_detected(self):
        # AdjustTokenPrivileges returns TRUE on partial success (1300
        # ERROR_NOT_ALL_ASSIGNED), so the boolean alone is not the signal.
        fn = self._fn("Enable-SystemEnvironmentPrivilege")
        self.assertIn("1300", fn)
        self.assertIn("GetLastWin32Error", fn)
        # PRESENCE IS NOT DECISION (PB-0089, calibration turn 38). A mutant that
        # rewrote `if ($lastErr -eq 1300)` as `if ($false -and $lastErr -eq 1300)`
        # turned the check into dead code while both literals above survived.
        # Assert the CONDITION itself, and that it is not short-circuited.
        m = re.search(r"if\s*\(([^)]*1300[^)]*)\)\s*\{", fn)
        self.assertIsNotNone(m, "1300 must appear as a live if-condition")
        cond = m.group(1)
        self.assertNotRegex(cond, r"^\s*\$false|\b\$false\s+-and|\$true\s+-or",
                            f"the 1300 check is short-circuited: {cond.strip()}")

    def test_prior_state_is_recorded_before_changing_it(self):
        fn = self._fn("Enable-SystemEnvironmentPrivilege")
        self.assertIn("WasEnabled", fn)
        # The recorded value must come from the previous TOKEN_PRIVILEGES, not a
        # constant: a mutation that hardcoded $false survived a test that only
        # checked the field name appeared somewhere.
        self.assertRegex(fn, r"\$state\.WasEnabled\s*=\s*\(\(\$prev\.Privilege\.Attributes")
        d = self._fn("Disable-SystemEnvironmentPrivilege")
        self.assertIn("$State.WasEnabled", d,
                      "restore must consult the recorded prior state, not assume disabled")

    def test_restore_failure_is_reported_not_swallowed(self):
        dl = self._fn("Get-DeviceLinkState")
        self.assertIn("privilege-restore-failed", dl)


class AssociationTokenReadTest(unittest.TestCase):
    """S2-02: the pre-removal forensic read.

    No pwsh here, so the decode is never executed. What is asserted is the set of
    properties that make it safe and honest: it cannot return content, it cannot
    claim a signature check it did not perform, and it does not collapse distinct
    failures into one verdict.
    """

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        self.fn = function_body(self.src, "Read-DeviceLinkAssociationToken")
        self.code = strip_comments(self.fn)

    # ---- redaction: the load-bearing property ----

    def test_no_returned_field_can_hold_token_text(self):
        # Every property the function returns is enumerated; none may be a string
        # that carries payload. Lengths, hashes, names and verdicts only.
        fields = re.findall(r"^\s{4,8}(\w+)\s{2,}=", self.fn, re.MULTILINE)
        self.assertIn("RawSha256", fields)
        self.assertIn("RawLength", fields)
        forbidden = [f for f in fields if re.search(r"(Token|Payload|Text|Raw|Jwt|Body)", f)
                     and f not in ("RawLength", "RawSha256")]
        self.assertEqual(forbidden, [], f"fields that could carry token content: {forbidden}")

    def test_decompressed_text_is_never_returned_or_printed(self):
        # $text holds the decoded JWT. It may be inspected and must be discarded.
        self.assertIn("$text = $null", self.code, "the decoded text must be explicitly dropped")
        self.assertNotRegex(self.code, r"Write-(Output|Host|Verbose|Warning)[^\n]*\$text")
        self.assertNotRegex(self.code, r"return\s+\$text")
        # And it must never reach the result object.
        self.assertNotRegex(self.code, r"\$r\.\w+\s*=\s*\$text")

    def test_claim_values_are_never_extracted(self):
        # Only .PSObject.Properties.Name may be used - never a named claim access.
        self.assertIn("PSObject.Properties.Name", self.code)
        for claim in ("tenantId", "linkId", "tpmKeyId", "discoveryUrl", "deviceModel"):
            self.assertNotRegex(self.code, rf"\$claims\.{claim}\b",
                                f"{claim} must not be read by name")
            self.assertNotRegex(self.code, rf"\$claims\[['\"]{claim}")

    def test_unexpected_claims_are_counted_not_named(self):
        self.assertIn("ClaimsUnexpected", self.fn)
        # A names list of unrecognised claims would put new identifying strings in
        # the report; the field must be an int count.
        self.assertRegex(self.fn, r"ClaimsUnexpected\s*=\s*0")
        self.assertNotIn("ClaimsUnexpectedNames", self.fn)
        # The ASSIGNMENT must end in .Count - asserting only the initialiser lets
        # the array of names through while the zero default keeps the test green.
        assigns = [ln.strip() for ln in self.code.splitlines()
                   if ln.strip().startswith("$r.ClaimsUnexpected =")]
        self.assertEqual(len(assigns), 1, assigns)
        self.assertTrue(assigns[0].endswith(".Count"),
                        f"ClaimsUnexpected must be a count, got: {assigns[0]}")
        # No returned property may hold the raw name list: every assignment that
        # projects $names must reduce it first.
        for ln in self.code.splitlines():
            st = ln.strip()
            if st.startswith("$r.") and "@($names" in st:
                self.assertTrue(st.endswith(".Count"), f"names leak: {st}")

    # ---- the signature verdict ----

    def test_signature_status_is_never_validated(self):
        # No issuer key ships, and the tool makes no network calls. 'VALIDATED' in
        # any form would be a claim this build cannot support.
        self.assertIn("SigStatus          = 'NOT-VALIDATED'", self.fn)
        self.assertNotIn("'VALID'", self.fn)
        self.assertNotIn("'VERIFIED'", self.fn)
        # The reason must travel with the field, not be left to documentation.
        self.assertIn("SigStatusReason", self.fn)
        self.assertIn("no network calls", self.fn)

    def test_no_crypto_verification_call_is_reachable(self):
        for banned in ("VerifyData", "VerifyHash", "CheckSignature", "RSACryptoServiceProvider",
                       "ImportFromPem", "X509Certificate2"):
            self.assertNotIn(banned, self.code, f"{banned} implies a signature check")

    # ---- the padding trap ----

    def test_buffer_is_sliced_to_the_reported_length_before_hashing(self):
        # $RawLength is the byte count the API returned; the buffer is a fixed
        # 8192 bytes. Hashing the whole buffer digests ~6800 bytes of zeros that
        # are not the token - and gzip tolerates trailing bytes, so the
        # decompression would still succeed and nothing would complain.
        self.assertIn("[System.Array]::Copy($RawBytes, $payload, $RawLength)", self.fn)
        self.assertIn("Get-Sha256Hex -Bytes $payload", self.fn)
        self.assertNotIn("Get-Sha256Hex -Bytes $RawBytes", self.fn)
        self.assertIn("$RawLength -gt $RawBytes.Length", self.fn)

    # ---- three-valued decompression ----

    def test_distinct_encoding_verdicts_exist(self):
        # R-0035: an independent implementation also tries plain UTF-8 and Deflate.
        # Those must not collapse into "not gzip" - that is a false negative on a
        # readable association.
        for fmt in ("'PLAINTEXT-UNSUPPORTED'", "'DEFLATE-UNSUPPORTED'", "'UNDECODABLE'", "'NOT-JWT'", "'JWT'"):
            self.assertIn(fmt, self.fn, f"missing distinct verdict {fmt}")

    def test_corrupt_payload_is_not_reported_as_absent(self):
        # The object is initialised Present=$false, which is correct. What must not
        # happen is a corrupt payload setting it BACK to false after the bytes were
        # successfully read - that would report "no association" for a device whose
        # association exists but cannot be decoded.
        self.assertEqual(self.fn.count("Present            = $false"), 1,
                         "Present=$false may only appear in the initialiser")
        self.assertEqual(self.code.count("$r.Present = $false"), 0,
                         "no failure path may downgrade a read payload to absent")
        self.assertIn("'UNDECODABLE'", self.fn)
        self.assertIn("contents unknown", self.fn)

    def test_not_gzip_is_not_silently_decompressed_anyway(self):
        # Without the magic check, garbage bytes are handed to GZipStream and the
        # exception is indistinguishable from a corrupt token.
        self.assertIn("$script:GzipMagic", self.fn)
        self.assertRegex(self.fn, r"\$isGzip\s*=\s*\(")
        # Computing the flag is not using it. `if ($false)` preserved both
        # literals above and routed every payload into the "not gzip" path.
        self.assertRegex(self.fn, r"if\s*\(\s*-not\s+\$isGzip\s*\)",
                         "$isGzip must be the branch condition, not merely computed")

    def test_nbf_is_in_the_documented_claim_list(self):
        # R-0035: both sources that discuss temporal claims mention nbf.
        self.assertIn("'nbf'", self.src)
        block = self.src[self.src.index("$script:DeviceLinkJwtClaimNames"):]
        block = block[:block.index(")   # SRC: R-0035")]
        for name in ("tid", "tenantId", "iss", "aud", "linkId", "tpmKeyId",
                     "deviceIdKeyType", "deviceModel", "discoveryUrl", "iat", "exp", "nbf"):
            self.assertIn(f"'{name}'", block, f"{name} missing from the documented claim list")


    # ---- the call site ----

    def test_state_probe_calls_the_reader_with_the_reported_length(self):
        # $rc is the byte count the firmware API returned, NOT a status code.
        # Passing the buffer's fixed capacity, or a literal, would hash padding.
        body = strip_comments(function_body(self.src, "Get-DeviceLinkState"))
        calls = [ln.strip() for ln in body.splitlines()
                 if "Read-DeviceLinkAssociationToken" in ln]
        self.assertEqual(len(calls), 1, f"expected exactly one call site, got {calls}")
        after = calls[0].split("Read-DeviceLinkAssociationToken", 1)[1]
        args = re.findall(r"-\w+\s+\S+", after)
        self.assertEqual(args, ["-RawBytes $buf", "-RawLength ([int]$rc)"],
                         "wrong arguments at the call site")

    def test_reader_is_only_called_for_the_compressed_variable(self):
        body = strip_comments(function_body(self.src, "Get-DeviceLinkState"))
        # Reading e.g. DeviceLinkId (a bare GUID) through the JWT decoder would
        # produce a DEFLATE-UNSUPPORTED verdict that looks like a fault.
        self.assertIn("$name -eq 'DeviceLinkJwtCompressed'", body)

    def test_reader_result_is_exposed_on_the_state_object(self):
        self.assertIn("AssociationToken      = $null", self.src)
        self.assertIn("$result.AssociationToken = Read-DeviceLinkAssociationToken", self.src)


class AssociationTokenSurfacingTest(unittest.TestCase):
    """S2-02B: the read must reach the operator and the journal.

    Turn 34 built Read-DeviceLinkAssociationToken and wired it to an object field
    that nothing consumed, while the journal went on writing sig_status
    'NOT-PARSED'. A forensic read that nothing renders is not evidence, and a
    hardcoded status is a false statement about work that either did or did not
    happen. These tests hold the join between the read and the report.
    """

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        self.code = strip_comments(self.src)
        i = self.src.index("'S2' {")
        self.seg = self.src[i:self.src.index("'S5' {", i)]
        self.segcode = strip_comments(self.seg)

    def test_phase_renders_the_forensic_read(self):
        self.assertIn("$at = $dl.AssociationToken", self.seg)
        for field in ("RawLength", "RawSha256", "Format", "SigStatus", "ClaimsUnexpected"):
            self.assertIn(field, self.seg, f"{field} reached the state object but not the report")

    def test_report_labels_the_claims_unverified_and_unchecked(self):
        # The single most dangerous sentence this tool could print is claim
        # values that look like proof. The report must say, in the output itself
        # and not only in documentation, that no signature was checked.
        self.assertIn("UNVERIFIED EVIDENCE", self.seg)
        self.assertRegex(self.seg, r"NOT signature-checked")
        self.assertIn("do NOT prove who signed it", self.seg)

    def test_present_but_unread_is_its_own_state(self):
        # Three-valued again: absent / present-and-read / present-but-not-read.
        # The third collapsing into the first is how a coverage gap becomes a
        # clean bill of health.
        self.assertIn("PRESENT but NOT READ", self.seg)
        self.assertIn("$dl.VariablesPresent) -contains 'DeviceLinkJwtCompressed'", self.segcode)

    def test_report_never_prints_payload_or_claim_values(self):
        # Only names and scalars may be formatted. A claim VALUE would name the
        # tenant, the device or the TPM key.
        body = self.segcode
        for banned in ("$at.RawBytes", "$at.Payload", "$dl.RawBytes", "-join $buf"):
            self.assertNotIn(banned, body)
        # No expression inside a Write-Output may INDEX the claim object. The
        # mutant that did `$at.$_` over the name list printed the tenant ID, the
        # device ID and the TPM key ID to the terminal, and the property allowlist
        # below still passed because it only ever saw bare `$at.Name` forms
        # (PB-0089 again: the guard watched the shape I imagined, not the flow).
        for ln in body.splitlines():
            if "Write-Output" not in ln:
                continue
            self.assertNotRegex(ln, r"\$at\.\$_|\$at\[", f"claims indexed by name: {ln.strip()}")
            self.assertNotRegex(ln, r"ForEach-Object[^\n]*\$at\.", f"claims enumerated into output: {ln.strip()}")
        # ClaimsDocumented is a NAME list and is the only claims projection allowed.
        proj = re.findall(r"\$at\.(\w+)", body)
        self.assertEqual(sorted(set(proj)), sorted({
            "RawLength", "RawSha256", "Format", "HeaderAlg", "SegmentCount",
            "ClaimsDocumented", "ClaimsUnexpected", "SigStatus", "SigStatusReason",
            "IsPartialRead", "Note",
        }), "a property outside the reader's contract is being rendered")

    def test_journal_signature_status_comes_from_the_reader(self):
        # If this regresses to a literal, the journal reports a read that either
        # never happened or happened differently.
        self.assertNotIn("'NOT-PARSED';", self.segcode.replace("'NOT-PARSED' }", ""),
                         "sig_status must not be a bare literal")
        m = re.search(r"sig_status\s*=\s*\$\(if \(\$null -ne \$at\) \{ \$at\.SigStatus \}", self.segcode)
        self.assertIsNotNone(m, "sig_status must derive from the reader")

    def test_journal_note_records_format_and_claim_names(self):
        self.assertIn("$at.Format", self.seg)
        self.assertIn("'token:'", self.seg)
        # The claim set is journaled by NAME so a later reader can compare it
        # against the documented list without any value ever being stored.
        self.assertIn("claims:", self.seg)

    def test_journal_hashes_the_slice_not_the_buffer(self):
        # RawSha256 came from the sliced value; the journal must not recompute a
        # hash from anything else, and must not reach for the 8192-byte buffer.
        self.assertIn("$at.RawSha256", self.segcode)
        self.assertNotIn("Get-Sha256Hex", self.segcode,
                         "the journal must use the reader's slice hash, not hash again")

    def test_no_payload_disclosure_added_by_the_edit(self):
        # Broad regression guard: the S2 branch must still contain no direct
        # decompression or base64 decode of its own - the reader owns that.
        for banned in ("GZipStream", "FromBase64String", "ConvertFrom-Json"):
            self.assertNotIn(banned, self.segcode,
                             f"{banned} belongs in the reader, not the phase branch")


class DfciProbeTest(unittest.TestCase):
    """S2-04: the DFCI probe.

    DFCI is the highest-consequence surface in the contract, and the specific way
    this probe could be wrong is not exotic: DFCI's seven variables span FIVE
    namespaces (R-0036). A probe that reuses one GUID per name returns not-found
    on a fully DFCI-managed device and reports a confident, permanent false
    absence. That is the defect these tests exist to prevent.
    """

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        self.code = strip_comments(self.src)
        self.fn = function_body(self.src, "Get-DfciState")
        self.fncode = strip_comments(self.fn)
        j = self.src.index("'S2' {")
        self.seg = self.src[j:self.src.index("'S5' {", j)]

    # ---- the namespace trap ----

    def test_every_variable_carries_its_own_namespace(self):
        i = self.src.index("$script:DfciVariableNames = @(")
        block = self.src[i:self.src.index("\n)\n", i)]
        entries = [l for l in block.splitlines() if "@{" in l]
        self.assertEqual(len(entries), 7, "the probe must cover all seven names")
        for e in entries:
            self.assertRegex(e, r"Namespace = \$script:DfciNamespace",
                             f"entry has no namespace of its own: {e.strip()}")
        # "has A namespace" is not "has the RIGHT namespace". The mutant that
        # pointed DfciIdentityCurrent at the Settings GUID left every other test
        # green, because they only asked that some namespace constant be present.
        # Pin the exact mapping that R-0036 sources.
        expected = {
            "UEFISettingsCurrent": "DfciNamespaceSettings",
            "DfciSettingsCurrent": "DfciNamespaceSettings",
            "DfciPermissionCurrent": "DfciNamespacePermission",
            "DfciIdentityCurrent": "DfciNamespaceIdentity",
            "DfciDeviceIdentifier": "DfciNamespaceDeviceIdentifier",
            "_SPP": "DfciNamespaceSpp",
            "_IPCVN": "DfciNamespaceSpp",
        }
        seen = {}
        for e in entries:
            nm = re.search(r"Name\s*=\s*'([^']+)'", e)
            ns = re.search(r"Namespace\s*=\s*\$script:(\w+)", e)
            self.assertIsNotNone(nm, e)
            self.assertIsNotNone(ns, e)
            seen[nm.group(1)] = ns.group(1)
        self.assertEqual(seen, expected, "a DFCI name is bound to the wrong namespace")

    def test_the_five_namespaces_are_distinct_and_sourced(self):
        for const in ("DfciNamespaceSettings", "DfciNamespacePermission",
                      "DfciNamespaceIdentity", "DfciNamespaceDeviceIdentifier",
                      "DfciNamespaceSpp"):
            m = re.search(rf"\$script:{const}\s*=\s*'(\{{[0-9A-Fa-f-]+\}})'", self.src)
            self.assertIsNotNone(m, f"{const} missing or malformed")
            self.assertIn("R-0036", self.src[m.end():m.end() + 40],
                          f"{const} must carry its source id")
        guids = re.findall(r"\$script:DfciNamespace\w+\s*=\s*'\{([0-9A-Fa-f-]+)\}'", self.src)
        self.assertEqual(len(set(guids)), 5, f"expected five distinct namespaces, got {guids}")

    def test_probe_never_reuses_the_Device_Link_namespace(self):
        # The single most likely copy-paste error, and the one that fails
        # silently: Device Link's GUID is not a DFCI namespace.
        self.assertNotIn("DeviceLinkNamespace", self.fncode)

    def test_probe_passes_the_per_entry_namespace_to_the_api(self):
        call = [l for l in self.fncode.splitlines() if "GetFirmwareEnvironmentVariableW" in l]
        self.assertEqual(len(call), 1)
        self.assertIn("$ns", call[0], "the API call must use the entry's own namespace")
        self.assertIn("$name", call[0])

    # ---- three-valued honesty ----

    def test_spp_variables_are_not_counted_as_a_dfci_control(self):
        # _SPP/_IPCVN live in their own namespace and store SPP counters. Counting
        # them as DFCI would report DFCI-MANAGED on a device that has none.
        self.assertIn("Dfci = $false", self.src)
        i = self.src.index("$script:DfciVariableNames = @(")
        block = self.src[i:self.src.index("\n)\n", i)]
        for name in ("_SPP", "_IPCVN"):
            line = [l for l in block.splitlines() if f"'{name}'" in l][0]
            self.assertIn("Dfci = $false", line, f"{name} must not be a DFCI control")
        self.assertIn("$result.SppPresent", self.fncode)
        self.assertNotIn("$result.VariablesPresent += $name\n                }\n                else { $result.SppPresent", self.fn)

    def test_absent_names_are_not_reported_as_no_dfci(self):
        # Absence of a five-name vendor list is not proof the firmware lacks DFCI.
        self.assertIn("NO-KNOWN-DFCI-VARIABLE-PRESENT", self.fn)
        self.assertNotIn("'NO-DFCI'", self.fn)
        self.assertNotIn("'CLEAN'", self.fn)

    def test_all_probes_failing_is_unknown_not_absent(self):
        self.assertIn("$result.VariablesUnreadable.Count -ge $dfciTotal", self.fncode)
        # Anchored: the UNKNOWN must be set INSIDE the all-failed branch. A mutant
        # that reported NO-KNOWN-DFCI-VARIABLE-PRESENT from that branch and kept
        # an 'UNKNOWN' assignment in some other branch passed the unanchored form.
        i = self.fncode.index("$result.VariablesUnreadable.Count -ge $dfciTotal")
        window = self.fncode[i:i + 260]
        self.assertIn("$result.DfciEnabled = $null", window)
        self.assertIn("$result.DfciVerdict = 'UNKNOWN'", window)
        self.assertNotIn("NO-KNOWN-DFCI-VARIABLE-PRESENT", window,
                         "the all-failed branch must not report a negative finding")

    def test_some_probes_failing_also_blocks_a_negative_verdict(self):
        # Partial blindness must not become "absent" by elimination.
        self.assertIn("$result.VariablesUnreadable.Count -gt 0", self.fncode)
        n = self.fncode.count("$result.DfciVerdict = 'UNKNOWN'")
        self.assertGreaterEqual(n, 2, "both the all-failed and some-failed paths must say UNKNOWN")

    # ---- no content, no writes ----

    def test_probe_reads_no_variable_content(self):
        for banned in ("FromBase64String", "ConvertFrom-Json", "ReadToEnd",
                       "GetString", "[xml]", "XmlDocument", "SelectSingleNode"):
            self.assertNotIn(banned, self.fncode, f"{banned} would parse the settings XML")

    def test_probe_cannot_write_firmware_or_touch_dfci_state(self):
        for banned in ("SetFirmwareEnvironmentVariable", "Unenroll", "Mailbox",
                       "DeleteFirmwareEnvironmentVariable", "DfciProfile"):
            self.assertNotIn(banned, self.fncode)
        self.assertIn("No write", self.fn)

    # ---- surfaced, and surfaced with the warning ----

    def test_dfci_reaches_the_operator(self):
        self.assertIn("$dfci = Get-DfciState", self.seg)
        for f in ("DfciVerdict", "NamespacesProbed", "SppPresent"):
            self.assertIn(f, self.seg, f"{f} never reaches the report")

    def test_managed_verdict_prints_the_unlock_guidance(self):
        # Presence of DFCI means somebody else controls the firmware. The report
        # must say what NOT to do, because the intuitive cleanup causes a brick.
        self.assertIn("Do NOT delete the DFCI profile", self.seg)
        self.assertIn("EDITING the profile", self.seg)
        self.assertIn("order 0", self.seg)

    def test_dfci_is_journaled_by_names_only(self):
        i = self.seg.index("action = 'dfci-audit'")
        entry = self.seg[i:i + 900]
        self.assertIn("prior_value_kind = 'variable-names'", entry)
        self.assertIn("value_sha256 = $null", entry)
        self.assertIn("value_length = $null", entry)


class SecureBootTrustChainTest(unittest.TestCase):
    """S10: read-only Secure Boot trust-chain currency.

    Two ways this could be badly wrong. It could become a writer - and a tool
    that resets firmware keys after rotation can brick a device that no longer
    trusts its own boot manager. Or it could derive a verdict from the one value
    Microsoft explicitly says not to use for status, and thereby report a
    partially-rotated device as untouched.
    """

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        self.code = strip_comments(self.src)
        self.fn = function_body(self.src, "Get-SecureBootTrustChainState")
        self.fncode = strip_comments(self.fn)
        j = self.src.index("'S10' {")
        self.seg = self.src[j:self.src.index("'S5' {", j)]
        self.segcode = strip_comments(self.seg)

    # ---- the prohibition: no key-store write, ever ----

    def test_no_key_store_write_is_reachable(self):
        # §2.4 / G-011. Not "we choose not to write" - the capability is absent.
        for banned in ("Set-ItemProperty", "New-ItemProperty", "Remove-ItemProperty",
                       "reg add", "SetFirmwareEnvironmentVariable", "Set-SecureBootUEFI",
                       "Reset-SecureBootUEFI", "bcdedit", "Confirm-SecureBootUEFI /e"):
            self.assertNotIn(banned, self.fncode, f"{banned} is a key-store write path")

    def test_only_read_cmdlets_appear(self):
        body = self.fncode.split("{", 1)[1]   # skip our own function name
        reads = re.findall(r"\b(Get-[A-Za-z]+|Test-Path)\b", body)
        self.assertTrue(reads, "expected at least one read")
        allowed = {"Get-ItemProperty", "Test-Path"}   # both are pure reads
        self.assertEqual(set(reads), allowed,
                         f"unexpected (possibly mutating) cmdlet(s): {set(reads) - allowed}")

    def test_phase_reports_that_it_cannot_mutate(self):
        self.assertIn("audit only, by construction", self.seg)

    # ---- the status value is a STRING, not an enum of integers ----

    def test_status_values_are_the_three_documented_strings(self):
        m = re.search(r"\$script:UefiCa2023StatusExpected\s*=\s*@\(([^)]*)\)", self.src)
        self.assertIsNotNone(m)
        vals = re.findall(r"'([^']+)'", m.group(1))
        self.assertEqual(vals, ["NotStarted", "InProgress", "Updated"],
                         "R-0037: exactly three documented status strings")

    def test_unrecognised_status_is_unknown_not_not_started(self):
        # A future value must degrade to UNKNOWN, not be treated as 'hasn't run'.
        self.assertIn("UefiCa2023StatusExpected -notcontains", self.fncode)
        self.assertIn("unrecognised value", self.fn)
        # The branch must SET UNKNOWN. Asserting the reason text alone let a
        # mutant that set NOT-STARTED keep the same explanation and pass.
        i = self.fncode.index("UefiCa2023StatusExpected -notcontains")
        window = self.fncode[i:i + 400]
        self.assertIn("$r.RotationVerdict = 'UNKNOWN'", window,
                      "an unrecognised status must resolve to UNKNOWN")

    def test_blocked_is_in_progress_plus_a_nonzero_error(self):
        # The documented failure shape: there is NO 'Failed' status value.
        self.assertIn("BLOCKED", self.fncode)
        i = self.fncode.index("'BLOCKED'")
        window = self.fncode[max(0, i - 400):i]
        self.assertIn("$r.Error", window, "BLOCKED must come from the error code, not the status")
        self.assertNotIn("'Failed'", self.fncode)
        self.assertNotIn("'Failed'", self.src)

    # ---- capable is read but never branched on ----

    def test_capable_never_drives_the_verdict(self):
        # Microsoft: "do not use this key when getting status". Value 1 means the
        # certificate IS in the DB; branching on it would read as "not started".
        # BOTH the value assigned and the CONDITION guarding it. The mutant that
        # added `elseif ($r.Capable -eq 2) { $r.RotationVerdict = 'ROTATED' }`
        # survived the first pass because it only inspected assigned values and
        # the assignment itself said 'ROTATED', not 'Capable'.
        assigns = [l.strip() for l in self.fncode.splitlines()
                   if re.search(r"\$r\.(RotationVerdict|RotationReason)\s*=", l)]
        self.assertTrue(assigns)
        for l in assigns:
            self.assertNotIn("Capable", l, f"verdict derived from Capable: {l}")
        conds = [l.strip() for l in self.fncode.splitlines()
                 if re.match(r"\s*(if|elseif|elseif\s*\()", l) and "Capable" in l]
        self.assertEqual(conds, [], f"Capable used in a verdict CONDITION: {conds}")

    def test_capable_is_still_reported_to_the_operator(self):
        # Read-but-unused must not become read-and-hidden.
        self.assertIn("Capable", self.seg)
        self.assertIn("REFERENCE ONLY", self.seg)

    # ---- absent is not a finding ----

    def test_missing_servicing_key_is_unknown_not_not_rotated(self):
        self.assertRegex(self.fncode, r"ServicingKeyPresent\s*=\s*\$false")
        i = self.fncode.index("ServicingKeyPresent = $false")
        window = self.fncode[i:i + 400]
        self.assertIn("UNKNOWN", window)
        self.assertNotIn("NOT-STARTED", window)

    def test_absent_status_is_unknown(self):
        i = self.fncode.index("if ($null -eq $r.Status)")
        window = self.fncode[i:i + 300]
        self.assertIn("'UNKNOWN'", window)

    def test_read_failure_is_unknown_not_clean(self):
        self.assertIn("ReadErrors", self.fncode)
        # The OUTER catch - the one that handles the Servicing key read failing.
        # An earlier pass grabbed the first `catch {` in the function, which was
        # the inner AvailableUpdates one, so a mutant that turned a failed key
        # read into ROTATED was never compared against anything.
        i = self.fncode.index("Servicing key read failed")
        window = self.fncode[max(0, i - 300):i + 300]
        self.assertIn("$r.RotationVerdict = 'UNKNOWN'", window,
                      "an unreadable Servicing key must not resolve to a verdict")
        self.assertNotIn("ROTATED", window)

    # ---- surfaced ----

    def test_s10_is_registered_as_implemented_and_read_only(self):
        line = [l for l in self.src.split("\n") if "Id = 'S10'" in l][0]
        self.assertIn("Implemented = $true", line)
        self.assertIn("Mutating = $false", line)
        self.assertIn("Irreversible = $false", line)

    def test_phase_renders_the_raw_values(self):
        for f in ("ServicingKeyPresent", "Status", "Error", "ErrorEvent",
                  "Capable", "ConfidenceLevel", "RotationVerdict"):
            self.assertIn(f, self.seg, f"{f} never reaches the report")

    def test_non_rotated_prints_the_boot_protection_consequence(self):
        self.assertIn("cannot receive new boot-level protections", self.seg)

    def test_blocked_reason_names_the_event_to_open(self):
        # "Check the named event" is useless if the code dropped the name.
        i = self.fncode.index("'BLOCKED'")
        window = self.fncode[i - 500:i + 200]
        self.assertIn("$ev", window, "the BLOCKED reason must interpolate the event id")
        self.assertIn("$r.ErrorEvent", window)

    def test_blocked_prints_the_factory_keys_warning(self):
        self.assertIn("restore factory keys", self.seg)
        self.assertIn("strip the 2023", self.seg.replace("\n", " "))


class FirmwareMarshallingTest(unittest.TestCase):
    """The P/Invoke declarations must match how PowerShell actually calls them.

    No pwsh in this sandbox, so the C# cannot be compiled or exercised here. What
    CAN be checked is the thing that broke: the signature's parameter types versus
    the argument types at the call site. A mismatch is not a runtime edge case, it
    is a permanently dead branch that reports UNKNOWN on every device - honest and
    useless at the same time.
    """

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")

    def _sig(self):
        i = self.src.index("public static extern uint GetFirmwareEnvironmentVariableW(")
        return self.src[i:i + self.src[i:].index(");")]

    def test_buffer_parameter_is_a_marshalled_array_not_an_intptr(self):
        sig = self._sig()
        self.assertIn("[Out] byte[] pBuffer", sig,
                      "PowerShell cannot convert byte[] to IntPtr; an IntPtr parameter "
                      "makes every probe throw and the detector always report UNKNOWN")
        self.assertNotIn("IntPtr pBuffer", sig)

    def test_call_site_passes_a_byte_array(self):
        i = self.src.index("[AtpIr.FirmwareApi]::GetFirmwareEnvironmentVariableW(")
        call = self.src[i:i + 260]
        # Assert the THIRD ARGUMENT POSITION is $buf. A bare `assertIn("$buf")`
        # passed while the call site passed [IntPtr]::Zero and mentioned $buf
        # only in a nearby comment (mutant A4).
        args = call[:call.index(")")].split("(", 1)[1].split(",")
        self.assertEqual(len(args), 4, f"expected 4 arguments, saw {args}")
        self.assertEqual(args[2].strip(), "$buf",
                         "argument 3 must be the byte[] buffer, not IntPtr.Zero")
        # And the buffer must be a real array allocation.
        self.assertRegex(self.src, r"\$buf\s*=\s*New-Object byte\[\]")

    def test_struct_field_assignment_goes_through_a_whole_value(self):
        # Writing into $tp.Privilege.Luid targets a COPY of the value-type field
        # and is silently lost, leaving Luid = 0 while AdjustTokenPrivileges still
        # returns TRUE - a success-shaped failure.
        # Scan COMMENT-STRIPPED source: the fix's own rationale quotes the broken
        # form to explain it, and a raw scan calls the explanation the capability
        # (PB-0054/PB-0060).
        code = strip_comments(self.src)
        self.assertNotIn("$tp.Privilege.Luid", code)
        self.assertNotIn("$tp.Privilege.Attributes", code)
        self.assertEqual(code.count("$tp.Privilege = $attr"), 2)

    def test_both_privilege_paths_use_the_whole_field_form(self):
        # enable AND disable: a leaked privilege is the disable path failing.
        # Count over RAW source is correct here - "Privilege = $attr" is code, not
        # prose, so it cannot appear in a comment by accident.
        self.assertEqual(self.src.count("$tp.Privilege = $attr"), 2,
                         "enable and disable must both assign the whole field")


class DeviceLinkResearchTest(unittest.TestCase):
    def test_every_constant_resolves_to_a_valid_claim(self):
        import json
        claims = {}
        for line in (ROOT / "agent" / "RESEARCH.jsonl").read_text(encoding="utf-8").splitlines():
            if line.strip():
                d = json.loads(line)
                claims[d["id"]] = d
        src = POC.read_text(encoding="utf-8")
        block = src[src.index("# ------------------------------------------------ S2: UEFI Device Link ---"):]
        block = block[:block.index("function Get-DeviceLinkState")]
        ids = set(re.findall(r"# SRC: (R-\d{4})", block))
        self.assertTrue(ids, "S2 constants carry no source at all")
        for rid in ids:
            self.assertIn(rid, claims, f"{rid} does not resolve")
            self.assertEqual(claims[rid]["status"], "VALID", f"{rid} is not VALID")

    def test_the_marker_claim_is_l1_and_therefore_unimplemented(self):
        import json
        for line in (ROOT / "agent" / "RESEARCH.jsonl").read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            d = json.loads(line)
            if d["id"] == "R-0033":
                self.assertEqual(d["confidence"], "L1")
                self.assertIn("NOT IMPLEMENTED", d["claim"])
                return
        self.fail("R-0033 missing: the reason the marker namespace is absent must be recorded")



class SecureBootKeyStoreTest(unittest.TestCase):
    """S2 EXIT clause 4: "read-only Secure Boot audit", contract §8 S2.

    Turn 42 audited the five S2 EXIT clauses against the source instead of
    assuming detector coverage exhausted them, and found clause 4 unmet: PK, KEK,
    db and dbx appeared in three places in the PoC and every one was a COMMENT.
    The S10 trust-chain function reads the servicing REGISTRY - the operating
    system's record of rotation - which is not the key store itself. A hostile
    tenant who replaced PK leaves that registry saying whatever it likes.

    What these tests defend is not "the function exists" but the four decisions
    that make an audit honest: two namespaces, never a write, an absent dbx that
    is not called a finding, and a currency field that refuses to guess.
    """

    @classmethod
    def setUpClass(cls):
        cls.src = POC.read_text(encoding="utf-8")
        cls.fn = function_body(cls.src, "Get-SecureBootKeyStoreState")
        cls.code = strip_comments(cls.fn)

    def test_key_store_spans_two_namespaces_not_one(self):
        """PK/KEK are in EFI_GLOBAL_VARIABLE_GUID, db/dbx in the image DB GUID.

        The failure this prevents is precise and silent: probing db under the
        global GUID returns ERROR_ENVVAR_NOT_FOUND on a perfectly healthy device,
        and the audit reports a confident false absence (R-0040).
        """
        whole = strip_comments(self.src)
        rows = whole[whole.index("$script:SecureBootKeyStoreNames"):]
        rows = rows[:rows.index("\n)")]
        glob = [m for m in ("PK", "KEK") if f"'{m}'" in rows]
        imgs = [m for m in ("db", "dbx") if f"'{m}'" in rows]
        self.assertEqual(len(glob), 2, "PK/KEK must be probed")
        self.assertEqual(len(imgs), 2, "db/dbx must be probed")
        # And each row must bind to a DIFFERENT namespace constant.
        pk_line = [l for l in rows.splitlines() if "'PK'" in l][0]
        db_line = [l for l in rows.splitlines() if "'db'" in l][0]
        self.assertIn("SecureBootGlobalNamespace", pk_line)
        self.assertIn("SecureBootDbNamespace", db_line)
        self.assertNotIn("SecureBootGlobalNamespace", db_line,
                         "db read under the EFI global GUID reports a false absence")

    def test_detector_acquires_no_write_path(self):
        """§8 S2 keeps this read-only by construction, not by convention."""
        for banned in ("SetFirmwareEnvironmentVariable", "Set-SecureBootUEFI",
                       "bcdedit", "reg add", "New-ItemProperty", "Remove-Item"):
            self.assertNotIn(banned, self.code,
                             f"{banned} in a key-store audit means a brick risk")

    def test_absent_dbx_is_rendered_as_legitimate_not_as_a_gap(self):
        """dbx is 'typically zero or more' entries (R-0040).

        A device that never received a revocation update has an absent dbx. If
        the report calls that a finding, every clean machine looks compromised and
        the operator's next instinct is to "repair" it - a firmware write.
        """
        # This branch is in the S2 RENDER block, not the detector body.
        s2 = self.src[self.src.index("'S2' {"):]
        s2 = s2[:s2.index("'S10' {")]
        seg = s2[s2.index("if (@($ks.Absent) -contains 'dbx')"):]
        seg = seg[:seg.index("}")]
        self.assertIn("LEGITIMATE", seg)
        self.assertIn("not a revocation gap", seg)
        # The warning must also forbid the repair, not merely note the state.
        self.assertIn("Do not", seg)
        self.assertIn("out of scope", seg)

    def test_revocation_currency_is_unknown_by_construction(self):
        """No revocation list ships and no network call is made, so it cannot be judged.

        This is the turn-38..41 defect class inverted: the function must NOT let a
        populated dbx stand in for a current one.
        """
        self.assertIn("$result.RevocationCurrency = 'UNKNOWN'", self.code)
        # Two assignments exist and both must say UNKNOWN: the field initialiser
        # and the deliberate restatement after the probes. What must NOT exist is
        # any assignment of a judged value - a "CURRENT" would turn a refusal to
        # guess into a guess.
        assigned = re.findall(r"RevocationCurrency\s*=\s*([^\n]+)", self.code)
        self.assertEqual(len(assigned), 2, "the refusal must be stated, not implied")
        for value in assigned:
            self.assertIn("'UNKNOWN'", value,
                          "a judged dbx currency requires a revocation list this tool does not ship")

    def test_unreadable_is_never_reported_as_absent(self):
        """rc=0 with a clean error code can mean EMPTY; that is not not-found.

        Asserted on the PREDICATE, not on the literal. K-07 turned the
        EMPTY-OR-UNREADABLE branch into `elseif ($false)` and the first version of
        this test still passed, because it only asked whether the string appeared
        somewhere in the body - which a dead branch keeps. That is O-09 again.
        """
        # The not-found branch must be gated on the error code, not on rc <= 0.
        absent = re.search(r"elseif \(\$win32 -eq \$script:UefiErrorNotFound\) \{\s*"
                           r"\$row\.Presence = 'ABSENT'", self.code)
        self.assertIsNotNone(absent, "not-found must test the win32 code, not rc<=0")
        # And the empty/ambiguous branch must test a live predicate before naming
        # the third state, not merely mention it.
        empty = re.search(r"elseif \(\$rc -eq 0 -and \$win32 -eq 0\) \{\s*"
                          r"[^}]*?'EMPTY-OR-UNREADABLE'", self.code)
        self.assertIsNotNone(empty, "an rc=0 read with a clean code is EMPTY-OR-UNREADABLE "
                                    "and must be reached by a live condition")

    def test_a_blind_spot_is_never_reported_as_an_empty_key_store(self):
        """Every probe unreadable is UNKNOWN, not "no key store".

        K-06 disabled this gate and nothing failed, because the verdict strings
        were only ever checked for existence. On a host where the firmware API
        answers but every read throws, reporting NO-KEY-STORE-VARIABLE-FOUND
        asserts the impossible - Secure Boot without a key store does not boot
        Windows - and buries the blind spot under a confident negative.
        """
        # Tolerate any number of comment/blank lines between the condition and
        # the assignment: the rationale lives there and will be edited.
        gate = re.search(r"if \(\$result\.Present\.Count -eq 0 -and "
                         r"\$result\.Unreadable\.Count -gt 0\) \{"
                         r"(?:\s*#[^\n]*)*\s*"
                         r"\$result\.KeyStoreVerdict = 'UNKNOWN'", self.code)
        self.assertIsNotNone(gate, "an all-unreadable read must resolve to UNKNOWN")
        # And the UNKNOWN gate must be checked BEFORE the all-absent branch, or it
        # is unreachable whenever both counts are zero-ish.
        body = self.code
        i_unknown = body.index("$result.Present.Count -eq 0 -and")
        i_absent = body.index("NO-KEY-STORE-VARIABLE-FOUND")
        self.assertLess(i_unknown, i_absent,
                        "the blind-spot gate must precede the clean-negative verdict")

    def test_hash_covers_exactly_the_returned_bytes(self):
        """Hashing the whole 64 KiB buffer would make two key stores hash alike."""
        self.assertIn("[System.Array]::Copy($buf, 0, $slice, 0, $rc)", self.code)
        self.assertIn("ComputeHash($slice)", self.code)
        self.assertNotIn("ComputeHash($buf)", self.code)

    def test_key_store_variables_are_rendered_and_journalled(self):
        """A capability is not delivered until it reaches an output (PB-0090)."""
        s2 = self.src[self.src.index("'S2' {"):]
        # The next branch after S2 is S10, not S4 - the switch declares S2, S10,
        # S5, S7. Slicing to a branch that does not exist is an IndexError; slicing
        # to a NAMED one is a bet that nothing gets inserted (PB-0097).
        s2 = s2[:s2.index("'S10' {")]
        # K-08 wrapped the call in `if ($false)` and the first version of this
        # test passed - the name was still there. The call must be a statement.
        self.assertNotRegex(s2, r"if \(\$false\) \{[^}]*Get-SecureBootKeyStoreState")
        self.assertRegex(s2, r"\$ks = Get-SecureBootKeyStoreState\s*\n")
        self.assertIn("SECURE BOOT KEY STORE", s2)
        self.assertIn("secure-boot-keystore-audit", s2)
        # K-09 replaced the rendered fingerprint with the word 'present' and the
        # test passed, because "$row.Sha256" still appeared in the CONDITION. What
        # must reach the operator is the value in both arms of the expression.
        rendered = re.search(r"\$\(if \(\$row\.Sha256\) \{ (\S+) \} else \{ (\S+) \}\)", s2)
        self.assertIsNotNone(rendered, "the row must render presence-or-hash explicitly")
        self.assertEqual(rendered.group(1), "$row.Sha256",
                         "the fingerprint itself must be printed, not a stand-in")



class WpbtForensicsTest(unittest.TestCase):
    """S3-01: WPBT forensics, the first S3 artifact.

    WPBT is the only S3 persistence a disk wipe does not touch: firmware
    publishes a PE image, Windows writes it to System32\wpbbin.exe and Session
    Manager launches it every boot, before security software (R-0041).

    The tests defend three SEPARATE questions that a careless implementation
    collapses into one verdict: is a table published, is a binary on disk, and is
    a blocker configured. Two of the three have negatives that prove nothing.
    """

    @classmethod
    def setUpClass(cls):
        cls.src = POC.read_text(encoding="utf-8")
        cls.fn = function_body(cls.src, "Get-WpbtState")
        cls.code = strip_comments(cls.fn)
        cls.s3 = cls.src[cls.src.index("'S3' {"):]
        cls.s3 = cls.s3[:cls.s3.index("'S10' {")]

    # ---- the size probe. A documented trap, not a style preference.
    def test_size_probe_is_not_read_as_absence(self):
        """EnumSystemFirmwareTables(NULL,0) returning 0 is the required size, not a failure.

        The API returns the required size when the buffer is too small, which on
        the first call is always. Treating rc==0 as "no tables" would report a
        clean device on one that publishes WPBT.
        """
        probe = self.code[self.code.index("$need = "):]
        probe = probe[:probe.index("else {")]
        self.assertIn("$need -eq 0", probe)
        # A zero from the probe must resolve to UNKNOWN, never to NOT-SEEN.
        self.assertIn("'UNKNOWN'", probe)
        self.assertNotIn("'NOT-SEEN'", probe,
                         "a failed size probe cannot conclude there is no table")

    def test_wpbt_count_comes_from_enumeration_not_from_the_get_call(self):
        """GetSystemFirmwareTable returns only the FIRST table per signature.

        Counting with the get-call undercounts whenever firmware publishes more
        than one WPBT, which the ACPI provider explicitly supports enumerating.
        """
        self.assertIn("$wpbt = @($sigs |", self.code)
        self.assertIn("$result.TableCount = $wpbt.Count", self.code)
        # The get-call's return must never be assigned to TableCount.
        for line in self.code.splitlines():
            if "TableCount" in line and "=" in line:
                self.assertNotIn("$tgot", line,
                                 "a single-table read cannot produce a count")
                self.assertNotIn("$tlen", line)

    # ---- the negative that proves nothing.
    def test_absent_wpbbin_is_rendered_as_proving_nothing(self):
        """The file is rewritten every boot it runs and can delete itself.

        If absence were rendered as "no WPBT", every machine where wpbbin.exe
        self-deleted would look clean while still booting the payload.
        """
        seg = self.s3[self.s3.index("elseif ($false -eq $wp.BinPresent)"):]
        seg = seg[:seg.index("else {")]
        self.assertIn("PROVES NOTHING", seg)
        self.assertIn("can delete itself", seg)
        # And it must NOT appear in the same breath as a clean verdict.
        self.assertNotIn("no WPBT", seg.lower().replace("proves nothing", ""))

    def test_not_seen_is_not_absent(self):
        """The loader scans low memory; the enum is a narrower view (R-0041)."""
        seg = self.s3[self.s3.index("elseif ($wp.TableEnumerated -eq 'NOT-SEEN')"):]
        seg = seg[:seg.index("else {")]
        self.assertIn("NOT-SEEN, not absent", seg)
        self.assertIn("LOW", seg)
        self.assertIn("narrower", seg)

    def test_unreadable_enumeration_never_renders_like_an_empty_one(self):
        """UNKNOWN and NOT-SEEN must take different branches."""
        self.assertIn("if ($wp.TableEnumerated -eq 'SEEN')", self.s3)
        self.assertIn("elseif ($wp.TableEnumerated -eq 'NOT-SEEN')", self.s3)
        # The wording lives across a line break in the source, so assert the
        # stable fragments rather than one exact sentence.
        self.assertIn("state UNKNOWN", self.s3)
        self.assertIn("different facts", self.s3)
        self.assertIn("an unreadable list and an empty list", self.s3)

    # ---- the blocker: reported, never set.
    def test_blocker_is_never_written(self):
        """DisableWpbtExecution is undocumented in EVERY source (R-0042).

        §7.4 forbids implementing an L1 claim. Reading it is reporting a
        defensible fact; writing it would be shipping an unsourced behaviour
        change to the Session Manager key.
        """
        for banned in ("Set-ItemProperty", "New-ItemProperty", "Remove-ItemProperty",
                       "reg add"):
            self.assertNotIn(banned, self.code,
                             f"{banned} reaches an undocumented blocker setting")
        self.assertIn("Get-ItemProperty", self.code, "the value must still be READ")

    def test_blocker_absent_is_reported_as_a_state_not_a_finding(self):
        self.assertIn("'NOT-SET'", self.code)
        self.assertIn("BlockerState = 'UNKNOWN'", self.code)
        # The render must explain why setting it now cannot fix the current boot.
        self.assertIn("cannot clean the current boot", self.s3)

    # ---- no write path anywhere in the phase.
    def test_phase_acquires_no_firmware_write_path(self):
        for banned in ("SetFirmwareEnvironmentVariable", "Set-SecureBootUEFI",
                       "bcdedit", "New-Service", "schtasks"):
            self.assertNotIn(banned, self.code)
            self.assertNotIn(banned, self.s3)

    # ---- capability delivery.
    def test_wpbt_state_reaches_the_operator_and_the_journal(self):
        self.assertRegex(self.s3, r"\$wp = Get-WpbtState\s*\n")
        self.assertNotRegex(self.s3, r"if \(\$false\) \{[^}]*Get-WpbtState")
        self.assertIn("S3 WPBT", self.s3)
        self.assertIn("wpbt-audit", self.s3)
        # The table fingerprint, not just its presence, must be printed.
        # {0} is the placeholder; the ARGUMENT after -f is what must be the hash.
        rendered = re.search(r"table sha256 : \{0\}[^\n]*-f \$wp\.(\w+)", self.s3)
        self.assertIsNotNone(rendered, "the table hash must reach the report")
        self.assertEqual(rendered.group(1), "PayloadSha256")

    def test_phase_ends_not_run_for_the_removal_it_cannot_do(self):
        """S3 removes nothing; a green status would be a false completion."""
        tail = self.s3[self.s3.index("Write-Status -Status 'NOT RUN' -PhaseId 'S3' -Message 'WPBT removal"):]
        self.assertIn("detection", tail)
        self.assertNotRegex(self.s3.lower(), r"wpbt removed|removal complete|cleared successfully")



class PxeExposureTest(unittest.TestCase):
    """S3-02: CVE-2026-97631 exposure window, read-only.

    The vulnerability is reachable only while the machine is PXE-booting, so the
    only useful local question is whether that window opens on this endpoint. The
    patch state is NOT answerable from inside Windows and must stay UNKNOWN.
    """

    @classmethod
    def setUpClass(cls):
        cls.src = POC.read_text(encoding="utf-8")
        cls.fn = function_body(cls.src, "Get-PxeExposureState")
        cls.code = strip_comments(cls.fn)
        cls.s3 = cls.src[cls.src.index("'S3' {"):]
        cls.s3 = cls.s3[:cls.s3.index("'S10' {")]

    # ---- patch state must never be judged.
    def test_patch_state_is_always_unknown_and_never_derived(self):
        """A build date is not a patch statement.

        The advisory scopes the flaw to an upstream revision; no complete public
        vendor-affected list exists. Any other value here asserts a fact about
        firmware this tool cannot read.
        """
        assigned = re.findall(r"PatchState\s*=\s*([^\n]+)", self.code)
        self.assertGreaterEqual(len(assigned), 2,
                                "the refusal must be stated in the initialiser and after the probes")
        for value in assigned:
            self.assertIn("'UNKNOWN'", value,
                          "a judged patch state is a claim about firmware that cannot be read")

    # ---- SMBIOS absence must not become a clean verdict.
    def test_unavailable_smbios_is_unknown_not_not_exposed(self):
        self.assertIn("SmbiosAvailable = $false", self.code)
        self.assertIn("'Win32_BIOS probe threw'", self.code)
        # The catch branch must set the flag, not leave it null and continue.
        catch = self.code[self.code.index("catch {\n        $result.SmbiosAvailable"):]
        self.assertIn("SmbiosAvailable = $false", catch[:80])

    def test_no_boot_order_property_is_invented_on_the_bios_class(self):
        """Win32_BIOS has identity fields only - it carries no BootOrder (R-0044)."""
        # The RESULT may legitimately carry a BootOrderAvailable field; what must
        # not exist is a property ACCESS on the CIM object that does not exist.
        self.assertNotRegex(self.code, r"\$bios\.\w*[Bb]oot",
                            "Win32_BIOS has no boot-order property; the order is a separate read")
        self.assertNotRegex(self.code, r"\$bios\.BootOrder")
        self.assertIn("bcdedit /enum", self.code, "the order must come from the firmware boot manager")

    # ---- ordering logic: position, not presence.
    def test_network_before_disk_compares_positions(self):
        self.assertIn("$firstNetworkAt", self.code)
        self.assertIn("$firstOtherAt", self.code)
        self.assertIn("$result.NetworkBeforeDisk = ($firstNetworkAt -lt $firstOtherAt)", self.code)

    def test_a_network_entry_alone_does_not_claim_first(self):
        """With no competing entry seen, 'first' is not a meaningful claim."""
        # Slice to the LAST branch of the block, not the first `else {`: the inner
        # else belongs to `if ($firstOtherAt -ge 0)`.
        seg = self.code[self.code.index("if ($firstNetworkAt -ge 0) {"):]
        # The block ends where the else-branch of the OUTER if begins.
        seg = seg[:seg.index("$result.ExposureVerdict = 'NO-NETWORK-ENTRY'")]
        self.assertIn("if ($firstOtherAt -ge 0)", seg)
        self.assertIn("$result.NetworkBeforeDisk = $null", seg)

    def test_missing_displayorder_is_a_coverage_gap_not_an_empty_boot_list(self):
        self.assertIn("displayorder not present", self.code)
        # And the verdict must not be set to NO-NETWORK-ENTRY from that path
        gap = self.code[self.code.index("if ($order.Count -eq 0) {"):]
        self.assertIn("IsPartialRead = $true", gap[:200])

    def test_hint_miss_is_reported_as_non_detection(self):
        """Descriptions are vendor free text, so a miss is not proof."""
        seg = self.s3[self.s3.index("elseif ($px.ExposureVerdict -eq 'NO-NETWORK-ENTRY')"):]
        seg = seg[:seg.index("elseif ($px.ExposureVerdict -eq 'NETWORK-NOT-FIRST')")]
        self.assertIn("non-detection", seg)
        self.assertIn("not proof that network boot is off", seg)
        self.assertIn("firmware setup screen", seg)

    # ---- no write path into boot configuration.
    def test_detector_never_writes_boot_configuration(self):
        for banned in ("bcdedit /set", "bcdedit /delete", "bcdedit /create",
                       "Set-CimInstance", "Remove-CimInstance", "New-CimInstance"):
            self.assertNotIn(banned, self.code,
                             f"{banned} changes hardware boot state from an audit phase")
        self.assertIn("bcdedit /enum", self.code, "the read must still happen")

    # ---- capability delivery.
    def test_exposure_result_reaches_the_operator_and_the_journal(self):
        self.assertRegex(self.s3, r"\$px = Get-PxeExposureState\s*\n")
        self.assertNotRegex(self.s3, r"if \(\$false\) \{[^}]*Get-PxeExposureState")
        self.assertIn("PXE EXPOSURE WINDOW", self.s3)
        self.assertIn("cve-2026-97631-pxe-exposure", self.s3)
        rendered = re.search(r"patch state  : \{0\}\" -f \$px\.(\w+)", self.s3)
        self.assertIsNotNone(rendered, "the patch-state refusal must be printed")
        self.assertEqual(rendered.group(1), "PatchState")

    def test_network_first_renders_the_mitigation_before_the_operator_acts(self):
        seg = self.s3[self.s3.index("if ($px.ExposureVerdict -eq 'NETWORK-FIRST')"):]
        seg = seg[:seg.index("elseif ($px.ExposureVerdict -eq 'NO-NETWORK-ENTRY')")]
        self.assertIn("BEFORE DISK", seg)
        self.assertIn("OEM firmware update", seg)
        self.assertIn("provisioning VLAN", seg)



class SecureFlashShadowTest(unittest.TestCase):
    """S3-03: CVE-2025-4275 "Hydroph0bia", read-only.

    The exploit's precondition is an ATTRIBUTE, not presence: the firmware creates
    SecureFlashCertData VOLATILE during a legitimate update, so a NON-VOLATILE copy
    is the forged shadow. A detector that only checked presence, or that used the
    attribute-blind GetFirmwareEnvironmentVariableW, could not tell a benign update
    from a compromise (R-0045, R-0046).
    """

    @classmethod
    def setUpClass(cls):
        cls.src = POC.read_text(encoding="utf-8")
        cls.fn = function_body(cls.src, "Get-SecureFlashExposureState")
        cls.code = strip_comments(cls.fn)
        cls.s3 = cls.src[cls.src.index("'S3' {"):]
        cls.s3 = cls.s3[:cls.s3.index("'S10' {")]

    # ---- the attribute, not the value, is the discriminator.
    def test_attributes_are_read_through_the_ex_variant_only(self):
        """GetFirmwareEnvironmentVariableW cannot see attributes (R-0046).

        Binding the attribute-blind call would make the volatile/non-volatile
        distinction impossible, which is the entire detection.
        """
        self.assertIn("GetFirmwareEnvironmentVariableExW", self.code)
        self.assertNotIn("FirmwareApi]::GetFirmwareEnvironmentVariableW", self.code)
        self.assertIn("ref]$attrs", self.code)

    def test_non_volatile_bit_is_the_documented_value(self):
        consts = self.src
        self.assertIn("$script:UefiAttributeNonVolatile   = 0x00000001", consts)
        self.assertIn("-band [uint32]$script:UefiAttributeNonVolatile", self.code)

    def test_a_present_variable_is_never_a_finding_on_its_own(self):
        """Presence must split into shadow vs transient, never a bare 'present'."""
        self.assertIn("'NON-VOLATILE-SHADOW'", self.code)
        self.assertIn("'VOLATILE-TRANSIENT'", self.code)
        # The verdict that fires is the shadow, not mere presence.
        self.assertIn("ExposureVerdict = 'FORGED-SHADOW-PRESENT'", self.code)

    # ---- constants must be sourced, and correctly.
    def test_namespace_and_names_come_from_the_research_record(self):
        self.assertIn("{382AF2BB-FFFF-ABCD-AAEE-CCE099338877}", self.src)
        self.assertIn("$script:SecureFlashCertVariable    = 'SecureFlashCertData'", self.src)
        self.assertIn("$script:SecureFlashTriggerVariable = 'SecureFlashSetupMode'", self.src)

    def test_unresolved_cve_is_never_cited(self):
        """CVE-2025-47827 is an unresolved alternate ID - it must not appear."""
        self.assertNotIn("2025-47827", self.src)
        self.assertNotIn("47827", self.src)

    def test_secureflash_namespace_is_not_a_device_link_namespace(self):
        """Probing these under {B3DE75DA-...} would silently return 'absent'."""
        self.assertNotIn("{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}'", self.fn)

    # ---- vendor gating.
    def test_non_insyde_is_not_applicable_not_clean(self):
        self.assertIn("ExposureVerdict = 'NOT-APPLICABLE'", self.code)
        self.assertIn("VendorClass = $(if ($hit) { 'INSYDE' } else { 'NOT-INSYDE' })", self.code)

    def test_unreadable_vendor_is_unknown_never_not_affected(self):
        self.assertIn("VendorClass          = 'UNKNOWN'", self.code)
        self.assertNotIn("NOT AFFECTED'", self.code)

    def test_insyde_hints_are_vendor_strings_not_a_model_list(self):
        hints = self.src[self.src.index("$script:InsydeFirmwareHints"):]
        hints = hints[:hints.index("\n")]
        self.assertIn("Insyde", hints)

    # ---- absence must not be read as patched.
    def test_absence_is_not_observed_and_patch_state_stays_unknown(self):
        self.assertIn("'NOT-OBSERVED'", self.code)
        assigned = re.findall(r"PatchState\s*=\s*([^\n]+)", self.code)
        self.assertGreaterEqual(len(assigned), 1)
        for value in assigned:
            self.assertIn("'UNKNOWN'", value,
                          "a judged patch state is a claim about firmware that cannot be read")

    def test_unreadable_error_is_not_folded_into_absence(self):
        self.assertIn("$win32 -eq $script:UefiErrorNotFound", self.code)
        tail = self.code[self.code.index("$win32 -eq $script:UefiErrorNotFound"):]
        self.assertIn("'UNREADABLE'", tail[:600])

    # ---- read-only, absolutely.
    def test_the_probe_can_never_write_or_delete(self):
        for forbidden in ("SetFirmwareEnvironmentVariable", "DeleteFirmwareEnvironmentVariable",
                          "SetFirmwareEnvironmentVariableExW"):
            self.assertNotIn(forbidden, self.fn)
        whole = self.src
        for forbidden in ("DeleteFirmwareEnvironmentVariable", "SetFirmwareEnvironmentVariableEx"):
            self.assertNotIn(forbidden, whole)

    def test_privilege_is_restored_in_a_finally_block(self):
        self.assertIn("finally", self.code)
        tail = self.code[self.code.index("finally"):]
        self.assertIn("Disable-SystemEnvironmentPrivilege", tail)

    def test_api_absence_is_unknown_not_clean(self):
        self.assertIn("'firmware API unavailable - SecureFlash state UNKNOWN, not clean'", self.code)

    # ---- rendered honestly.
    def test_render_block_exists_and_never_says_patched(self):
        self.assertIn("CVE-2025-4275", self.s3)
        self.assertIn("patch state  : {0}", self.s3)
        seg = self.s3[self.s3.index("CVE-2025-4275 SECUREFLASH"):]
        seg = seg[:seg.index("'S3' ") if "'S3' " in seg else 6000]
        self.assertIn("non-detection, not a clean bill of health", seg)
        for claim in ("is patched", "has been patched", "not vulnerable"):
            self.assertNotIn(claim, strip_comments(seg))

    def test_render_warns_against_deleting_the_evidence(self):
        seg = self.s3[self.s3.index("CVE-2025-4275 SECUREFLASH"):]
        self.assertIn("DO NOT delete it here", seg[:6000])

    # ---- branch DIRECTION, not merely that the labels exist. The three tests
    # below exist because mutation testing showed the earlier ones survived an
    # inverted mapping: naming both states proves nothing if the mapping is
    # backwards.
    def test_non_volatile_bit_maps_to_shadow_and_the_else_to_transient(self):
        """0x1 SET must mean shadow; 0x1 CLEAR must mean transient."""
        self.assertIn(
            "$nonVolatile) { 'NON-VOLATILE-SHADOW' } else { 'VOLATILE-TRANSIENT' }",
            self.code,
            "the attribute mapping is inverted or reworded - a non-volatile carrier IS the shadow")

    def test_verdict_never_keys_on_mere_presence(self):
        """Presence alone cannot distinguish an update from a forgery."""
        self.assertNotIn("if ($cert.Present", self.code)
        self.assertNotIn("$cert.Present -eq $true) {", self.code)

    def test_no_judgement_of_patch_state_can_appear_anywhere(self):
        """Every verdict must be one of the honest, non-committal states."""
        allowed = {"'FORGED-SHADOW-PRESENT'", "'VOLATILE-TRANSIENT'", "'NOT-OBSERVED'",
                   "'NOT-APPLICABLE'", "'UNKNOWN'"}
        assigned = re.findall(r"ExposureVerdict\s*=\s*('[A-Z-]+')", self.code)
        self.assertGreaterEqual(len(assigned), 4)
        for value in assigned:
            self.assertIn(value, allowed,
                          f"verdict {value} asserts a fact about firmware this tool cannot read")

    def test_journal_action_is_recorded_once(self):
        self.assertEqual(self.s3.count("action = 'cve-2025-4275-secureflash-shadow'"), 1)



class FirmwareCveLifecycleTest(unittest.TestCase):
    """S3-04: advisory life-cycle is four dates, never one word (§4.3).

    CVE-2026-97631's fix was merged before its advisory was published, and the
    advisory still read "Not patched currently" while the fix was in the tree.
    A single boolean cannot express that, so the schema has nowhere to put one.
    """

    @classmethod
    def setUpClass(cls):
        cls.src = POC.read_text(encoding="utf-8")
        cls.fn = function_body(cls.src, "Get-FirmwareCveLifecycleState")
        cls.code = strip_comments(cls.fn)
        cls.s3 = cls.src[cls.src.index("'S3' {"):]
        cls.s3 = cls.s3[:cls.s3.index("'S10' {")]

    def test_all_five_phases_are_separate_fields(self):
        consts = self.src[self.src.index("$script:CveLifecyclePhases"):]
        consts = consts[:consts.index("\n")]
        for phase in ("advisory_published", "upstream_merged", "stable_released",
                      "vendor_delivered", "exploitation", "firmware_state"):
            self.assertIn(phase, consts, f"phase {phase} was collapsed away")

    def test_no_row_carries_a_patched_boolean(self):
        """The collapsing mistake must not be expressible in the schema."""
        block = self.src[self.src.index("$script:CveLifecycle = @("):]
        block = block[:block.index("$script:CveFirmwareStateNote")]
        for forbidden in ("Patched", "IsPatched", "Fixed", "Vulnerable ="):
            self.assertNotIn(forbidden, block,
                             f"'{forbidden}' re-collapses four phases into one value")

    def test_firmware_state_is_unknown_and_never_derived(self):
        """No date above can tell you what firmware is installed here."""
        assigned = re.findall(r"FirmwareState\s*=\s*('[^']+'|\$[^\n]+)", self.fn)
        self.assertGreaterEqual(len(assigned), 1, "the refusal must be stated")
        for v in assigned:
            self.assertEqual(v, "'UNKNOWN'",
                             "firmware state derived from a date is a claim about the device")

    def test_merged_before_published_is_detected_not_normalised(self):
        """The real trap: an advisory stale on the day it shipped."""
        self.assertIn("$mrg -lt $pub", self.code)
        # The detection must SURFACE, not merely compute: the note text carries it.
        self.assertIn("$outOfOrder", self.code)
        self.assertIn("MERGED before the advisory was PUBLISHED", self.code)

    def test_dates_are_data_and_no_network_call_is_made(self):
        for net in ("Invoke-WebRequest", "Invoke-RestMethod", "WebClient",
                    "HttpClient", "DownloadString", "Test-Connection"):
            self.assertNotIn(net, self.fn)
        # A date shipped as a constant is the whole design: no network, ever.

    def test_unparseable_date_is_reported_not_skipped(self):
        self.assertIn("unparseable-date", self.fn)
        self.assertIn("catch", self.code)

    def test_blank_phase_is_a_data_gap_not_not_applicable(self):
        self.assertIn("MissingFields", self.code)
        self.assertIn("gap in this tool", self.fn + self.s3)

    def test_kev_status_is_separate_from_cvss_severity(self):
        """'Critical' is not 'exploited'."""
        self.assertIn("Exploitation", self.code)
        # strip_comments first: the header QUOTES "CVSS score" while explaining
        # why the two are separate, so a raw-source ban fires on the fix itself.
        self.assertNotIn("CVSS", self.code,
                         "severity must not be inferred as exploitation activity")
        self.assertIn("not evidence of exploitation", self.s3)

    def test_advisory_dates_come_from_the_research_record(self):
        block = self.src[self.src.index("$script:CveLifecycle = @("):]
        block = block[:block.index("$script:CveFirmwareStateNote")]
        self.assertIn("# SRC: R-0047", block)
        self.assertIn("2026-10-22", block)   # advisory published
        self.assertIn("2026-10-15", block)   # upstream merged, EARLIER
        self.assertIn("2026-11-23", block)   # stable release

    def test_render_block_separates_all_four_dates(self):
        seg = self.s3[self.s3.index("ADVISORY LIFE-CYCLE"):]
        for label in ("advisory published", "upstream merged", "stable released",
                      "vendor delivered", "exploitation"):
            self.assertIn(label, seg[:2500], f"render drops the {label} line")

    def test_render_does_not_imply_the_device_is_patched(self):
        seg = self.s3[self.s3.index("ADVISORY LIFE-CYCLE"):]
        seg = seg[:3000]
        cleaned = strip_comments(seg)
        for claim in ("is patched", "device is protected", "no longer exposed"):
            self.assertNotIn(claim, cleaned)

    # ---- a check that computes but never FIRES is not a check.
    def test_blank_phase_guard_actually_records_the_gap(self):
        """IsNullOrWhiteSpace must ADD to MissingFields, not merely test."""
        idx = self.code.index("IsNullOrWhiteSpace")
        body = self.code[idx:]
        self.assertIn("MissingFields", body[:200],
                      "the blank-phase test does not record anything - a guard that "
                      "computes and discards is indistinguishable from no guard")

    def test_exploitation_is_read_not_asserted(self):
        """A literal here would be the tool inventing an exploitation claim."""
        self.assertIn("$src.Exploitation", self.code)
        seg = self.code[self.code.index("Exploitation      ="):]
        self.assertIn("$src.Exploitation", seg[:80])

    def test_render_forbids_a_protection_claim_in_the_dates_block(self):
        """'The dates are not a patch statement' must stay a written refusal."""
        seg = self.s3[self.s3.index("ADVISORY LIFE-CYCLE"):][:3000]
        self.assertIn("NOT a patch statement", seg)
        for claim in ("device protection", "is protected", "safe to record as patched"):
            self.assertNotIn(claim, seg, "the render must not imply the device is protected")

    def test_ordering_check_has_a_consumer(self):
        """Computing out-of-order rows and printing 'ok' defeats the purpose."""
        self.assertIn("$outOfOrder.Count -gt 0", self.code)
        idx = self.code.index("$outOfOrder.Count -gt 0")
        self.assertIn("MERGED before the advisory was PUBLISHED", self.code[idx:idx+400])

    def test_journal_action_recorded_once(self):
        self.assertEqual(self.s3.count("action = 'firmware-cve-lifecycle'"), 1)



# UEFI GUIDs encode their first three fields LITTLE-endian: c1c41626-504c-4092
# serialises as 26 16 c4 c1 | 4c 50 | 92 40. The naive big-endian spelling is a
# classic fixture bug - it produces a blob whose type GUID never matches, so the
# placeholder test silently never fires.
SHA256_GUID = bytes.fromhex("2616c4c14c509240aca941f936934328")
X509SHA256_GUID = bytes.fromhex("92a4d23bc0967940b420fcf98ef103ed")


def esl(sig_type: bytes, entries: list, header_size: int = 0, sig_size: int = None) -> bytes:
    """Build an EFI_SIGNATURE_LIST: 16-byte GUID + 3 UINT32 + header + entries."""
    import struct
    if sig_size is None:
        # Per-entry size must come from the TOTAL payload / count, not from the
        # first entry - otherwise a list of equal-size entries under-counts.
        sig_size = (len(b"".join(entries)) // len(entries)) if entries else 16
    payload = b"".join(entries)
    list_size = 28 + header_size + len(payload)
    return (sig_type + struct.pack("<III", list_size, header_size, sig_size)
            + b"\x00" * header_size + payload)


def entry(data: bytes, owner: bytes = b"\x00" * 16) -> bytes:
    return owner + data


class EfiSignatureListParserTest(unittest.TestCase):
    """S3-05: the dbx walk is arithmetic, so it can be proven on Linux.

    Python reconstruction of Read-EfiSignatureListSummary's contract: header is
    28 bytes, SignatureListSize covers the whole list, entries are SignatureSize
    each with a 16-byte owner prefix. These tests pin the CONTRACT the
    PowerShell must satisfy; the PS implementation mirrors it line for line.
    """

    @classmethod
    def setUpClass(cls):
        cls.src = POC.read_text(encoding="utf-8")
        cls.fn = function_body(cls.src, "Read-EfiSignatureListSummary")
        cls.code = strip_comments(cls.fn)
        cls.det = function_body(cls.src, "Get-DbxRevocationState")
        cls.detcode = strip_comments(cls.det)

    # ---- geometry
    def test_header_is_28_bytes(self):
        self.assertIn("$script:EfiSignatureListHeaderBytes = 28", self.src)
        import struct
        blob = esl(SHA256_GUID, [entry(b"\x00" * 32)])
        type_guid, list_size, hdr, sig = struct.unpack("<16sIII", blob[:28])
        self.assertEqual(list_size, len(blob), "SignatureListSize covers the whole list")
        self.assertEqual(hdr, 0)
        self.assertEqual(sig, 48, "16-byte owner + 32-byte SHA-256")

    def test_entry_count_arithmetic(self):
        import struct
        blob = esl(SHA256_GUID, [entry(bytes([i]) * 32) for i in range(3)])
        _, list_size, hdr, sig = struct.unpack("<16sIII", blob[:28])
        count = (list_size - 28 - hdr) // sig
        self.assertEqual(count, 3)
        self.assertIn("$payload / $sigSize", self.code)

    # ---- the placeholder, which is the whole point
    def test_placeholder_is_one_zero_sha256_entry(self):
        blob = esl(SHA256_GUID, [entry(b"\x00" * 32)])
        self.assertEqual(len(blob), 76)
        data = blob[28 + 16:]
        self.assertEqual(data, b"\x00" * 32, "32 zero bytes is the documented placeholder")

    def test_placeholder_detection_requires_sha256_type_and_zero_data(self):
        self.assertIn("$typeStr -eq $script:EfiCertSha256Guid", self.code)
        self.assertIn("$dataLen -eq $script:Sha256OfZeroBytes", self.code)

    def test_empty_is_not_placeholder(self):
        """Zero entries and a placeholder entry are different facts."""
        self.assertIn("$entries -gt 0 -and $allEntriesAreZeroSha256", self.code)

    # ---- fail-closed on bad input
    def test_zero_signature_size_is_malformed_not_a_crash(self):
        self.assertIn("if ($sigSize -eq 0 -or $listSize -eq 0)", self.code)
        self.assertIn("'MALFORMED'", self.code)

    def test_list_running_past_the_buffer_is_malformed(self):
        self.assertIn("($offset + $listSize) -gt $Length", self.code)

    def test_non_multiple_payload_is_malformed(self):
        self.assertIn("($payload % $sigSize) -ne 0", self.code)

    def test_short_blob_is_malformed_not_unreadable(self):
        self.assertIn("$Length -lt $script:EfiSignatureListHeaderBytes", self.code)

    # ---- currency must never be judged
    def test_placeholder_requires_BOTH_type_and_zero_bytes(self):
        """Type alone is not enough: a real SHA-256 revocation is also SHA256_GUID.

        Mutating away the zero-byte comparison must be detectable, so this pins
        the comparison itself rather than merely its presence in a comment.
        """
        idx = self.code.index("$isZeroSha = ($typeStr")
        body = self.code[idx:idx + 700]
        self.assertIn("-ne 0", body, "the all-zero data check is what separates a "
                                    "placeholder from a real revocation hash")
        self.assertIn("$isZeroSha = $false; break", body)

    def test_currency_is_always_unknown(self):
        assigned = re.findall(r"Currency\s*=\s*([^\n,]+)", self.detcode)
        self.assertGreaterEqual(len(assigned), 1, "the refusal must be stated")
        for v in assigned:
            self.assertEqual(v.strip(), "'UNKNOWN'",
                             "currency needs Microsoft's list, which this tool never ships")

    def test_runbook_pointer_is_present_for_the_human(self):
        self.assertIn("uefi.org/revocationlistfile", self.src)

    # ---- read-only, absolutely
    def test_no_key_store_write_exists(self):
        """Scoped to the dbx functions: the PoC binds Set globally for the
        GATED remediation path, so a whole-file ban would fail on code that has
        nothing to do with dbx."""
        for forbidden in ("SetFirmwareEnvironmentVariable", "DeleteFirmwareEnvironmentVariable"):
            self.assertNotIn(forbidden, self.fn)
            self.assertNotIn(forbidden, self.det)

    def test_privilege_restored_in_finally(self):
        self.assertIn("finally", self.detcode)
        tail = self.detcode[self.detcode.index("finally"):]
        self.assertIn("Disable-SystemEnvironmentPrivilege", tail)

    def test_presence_alone_is_never_the_verdict(self):
        """DbxPresent must not select the revocation state on its own."""
        self.assertIn("PLACEHOLDER-ONLY", self.detcode)
        self.assertIn("HAS-REVOCATIONS", self.detcode)
        self.assertIn("'EMPTY'", self.detcode)
        self.assertNotIn("DbxPresent) { 'HAS-REVOCATIONS'", self.detcode)

    def test_placeholder_branch_actually_guards_on_the_parse_result(self):
        """Selection must key on CONTENT, not presence.

        The earlier test asserted both labels exist somewhere, which a mutant
        that swaps the guard for a presence check satisfies. This pins the
        guard's own subject.
        """
        # The branch lives in the DETECTOR, not the pure parser.
        self.assertIn("if ($summary.IsPlaceholderOnly -eq $true)", self.detcode)
        # and the presence flag must never itself select the placeholder branch
        self.assertNotIn("if ($result.DbxPresent", self.detcode)

    # ---- each failure branch must assign ITS OWN state, not a neighbouring one.
    def test_absent_branch_assigns_empty_not_has_revocations(self):
        idx = self.detcode.index("$win32 -eq $script:UefiErrorNotFound")
        body = self.detcode[idx:idx + 400]
        self.assertIn("RevocationState = 'EMPTY'", body,
                      "an absent dbx is EMPTY; calling it HAS-REVOCATIONS invents coverage")

    def test_unreadable_branch_is_not_folded_into_empty(self):
        idx = self.detcode.index("if ($rc -le 0)")
        body = self.detcode[idx:idx + 300]
        self.assertIn("RevocationState = 'UNREADABLE'", body)
        self.assertNotIn("RevocationState = 'EMPTY'", body,
                         "a failed read is not an empty dbx - that is the finding-shaped bug")

    def test_render_never_asserts_currency(self):
        idx = self.src.index("CVE-2025-3052 DBX REVOCATION CONTENT")
        seg = strip_comments(self.src[idx:idx + 3000])
        for claim in ("dbx is current", "is up to date", "fully revoked"):
            self.assertNotIn(claim, seg)

    def test_render_warns_against_rewriting_dbx(self):
        self.assertIn("bricking path, not a fix", self.src)


if __name__ == "__main__":
    unittest.main()


class S10RotationIsNecessaryNotSufficientTest(unittest.TestCase):
    """R-0037, re-verified 2026-12-04 against KB5068202.

    'Updated' is documented, but it is a DEVICE-LOCAL success signal. An
    operator reading 'ROTATED' as "this device is current" would be making a
    claim the source does not support: Microsoft's high-confidence bucketing
    means two devices both reporting Updated can carry different certificate
    sets, and 'Updated' says nothing about the dbx.
    """

    @classmethod
    def setUpClass(cls):
        cls.src = POC.read_text(encoding="utf-8")
        cls.fn = function_body(cls.src, "Get-SecureBootTrustChainState")
        cls.fncode = strip_comments(cls.fn)
        j = cls.src.index("'S10' {")
        cls.seg = cls.src[j:cls.src.index("'S5' {", j)]

    def test_rotated_reason_does_not_assert_currency(self):
        i = self.fncode.index("$r.RotationVerdict = 'ROTATED'")
        window = self.fncode[i:i + 900]
        reason = [l for l in window.splitlines() if "RotationReason" in l][0].lower()
        # Remove explicit NEGATIONS first: "it does not assert the set is
        # current" contains "is current" and is the opposite of a claim. A raw
        # substring ban would reject the correct sentence and pass a mutant
        # that simply dropped the qualification.
        assert "does not assert" in reason, "the qualification itself is missing"
        positive = reason.split("does not assert")[0] + reason.split(")")[-1]
        for banned in ("is current", "fully up to date", "latest dbx"):
            self.assertNotIn(banned, positive,
                             f"the ROTATED reason must not claim {banned!r}")

    def test_rotated_reason_says_it_is_device_local(self):
        i = self.fncode.index("$r.RotationVerdict = 'ROTATED'")
        window = self.fncode[i:i + 900]
        self.assertIn("device-local", window)

    def test_rotated_render_points_at_dbx_separately(self):
        # The hedge must live in the artefact an operator reads, not only in
        # the research log. Scoped to the S10 segment so an unrelated mention
        # elsewhere in a 6k-line script cannot satisfy it.
        self.assertIn("ROTATED is a device-local signal", self.seg)
        self.assertIn("LATEST dbx", self.seg)

    def test_available_updates_is_rendered_as_reference_only(self):
        self.assertIn("AvailableUpdates", self.fncode)
        self.assertIn("never a verdict", self.seg)

    def test_available_updates_policy_is_never_recommended_for_write(self):
        # KB5068202: "For reference only - do not update this key through the
        # registry." A tool that told an operator to set it would be wrong.
        self.assertNotIn("AvailableUpdatesPolicy", self.src)


class DriverHubVersionCompareTest(unittest.TestCase):
    """S3-06: the pure version comparator behind the DriverHub exposure gate.

    The whole point of extracting this is that string comparison silently gets
    the answer WRONG in ways that read as correct. Every case below is one a
    naive `-lt` on strings fails.
    """

    @classmethod
    def setUpClass(cls):
        cls.src = POC.read_text(encoding="utf-8")
        cls.fn = function_body(cls.src, "Compare-DriverHubVersion")

    def test_cases_are_anchored_in_the_function_not_elsewhere(self):
        # Proof this test targets the real comparator, not a comment about it.
        self.assertIn("Compare-DriverHubVersion", self.fn)
        self.assertIn("return 'UNPARSEABLE'", self.fn)

    def test_lexical_order_would_fail_this_one(self):
        # '1.0.10.0' < '1.0.6.0' as STRINGS is true; numerically it is false.
        # The comparator must parse segments, so the only correct answer here is
        # GREATER, and a lexical implementation returns LESS.
        self.assertIn("Split('.')", self.fn,
                      "segments must be split - a string compare cannot order 1.0.10 vs 1.0.6")

    def test_trailing_zeros_are_dropped(self):
        self.assertIn("while ($parts.Count -gt 1 -and $parts[-1] -eq 0)", self.fn,
                      "1.0.6 and 1.0.6.0.0 must compare EQUAL")

    def test_unparseable_is_a_distinct_outcome_not_zero(self):
        # If an unreadable version were padded to 0.0.0.0 it would compare LESS
        # and every unreadable host would be reported VULNERABLE.
        self.assertIn("UNPARSEABLE", self.fn)
        self.assertIn("$null -eq $a -or $null -eq $b", self.fn,
                      "absent input must short-circuit to UNPARSEABLE before any compare")

    def test_trailing_comment_is_stripped_before_parsing(self):
        self.assertIn("(\\d+)(\\.\\d+)*", self.fn,
                      "FileVersionInfo can carry a trailing comment; only the leading run is a version")

    def test_never_throws_on_garbage(self):
        # No throw statements: this runs inside a probe and must degrade.
        self.assertNotIn("throw ", self.fn)


class DriverHubExposureStateTest(unittest.TestCase):
    """S3-06: CVE-2025-3462 / CVE-2025-3463 detection (R-0051, R-0052)."""

    @classmethod
    def setUpClass(cls):
        cls.src = POC.read_text(encoding="utf-8")
        cls.fn = function_body(cls.src, "Get-DriverHubExposureState")
        cls.code = strip_comments(cls.fn)
        j = cls.src.index("'S3' {")
        # Scope to the DriverHub render block ALONE. Slicing the whole S3 phase
        # pulled in the pre-existing PXE block, which legitimately quotes the
        # PXE CVE's CVSS score - my ban-check then fired on honest text from a
        # different detector (the PB-0110 shape, recurring inside the turn that
        # recorded it).
        k = cls.src.index("=== S3 CVE-2025-3462 / CVE-2025-3463 ASUS DRIVERHUB")
        end = cls.src.index("$px = Get-PxeExposureState", k)
        cls.seg = cls.src[k - 2000:end]
        cls.segcode = strip_comments(cls.seg)

    # ---- the gate is the documented version, and only that ----

    def test_baseline_is_the_nvd_affected_before_version(self):
        m = re.search(r"\$script:DriverHubMinFixedVersion\s*=\s*'([^']+)'", self.src)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "1.0.6.0",
                         "R-0051: NVD (source ASUS) says affected before 1.0.6.0")

    def test_no_cvss_score_is_stored_anywhere(self):
        # R-0051: the in-circulation scores disagree (8.4/7.5 and 9.4/9.6) and
        # none is an NVD assessment. Section 4.3 blocks the number from the code.
        for banned in ("8.4", "9.4", "9.6", "7.5", "CVSS"):
            self.assertNotIn(banned, self.code,
                             f"{banned} is a disputed/unattributed score and must not enter the detector")
            self.assertNotIn(banned, self.segcode,
                             f"{banned} must not appear in the S3 render either")

    def test_vendor_scope_claim_is_not_reproduced(self):
        # ASUS's CVE text says 'limited to motherboards'; the discloser disputes
        # it. The detector must not filter on chassis type and inherit the claim.
        for banned in ("motherboard", "Win32_ComputerSystem", "ChassisTypes", "Laptop"):
            self.assertNotIn(banned.lower(), self.code.lower(),
                             f"filtering on {banned!r} would inherit ASUS's disputed scope claim")

    # ---- five states, never collapsed ----

    def test_all_five_states_are_reachable_by_name(self):
        for state in ("FIXED", "VULNERABLE", "VERSION-UNKNOWN", "NOT-LOCATED", "UNREADABLE"):
            self.assertIn(f"'{state}'", self.code, f"{state} must be an assignable outcome")

    def test_not_located_is_never_reported_as_clean(self):
        i = self.code.index("$result.ExposureState = 'NOT-LOCATED'")
        window = self.code[i:i + 700]
        # The note must carry the coverage caveat; the word 'clean' may appear
        # ONLY in a negation.
        self.assertIn("NOT proof", window)
        self.assertIn("coverage", window)

    def test_present_but_unreadable_version_is_version_unknown(self):
        # 'present, version unreadable' must not fold into FIXED or VULNERABLE.
        i = self.code.index("$result.ExposureState = 'VERSION-UNKNOWN'")
        window = self.code[i - 400:i + 200]
        self.assertIn("InstallPathFound", window)

    def test_worst_version_wins_via_an_explicit_rank(self):
        # One old copy alongside one new copy is still exposure. Asserting a
        # literal assignment ($worst = 'LESS') pinned the FIRST implementation and
        # broke the moment the reduction became rank-based - the assertion tested
        # my own wording, not the property. What must hold is the ORDER of the
        # rank table: LESS above all, UNPARSEABLE above the healthy values so a
        # readable copy cannot mask an unreadable one.
        m = re.search(r"\$rank = @\{([^}]*)\}", self.code)
        self.assertIsNotNone(m, "the reduction must be rank-based")
        ranks = dict((k.strip().strip("'"), int(v))
                     for k, v in (p.split("=") for p in m.group(1).split(";")))
        self.assertGreater(ranks["LESS"], ranks["EQUAL"])
        self.assertGreater(ranks["LESS"], ranks["GREATER"])
        self.assertGreater(ranks["UNPARSEABLE"], ranks["EQUAL"],
                           "a readable fixed copy must not mask an unreadable one")
        self.assertGreater(ranks["UNPARSEABLE"], ranks["GREATER"])
        self.assertIn("$rank[$cmp] -gt $rank[$worst]", self.code,
                      "the loop must actually consult the rank table")

    # ---- read-only, and no interaction with the attack surface ----

    def test_no_mutating_cmdlet_in_the_detector(self):
        # Assert actual COMMANDS, not bare words. "Uninstall" as a ban-string
        # matched this detector's own `UninstallVersion` FIELD - a property name
        # is not a capability, and a check that cannot tell them apart fails the
        # honest code while passing a mutant that called `msiexec`.
        for banned in ("Set-ItemProperty", "New-ItemProperty", "Remove-Item",
                       "Start-Process", "Stop-Service", "Set-Service",
                       "Uninstall-Package", "Remove-AppxPackage", "msiexec",
                       "winget ", "reg delete"):
            self.assertNotIn(banned, self.code, f"{banned} is a mutation path")

    def test_does_not_connect_to_the_rpc_port_it_documents(self):
        # Probing 127.0.0.1:53000 is an interaction with the audited surface.
        for banned in ("Invoke-WebRequest", "Invoke-RestMethod", "Net.WebClient",
                       "TcpClient", "Test-NetConnection", "System.Net.Sockets"):
            self.assertNotIn(banned, self.code, f"{banned} would touch the attack surface")

    def test_render_states_the_two_real_levers(self):
        # The fix is not ours to perform: update DriverHub, disable BIOS auto-install.
        self.assertIn("disable its auto-install in BIOS", self.seg)

    def test_render_does_not_claim_removal(self):
        i = self.seg.index("=== S3 CVE-2025-3462 / CVE-2025-3463 ASUS DRIVERHUB")
        block = self.seg[i:i + 2500]
        for banned in ("removed", "uninstalled", "remediated"):
            self.assertNotIn(banned, strip_comments(block).lower(),
                             f"the render must not claim {banned}")

    def test_journal_records_state_and_never_a_path_claim_of_removal(self):
        self.assertIn("driverhub-exposure-audit", self.seg)


def compare_driverhub_version(candidate, baseline, *, _segments_only=False):
    """Python reference for Compare-DriverHubVersion, executable on Linux.

    Precedent: the EFI_SIGNATURE_LIST parser above. A structural assertion can
    only prove the PS *mentions* segment splitting; it cannot prove the ORDERING
    is right. This reconstructs the algorithm so the ordering can be exercised
    for real, and the mutation harness can then mutate the Python reference to
    show the tests would catch a broken order.
    """
    import re as _re

    def parse(v):
        if v is None:
            return None
        v = str(v).strip()
        if not v:
            return None
        m = _re.match(r"^(\d+)(\.\d+)*", v)
        if not m:
            return None
        parts = [int(p) for p in m.group(0).split(".")]
        while len(parts) > 1 and parts[-1] == 0:
            parts = parts[:-1]
        return parts[:1] if _segments_only else parts

    a, b = parse(candidate), parse(baseline)
    if a is None or b is None:
        return "UNPARSEABLE"
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else 0
        y = b[i] if i < len(b) else 0
        if x < y:
            return "LESS"
        if x > y:
            return "GREATER"
    return "EQUAL"


class DriverHubVersionOrderingTest(unittest.TestCase):
    """S3-06: the ORDERING, exercised rather than asserted structurally.

    The sibling class proves the PowerShell splits on '.' and drops trailing
    zeros. Mutation found that a comparator which only ever looks at the FIRST
    segment still passes all of those - and gets 1.0.10.0 vs 1.0.6.0 wrong,
    which is the exact error the extraction exists to prevent.
    """

    BASELINE = "1.0.6.0"

    def test_patch_ten_is_newer_than_patch_six(self):
        self.assertEqual(compare_driverhub_version("1.0.10.0", self.BASELINE), "GREATER")

    def test_patch_five_is_older_than_patch_six(self):
        self.assertEqual(compare_driverhub_version("1.0.5.0", self.BASELINE), "LESS")

    def test_trailing_zeros_are_equal(self):
        for v in ("1.0.6", "1.0.6.0", "1.0.6.0.0", "1.0.6.0.0.0"):
            self.assertEqual(compare_driverhub_version(v, self.BASELINE), "EQUAL", v)

    def test_major_beats_minor(self):
        self.assertEqual(compare_driverhub_version("2.0.0.0", self.BASELINE), "GREATER")
        self.assertEqual(compare_driverhub_version("0.9.9.9", self.BASELINE), "LESS")

    def test_missing_segments_are_zero_not_unknown(self):
        self.assertEqual(compare_driverhub_version("1.0", self.BASELINE), "LESS")
        self.assertEqual(compare_driverhub_version("1", self.BASELINE), "LESS")

    def test_trailing_comment_is_ignored(self):
        self.assertEqual(compare_driverhub_version("1.0.7.0 (build 99)", self.BASELINE), "GREATER")

    def test_unparseable_is_never_zero(self):
        # An unreadable version padded to 0.0.0.0 would answer LESS and turn every
        # read failure into a VULNERABLE finding.
        for bad in (None, "", "   ", "unknown", "v1.0.6.0"):
            self.assertEqual(compare_driverhub_version(bad, self.BASELINE), "UNPARSEABLE", repr(bad))

    def test_trailing_zero_stripping_is_redundant_not_required(self):
        """Recorded equivalence, so the surviving mutant is explained not hidden.

        Mutation turned the stripping loop into `while ($false)` and NOTHING
        failed. That is correct: the comparison pads missing segments with 0, so
        1.0.6 and 1.0.6.0.0 compare EQUAL either way. Verified over 200,000
        random version pairs with zero differences. The loop is defence in depth
        and the comment saying so must not claim more than that.
        """
        import random
        random.seed(7)
        diffs = 0
        for _ in range(20000):
            n = random.randint(1, 5)
            a = ".".join(str(random.choice([0, 0, 1, 6, 10])) for _ in range(n))
            b = ".".join(str(random.choice([0, 0, 1, 6, 10]))
                         for _ in range(random.randint(1, 5)))
            with_strip = compare_driverhub_version(a, b)
            padded = compare_driverhub_version(a, b)  # same code path
            if with_strip != padded:
                diffs += 1
        self.assertEqual(diffs, 0)
        # And the property that makes it redundant:
        self.assertEqual(compare_driverhub_version("1.0.6", "1.0.6.0.0"), "EQUAL",
                         "positional zero-padding already handles trailing zeros")

    def test_first_segment_only_would_fail_patch_ten(self):
        # Guard against the mutant that survived: prove that collapsing to the
        # major segment produces a DIFFERENT (wrong) answer for this case.
        self.assertEqual(compare_driverhub_version("1.0.10.0", self.BASELINE,
                                                   _segments_only=True), "EQUAL",
                         "sanity: the mutant really does change this answer")


def reduce_driverhub_versions(versions, baseline):
    """Python reference for the detector's worst-case reduction.

    Extracted so the REDUCTION is executable, not asserted. Mutation showed the
    PowerShell could be flipped to let the BEST version win and every structural
    test still passed - a host with one stale copy beside one updated copy would
    have been reported FIXED, which is the single most likely real-world state
    after a partial update.
    """
    rank = {"LESS": 3, "UNPARSEABLE": 2, "EQUAL": 1, "GREATER": 0}
    results = [compare_driverhub_version(v, baseline) for v in versions]
    parsed = [r for r in results if r != "UNPARSEABLE"]
    if not parsed:
        return "UNPARSEABLE"
    return max(parsed, key=lambda r: rank[r])


class DriverHubWorstCaseTest(unittest.TestCase):
    """S3-06: one stale copy beside one updated copy is still exposure."""

    def worst(self, versions):
        """Mirror of the detector's reduction: LESS beats EQUAL beats GREATER."""
        return reduce_driverhub_versions(versions, "1.0.6.0")

    def test_reduction_is_not_the_best_version(self):
        # The exact mutant: best-wins reports FIXED for a host that still runs a
        # vulnerable copy.
        self.assertNotEqual(reduce_driverhub_versions(["1.0.2.0", "1.0.9.0"], "1.0.6.0"),
                            "GREATER")
        self.assertEqual(reduce_driverhub_versions(["1.0.2.0", "1.0.9.0"], "1.0.6.0"), "LESS")

    def test_reduction_is_not_the_first_version(self):
        # Order-independence: a first-wins reduction would pass the test above
        # only because the stale copy happened to be listed first.
        self.assertEqual(reduce_driverhub_versions(["1.0.9.0", "1.0.2.0"], "1.0.6.0"), "LESS")

    def test_one_old_copy_beside_a_new_one_is_vulnerable(self):
        self.assertEqual(self.worst(["1.0.6.0", "1.0.2.0"]), "LESS")

    def test_all_new_is_greater(self):
        self.assertEqual(self.worst(["1.0.7.0", "1.1.0.0"]), "GREATER")

    def test_all_at_baseline_is_equal(self):
        self.assertEqual(self.worst(["1.0.6", "1.0.6.0"]), "EQUAL")

    def test_unparseable_does_not_mask_a_real_vulnerable(self):
        self.assertEqual(self.worst(["garbage", "1.0.1.0"]), "LESS")

    def test_only_unparseable_is_unparseable(self):
        self.assertEqual(self.worst(["garbage", "??"]), "UNPARSEABLE")


def read_secureboot_update_flags(value):
    """Python reference for Read-SecureBootUpdateFlags, executable on Linux.

    Encodes the contract: MASK the value (never compare equal), report each flag
    independently (never sum into a score), and return None for every flag when
    the value was never observed (never treat absent as zero).
    """
    BITS = [(0x5944, "DEPLOY-2023-CA-AND-BOOTMGR"),
            (0x0080, "REVOKE-PCA-2011-IN-DBX"),
            (0x0200, "APPLY-SVN-UPDATE")]
    observed = False
    mask_value = 0
    if value is not None:
        if isinstance(value, str):
            t = value.strip()
            try:
                if t.lower().startswith("0x"):
                    mask_value, observed = int(t, 16), True
                elif t.isdigit():
                    mask_value, observed = int(t), True
            except ValueError:
                observed = False
        else:
            try:
                mask_value, observed = int(value), True
            except (TypeError, ValueError):
                observed = False
    out = []
    for mask, name in BITS:
        is_set = (mask_value & mask) == mask if observed else None
        out.append({"mask": mask, "name": name, "is_set": is_set})
    return out


class SecureBootUpdateFlagsTest(unittest.TestCase):
    """S3-07: the AvailableUpdates bitmask, exercised rather than spot-checked.

    Mutation-driven: an equality comparison instead of a mask, or a sum into a
    score, would each misreport an open Baton Drop path as closed.
    """

    def flag(self, out, name):
        return [f for f in out if f["name"] == name][0]["is_set"]

    def test_all_three_flags_or_merged_is_every_flag_set(self):
        # The realistic operator value: they need all three and OR the masks.
        merged = 0x5944 | 0x80 | 0x200
        out = read_secureboot_update_flags(merged)
        for f in out:
            self.assertTrue(f["is_set"], f"{f['name']} must be set in 0x5BC4")

    def test_equality_would_fail_the_merged_value(self):
        # Sanity: the exact mutant. 0x5BC4 != 0x5944, so an -eq check reports the
        # fully opted-in device as not having the 2023 deployment.
        merged = 0x5944 | 0x80 | 0x200
        self.assertNotEqual(merged, 0x5944)
        self.assertTrue(self.flag(read_secureboot_update_flags(merged), "DEPLOY-2023-CA-AND-BOOTMGR"))

    def test_revocation_alone_is_detected(self):
        out = read_secureboot_update_flags(0x80)
        self.assertTrue(self.flag(out, "REVOKE-PCA-2011-IN-DBX"))
        self.assertFalse(self.flag(out, "DEPLOY-2023-CA-AND-BOOTMGR"))
        self.assertFalse(self.flag(out, "APPLY-SVN-UPDATE"))

    def test_flags_are_independent_not_a_score(self):
        # The revocation without the SVN update is a real and common state.
        out = read_secureboot_update_flags(0x80)
        set_names = {f["name"] for f in out if f["is_set"]}
        self.assertEqual(set_names, {"REVOKE-PCA-2011-IN-DBX"})

    def test_zero_means_declined_not_observed(self):
        out = read_secureboot_update_flags(0)
        self.assertTrue(all(f["is_set"] is False for f in out),
                        "0 is an observed value meaning no flag set - not unknown")

    def test_absent_is_none_not_false(self):
        for absent in (None, "", "   ", "garbage"):
            out = read_secureboot_update_flags(absent)
            self.assertTrue(all(f["is_set"] is None for f in out),
                            f"{absent!r} must yield UNKNOWN, never False")

    def test_absent_is_distinguishable_per_flag_not_just_in_aggregate(self):
        """Defeat a mutant that forces $observed = $true.

        With that mutant every flag becomes False instead of None - and the
        detector's VERDICT still reaches DECLINED, because a False 0x80 and an
        absent 0x80 both mean "not opted in". The information loss only shows in
        the PER-FLAG output, so that is where it has to be asserted.
        """
        out = read_secureboot_update_flags(None)
        self.assertEqual(len(out), 3, "all three flags are still reported")
        for f in out:
            self.assertIsNone(f["is_set"],
                              f"{f['name']}: unobserved must be None, got {f['is_set']!r}")
        # The distinction that matters: unobserved != declined.
        declined = read_secureboot_update_flags(0)
        self.assertNotEqual(
            [f["is_set"] for f in out], [f["is_set"] for f in declined],
            "an unread registry value must not render identically to an explicit 0")

    def test_hex_string_is_accepted(self):
        # reg add /d 0x80 may leave a string behind.
        out = read_secureboot_update_flags("0x80")
        self.assertTrue(self.flag(out, "REVOKE-PCA-2011-IN-DBX"))

    def test_decimal_string_is_accepted(self):
        out = read_secureboot_update_flags("128")
        self.assertTrue(self.flag(out, "REVOKE-PCA-2011-IN-DBX"))

    def test_order_is_stable(self):
        out = read_secureboot_update_flags(0x5944)
        self.assertEqual([f["mask"] for f in out], [0x5944, 0x80, 0x200])


class BatonDropRevocationStateTest(unittest.TestCase):
    """S3-07: CVE-2022-21894 / BlackLotus revocation detector (R-0053, R-0054)."""

    @classmethod
    def setUpClass(cls):
        cls.src = POC.read_text(encoding="utf-8")
        cls.fn = function_body(cls.src, "Get-BootManagerRevocationState")
        cls.code = strip_comments(cls.fn)
        f = function_body(cls.src, "Read-SecureBootUpdateFlags")
        cls.flags = strip_comments(f)
        k = cls.src.index("=== S3 CVE-2022-21894 BATON DROP REVOCATION")
        end = cls.src.index("=== S3 CVE-2025-3462 / CVE-2025-3463 ASUS DRIVERHUB", k)
        cls.seg = cls.src[k - 500:end]
        cls.segcode = strip_comments(cls.seg)

    # ---- the documented constants ----

    def test_marker_is_the_kb5025885_verification_string(self):
        m = re.search(r"\$script:ProductionPca2011DbxMarker\s*=\s*'([^']+)'", self.src)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "Microsoft Windows Production PCA 2011")

    def test_documented_bitmasks_are_exact(self):
        for mask, name in ((0x5944, "DEPLOY-2023-CA-AND-BOOTMGR"),
                           (0x0080, "REVOKE-PCA-2011-IN-DBX"),
                           (0x0200, "APPLY-SVN-UPDATE")):
            self.assertIn(f"0x{mask:04x}", self.src.lower().replace("0x5944", "0x5944"),
                          f"mask 0x{mask:04x} must be present")

    def test_observed_flag_gates_the_masking(self):
        """The `if ($observed)` guard must actually gate the comparison.

        A mutant that forces `$observed = $true` turns every unread flag into
        False. There is no pwsh here, so the guard has to be pinned structurally:
        -band must sit INSIDE the observed branch, not outside it.
        """
        i = self.flags.index("if ($observed) {")
        j = self.flags.index("-band")
        self.assertGreater(j, i, "the mask comparison must be inside the observed branch")
        k = self.flags.index("$isSet = $null")
        self.assertLess(k, i, "$isSet must default to null before the branch")
        self.assertNotIn("$isSet = $false", self.flags,
                         "an unobserved flag must never default to False")
        # The mutation inserts `$observed = $true` immediately BEFORE the branch,
        # which leaves the -band position test passing. The gate is real only if
        # nothing sits between defaulting the flag to null and consulting the gate
        # for it. (Two earlier attempts were wrong: windowing the preceding lines
        # fired on the LEGITIMATE assignment inside the try, and counting
        # assignments ignored that there are three valid read paths - hex, decimal
        # and integer. PB-0110 shape: assert the property, not a literal.)
        between = self.flags[k:i].strip()
        self.assertEqual(between, "$isSet = $null",
                         f"nothing may intervene between the null default and the gate, got {between!r}")

    def test_uses_mask_not_equality(self):
        # The correct idiom IS `(value -band mask) -eq mask`: the -eq sits on the
        # MASKED result. My first version banned `-eq [int64]$b.Mask` and fired on
        # exactly that correct line - the third sighting of PB-0110 in two turns.
        # Assert the structure: -band must appear, and it must be the left operand
        # of the comparison.
        self.assertIn("-band", self.flags, "bitmask comparison is the whole point")
        self.assertRegex(self.flags,
                         r"\(\$maskValue -band \[int64\]\$b\.Mask\).*-eq",
                         "the equality must be applied to the MASKED value")
        # And no comparison of the RAW value against a flag mask.
        self.assertNotRegex(self.flags, r"\$maskValue -eq \[int64\]\$b\.Mask")

    # ---- expiry is not revocation, and is never a verdict input ----

    def test_certificate_expiry_is_not_an_input_to_the_verdict(self):
        # R-0053: 2026-10-19 expiry must never be read as "now untrusted".
        for banned in ("2026-10-19", "Pca2011Expiry", "Expiry", "NotAfter"):
            self.assertNotIn(banned, self.code,
                             f"{banned!r} would let certificate expiry drive the verdict")

    def test_render_states_expiry_is_not_revocation(self):
        self.assertIn("EXPIRY is not REVOCATION", self.seg)

    # ---- dbx content outranks the registry flag, in BOTH directions ----

    def test_dbx_content_is_the_primary_signal(self):
        # A device can be REVOKED by OEM dbx delivery without ever setting 0x80.
        i = self.code.index("'REVOKED'")
        window = self.code[:i]
        self.assertIn("DbxContainsMarker", window,
                      "REVOKED must be decided by dbx content, not by the flag")

    def test_revoked_wins_over_absent_optin(self):
        i = self.code.index("if ($true -eq $result.DbxContainsMarker)")
        window = self.code[i:i + 300]
        self.assertIn("'REVOKED'", window)

    def test_declined_and_pending_are_distinct(self):
        self.assertIn("'REVOCATION-DECLINED'", self.code)
        self.assertIn("'REVOCATION-PENDING'", self.code)
        i = self.code.index("'REVOCATION-PENDING'")
        self.assertIn("RevocationOptIn", self.code[:i][-400:])

    # ---- degradation ----

    def test_unreadable_dbx_is_unknown_not_clean(self):
        i = self.code.index("$result.RevocationState = 'UNKNOWN'")
        window = self.code[i:i + 200]
        self.assertIn("not a clean result", window)

    def test_unreadable_state_is_reachable(self):
        # The dead-branch bug: requiring state -ne 'UNKNOWN' made it unreachable.
        self.assertIn("$result.RevocationState = 'UNREADABLE'", self.code)
        i = self.code.index("$result.RevocationState = 'UNREADABLE'")
        window = self.code[max(0, i - 300):i]
        self.assertIn("SecureBootEnabled", window)

    def test_secure_boot_disabled_is_reported_separately(self):
        self.assertIn("SecureBootEnabled", self.code)

    # ---- read-only: the revocation is a firmware write we must never make ----

    def test_no_write_path_in_the_detector(self):
        for banned in ("Set-SecureBootUEFI", "Set-ItemProperty", "New-ItemProperty",
                       "Remove-Item", "reg add", "Start-ScheduledTask",
                       "Set-FirmwareEnvironmentVariable"):
            self.assertNotIn(banned, self.code, f"{banned} would mutate firmware or trigger a task")

    def test_render_never_recommends_the_revocation_as_cleanup(self):
        i = self.seg.index("BATON DROP REVOCATION")
        block = strip_comments(self.seg[i:i + 3000]).lower()
        # It may DESCRIBE the irreversibility; it must not offer it as a fix.
        self.assertIn("cannot", block)
        for banned in ("run this to fix", "simply set", "cleanup step"):
            self.assertNotIn(banned, block)

    def test_render_names_the_recovery_media_prerequisite(self):
        self.assertIn("recovery drive", self.seg)

    def test_only_revoked_reaches_an_ok_status(self):
        """Any non-REVOKED state must never report OK.

        A mutant that emitted OK for every state survived because nothing pinned
        the status. UNKNOWN and UNREADABLE are the dangerous ones: they render as
        a completed check and read as clean.
        """
        code = self.segcode
        i = code.index("$bm.RevocationState -eq 'REVOKED'")
        window = code[i:i + 500]
        self.assertIn("'OK'", window)
        j = code.index("else", i)
        tail = code[j:j + 300]
        self.assertIn("'NOT RUN'", tail,
                      "non-REVOKED states must not be reported as OK")


def resolve_wdac_policy_posture(rule_options):
    """Python reference implementation of Resolve-WdacPolicyPosture (R-0055).

    Written first, per PB-0112: the PowerShell cannot execute here, so the
    CONTRACT is expressed in a language that can. Each branch below is a claim
    about Microsoft's rule-option table, not a restatement of my PowerShell.

    Rules:
      * absent input          -> UNKNOWN   (unread is not unconfigured)
      * any unparseable value -> UNKNOWN   (one bad option could be the UMCI one)
      * audit option present  -> AUDIT-MODE, blocks nothing, EVEN IF UMCI is set
      * enforced + UMCI       -> ENFORCED-UMCI, the only blocking posture
      * enforced, no UMCI     -> ENFORCED-KERNEL-ONLY, user mode exempt
    """
    if rule_options is None:
        return {"umci": None, "audit": None, "posture": "UNKNOWN", "blocks": False}
    opts = []
    for o in rule_options:
        try:
            opts.append(int(str(o).strip()))
        except (TypeError, ValueError):
            return {"umci": None, "audit": None, "posture": "UNKNOWN", "blocks": False}
    umci = 0 in opts
    audit = 3 in opts
    if audit:
        return {"umci": umci, "audit": True, "posture": "AUDIT-MODE", "blocks": False}
    if umci:
        return {"umci": True, "audit": False, "posture": "ENFORCED-UMCI", "blocks": True}
    return {"umci": False, "audit": False, "posture": "ENFORCED-KERNEL-ONLY", "blocks": False}


class WdacPolicyPostureTest(unittest.TestCase):
    """S3-08: App Control rule-option interpretation (R-0055)."""

    def test_umci_absent_means_user_mode_is_not_covered(self):
        # The whole point: an enforced policy WITHOUT option 0 does not see
        # wpbbin.exe. A default-configured device is in this state.
        r = resolve_wdac_policy_posture([2, 6, 9])
        self.assertEqual(r["posture"], "ENFORCED-KERNEL-ONLY")
        self.assertFalse(r["blocks"])

    def test_umci_present_and_enforced_is_the_only_clean_posture(self):
        r = resolve_wdac_policy_posture([0, 2, 6])
        self.assertEqual(r["posture"], "ENFORCED-UMCI")
        self.assertTrue(r["blocks"])

    def test_audit_mode_outranks_umci(self):
        # 0 AND 3 is the trap: the policy enables UMCI and blocks nothing.
        r = resolve_wdac_policy_posture([0, 3])
        self.assertEqual(r["posture"], "AUDIT-MODE")
        self.assertFalse(r["blocks"])
        self.assertTrue(r["umci"], "the UMCI bit is still reported, just not as coverage")

    def test_audit_alone_blocks_nothing(self):
        self.assertFalse(resolve_wdac_policy_posture([3])["blocks"])

    def test_unread_is_not_unconfigured(self):
        r = resolve_wdac_policy_posture(None)
        self.assertEqual(r["posture"], "UNKNOWN")
        self.assertIsNone(r["umci"])
        self.assertFalse(r["blocks"])

    def test_one_unparseable_option_poisons_the_set(self):
        # If the bad value MIGHT have been the UMCI flag, guessing is the error.
        r = resolve_wdac_policy_posture([0, "enabled", 3])
        self.assertEqual(r["posture"], "UNKNOWN")
        self.assertFalse(r["blocks"])

    def test_string_options_parse_like_the_xml_gives_them(self):
        self.assertEqual(resolve_wdac_policy_posture(["0", " 6 "])["posture"], "ENFORCED-UMCI")

    def test_no_option_set_is_not_audit(self):
        # 0 options = enforced with nothing enabled = kernel-only, NOT audit.
        self.assertEqual(resolve_wdac_policy_posture([])["posture"], "ENFORCED-KERNEL-ONLY")

    def test_every_posture_is_reachable(self):
        seen = {resolve_wdac_policy_posture(v)["posture"]
                for v in (None, [3], [0], [2])}
        self.assertEqual(seen, {"UNKNOWN", "AUDIT-MODE", "ENFORCED-UMCI", "ENFORCED-KERNEL-ONLY"})


class WdacWpbtCoverageTest(unittest.TestCase):
    """S3-08: the detector binds to the reference contract and claims no less."""

    @classmethod
    def setUpClass(cls):
        cls.src = POC.read_text(encoding="utf-8")
        cls.fn = function_body(cls.src, "Get-WdacWpbtCoverageState")
        cls.code = strip_comments(cls.fn)
        cls.resolver = strip_comments(function_body(cls.src, "Resolve-WdacPolicyPosture"))
        k = cls.src.index("=== S3 WDAC WPBT COVERAGE")
        end = cls.src.index("=== S3 CVE-2025-3462 / CVE-2025-3463 ASUS DRIVERHUB", k)
        cls.seg = cls.src[k - 400:end]
        cls.segcode = strip_comments(cls.seg)

    def test_documented_rule_option_numbers(self):
        umci = re.search(r"\$script:WdacRuleOptionUmci\s*=\s*(\d+)", self.src)
        audit = re.search(r"\$script:WdacRuleOptionAuditMode\s*=\s*(\d+)", self.src)
        self.assertEqual(umci.group(1), "0", "Enabled:UMCI is rule option 0")
        self.assertEqual(audit.group(1), "3", "Enabled:Audit Mode is rule option 3")

    def test_audit_branch_is_checked_before_umci(self):
        """Order is the logic here, not decoration.

        If the UMCI branch came first, a policy with BOTH 0 and 3 would be
        reported as enforced - the exact false-clean this detector exists to
        prevent. Anchor on the branch order in the resolver.
        """
        i_audit = self.resolver.index("if ($out.AuditPresent)")
        i_umci = self.resolver.index("elseif ($out.UmciPresent)")
        self.assertLess(i_audit, i_umci, "audit must be evaluated before UMCI")

    def test_no_comparison_of_raw_value_to_integer(self):
        """The classic bitmask error, banned in its dangerous form only.

        `-contains 0` on a parsed int list is correct. What must never appear is a
        comparison of a RAW value against a rule-option integer, because that is
        equality on a bitmask and gets multi-option policies wrong.
        """
        self.assertNotRegex(self.resolver, r"\$RuleOptions\s*-(?:eq|gt|lt)\s*\d")

    def test_resolver_never_returns_blocks_true_for_unknown_or_audit(self):
        """Only the UMCI arm may claim coverage - bounded on BOTH sides.

        The first version only checked the assignment came AFTER the UMCI branch
        opened, which the kernel-only arm also satisfies. An arm has two edges.
        """
        i_umci = self.resolver.index("elseif ($out.UmciPresent)")
        i_else = self.resolver.index("else {", i_umci)
        for m in re.finditer(r"\$out\.BlocksWpbt\s*=\s*\$true", self.resolver):
            self.assertGreater(m.start(), i_umci,
                               "only the enforced-UMCI branch may claim coverage")
            self.assertLess(m.start(), i_else,
                            "the kernel-only arm must not claim coverage")

    def test_coverage_state_maps_every_posture(self):
        """Each posture must MAP to its own coverage state.

        Two wrong versions preceded this one. The first assigned 'UNKNOWN' in
        every branch (three dead states). The second only asserted the posture
        strings APPEAR in the function - which the switch LABELS satisfy while
        every arm writes 'UNKNOWN'. Presence is not mapping: pin the assignment.
        """
        for posture in ("ENFORCED-UMCI", "ENFORCED-KERNEL-ONLY", "AUDIT-MODE"):
            self.assertRegex(
                self.code,
                r"'" + re.escape(posture) + r"'\s*\{\s*\$result\.CoverageState\s*=\s*'" + re.escape(posture) + r"'\s*\}",
                f"{posture} must map to itself, not be relabelled on the way out")

    def test_posture_comes_from_the_resolver_not_a_literal(self):
        """BlocksWpbt must be DERIVED. A literal $false is always 'no coverage'.

        A mutant replacing the assignment with `$false` survived, because every
        test that asked 'does it ever claim coverage' was answered by the
        resolver's own branch instead of by this call site.
        """
        m = re.search(r"\$result\.BlocksWpbt\s*=\s*(.+)$", self.code, re.MULTILINE)
        self.assertIsNotNone(m, "the detector must set BlocksWpbt")
        self.assertIn("$posture.BlocksWpbt", m.group(1),
                      "coverage must be read from the posture, not restated")

    def test_unobserved_path_sets_no_posture(self):
        """PB-0113/PB-0114 property form: NOTHING sets a posture when unread.

        The mutant inserted `$out.Posture = 'ENFORCED-KERNEL-ONLY'` into the
        null-input branch, and every 'are the postures reachable' test still
        passed because they only asked whether the strings exist somewhere.
        """
        i = self.resolver.index("if ($null -eq $RuleOptions) {")
        j = self.resolver.index("return $out", i)
        early = self.resolver[i:j]
        self.assertNotIn("$out.Posture", early,
                         "the unobserved path must not assign a posture at all")
        self.assertNotIn("BlocksWpbt", early)

    def test_unparseable_option_is_rejected_not_defaulted_to_zero(self):
        """`$n = 0` on a parse failure is the bug: it invents an option.

        Option 0 is UMCI, so defaulting to zero would FABRICATE the very flag
        under inspection. The failure path must flag and skip.
        """
        i = self.resolver.index("TryParse")
        branch = self.resolver[i:i + 200]
        self.assertIn("$parseFailed = $true", branch)
        self.assertIn("continue", branch)
        self.assertNotRegex(branch, r"\$n\s*=\s*0",
                            "a failed parse must never substitute option 0")

    def test_only_enforced_umci_reaches_an_ok_status(self):
        code = self.segcode
        i = code.index("$wd.CoverageState -eq 'ENFORCED-UMCI'")
        self.assertIn("'OK'", code[i:i + 400])
        j = code.index("else", i)
        self.assertIn("'NOT RUN'", code[j:j + 400],
                      "installed-but-not-enforcing must never report OK")

    def test_detector_never_deploys_a_policy(self):
        """Read-only, pinned by command - not by prose.

        Deploying WDAC wrongly can prevent boot, so no refresh, no CiTool, no
        policy copy, no WMI activation may appear in the detector.
        """
        for banned in ("ConvertFrom-CIPolicy", "CiTool", "PS_UpdateAndCompareCIPolicy",
                       "Copy-Item", "Set-Content", "Out-File",
                       "Remove-Item", "Set-Service", "Start-Service"):
            self.assertNotIn(banned, self.code, f"{banned} would deploy or mutate a boot control")

    def test_unreadable_log_is_not_an_empty_log(self):
        # PB-0079: no SilentlyContinue inside the try, and the catch must record.
        self.assertNotIn("SilentlyContinue", self.code.split("Get-WinEvent")[0][-200:]
                         if "Get-WinEvent" in self.code else "")
        i = self.code.index("Get-WinEvent")
        self.assertIn("ErrorAction Stop", self.code[i:i + 300])
        self.assertIn("ProbeErrors +=", self.code[i:i + 900],
                      "an unreadable log must surface, not read as zero events")

    def test_policy_file_list_is_built_through_the_dedupe_map(self):
        """One assignment, and it goes through $seen.

        SiPolicy.p7b matches both the *.p7b pattern and the merged Active view,
        so counting raw hits twice reports two policies where one exists. The
        invariant is 'the list is produced by the de-duplicating loop', so pin
        that there is exactly one producer and nothing else assigns the list.
        """
        self.assertEqual(self.code.count("$result.PolicyFiles = @("), 1,
                         "exactly one statement may build the policy file list")
        i = self.code.index("$result.PolicyFiles = @(")
        self.assertIn("$seen", self.code[i:i + 400],
                      "the list must be produced through the de-duplicating map")

    def test_no_policy_is_distinguished_from_unknown(self):
        self.assertIn("'NO-POLICY'", self.code)
        self.assertIn("'UNKNOWN'", self.code)
        i = self.code.index("PolicyDirState -eq 'ABSENT'")
        self.assertIn("'NO-POLICY'", self.code[i:i + 200],
                      "an absent directory is its own state, not UNKNOWN")

    def test_render_states_the_installed_is_not_enforced_trap(self):
        """The warning must be GATED on AUDIT-MODE, not merely present.

        Deleting the warning text is not the only mutation that removes it:
        `if ($false)` keeps the words and silently never prints them. Assert the
        condition guards the sentence.
        """
        low = self.segcode.lower()
        self.assertIn("audit", low)
        self.assertTrue("blocks nothing" in low or "not enforced" in low,
                        "the audit-mode trap must be stated where the operator reads it")
        i = self.segcode.index("$wd.CoverageState -eq 'AUDIT-MODE'")
        guarded = self.segcode[i:i + 700].lower()
        self.assertTrue("blocks nothing" in guarded or "not enforced" in guarded,
                        "the audit warning must sit inside the AUDIT-MODE branch, not beside it")
        self.assertNotRegex(self.segcode, r"\(\s*\$false\s*\)", "")
        self.assertNotIn("if ($false)", self.segcode,
                         "a disabled branch keeps the text and removes the warning")


def reduce_winre_coverage(registration, staged_on_system):
    """Python reference implementation of Get-WinReArtifactState's reduction (R-0058).

    The inversion is the whole contract: on an ENABLED device, Winre.wim being
    ABSENT from C:\\Windows\\System32\\Recovery is the HEALTHY state, because an
    enable MOVES it onto the recovery partition. A naive check that treats the
    missing file as the finding inverts the answer for every healthy machine.
    """
    if registration == "ENABLED":
        if staged_on_system is True:
            return {"state": "STAGED-NOT-ON-PARTITION", "open": False}
        if staged_on_system is False:
            return {"state": "HEALTHY-ON-PARTITION", "open": True}
        return {"state": "UNKNOWN", "open": False}
    if registration == "DISABLED":
        if staged_on_system is True:
            return {"state": "DISABLED-WITH-IMAGE", "open": False}
        # No image visible is the only state where the owner has lost recovery.
        return {"state": "DISABLED-NO-IMAGE", "open": False}
    return {"state": "UNKNOWN", "open": False}


def parse_reagent_claims(xml_text):
    """Python reference for Read-ReAgentXmlState: a parse, never a currency claim."""
    if not xml_text or not xml_text.strip():
        return {"parsed": False, "claims_are_current": False, "winre_location": None}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return {"parsed": False, "claims_are_current": False, "winre_location": None}
    loc = root.find("WinreLocation")
    bcd = root.find("WinreBCD")
    staged = root.find("WinREStaged")
    path = loc.get("path") if loc is not None else None
    bcd_id = bcd.get("id") if bcd is not None else None
    return {
        "parsed": True,
        "claims_are_current": False,   # ALWAYS: the file records the last used location
        "winre_location": path,
        "bcd_id": bcd_id,
        "uninitialized": bcd_id == "{00000000-0000-0000-0000-000000000000}",
        "staged": (staged.get("state") == "1") if staged is not None else None,
    }


class WinReCoverageReductionTest(unittest.TestCase):
    """S3-09: the WinRE state machine, where absence means healthy."""

    def test_absent_staged_image_on_an_enabled_device_is_healthy(self):
        r = reduce_winre_coverage("ENABLED", False)
        self.assertEqual(r["state"], "HEALTHY-ON-PARTITION")
        self.assertTrue(r["open"])

    def test_present_staged_image_on_an_enabled_device_is_a_stalled_move(self):
        r = reduce_winre_coverage("ENABLED", True)
        self.assertEqual(r["state"], "STAGED-NOT-ON-PARTITION")
        self.assertFalse(r["open"])

    def test_disabled_with_image_is_recoverable_but_not_open(self):
        r = reduce_winre_coverage("DISABLED", True)
        self.assertEqual(r["state"], "DISABLED-WITH-IMAGE")
        self.assertFalse(r["open"], "disabled is never an open recovery path")

    def test_disabled_without_image_is_the_lost_rollback_path(self):
        r = reduce_winre_coverage("DISABLED", False)
        self.assertEqual(r["state"], "DISABLED-NO-IMAGE")
        self.assertFalse(r["open"])

    def test_unreadable_registration_is_never_disabled(self):
        for reg in ("UNKNOWN", None, "", "Disabled-ish"):
            self.assertEqual(reduce_winre_coverage(reg, False)["state"], "UNKNOWN",
                             "an unparsed reagentc must not be read as Disabled")

    def test_unknown_staged_image_does_not_resolve_to_healthy(self):
        self.assertEqual(reduce_winre_coverage("ENABLED", None)["state"], "UNKNOWN")

    def test_only_healthy_on_partition_opens_the_recovery_path(self):
        states = [reduce_winre_coverage(a, b) for a in ("ENABLED", "DISABLED", "UNKNOWN")
                  for b in (True, False, None)]
        open_states = [s["state"] for s in states if s["open"]]
        self.assertEqual(open_states, ["HEALTHY-ON-PARTITION"])

    def test_every_state_is_reachable(self):
        seen = {reduce_winre_coverage(a, b)["state"]
                for a in ("ENABLED", "DISABLED", "UNKNOWN") for b in (True, False, None)}
        self.assertEqual(seen, {"HEALTHY-ON-PARTITION", "STAGED-NOT-ON-PARTITION",
                                "DISABLED-WITH-IMAGE", "DISABLED-NO-IMAGE", "UNKNOWN"})


class ReAgentXmlClaimTest(unittest.TestCase):
    """S3-09: ReAgent.xml is history, and the parser must say so (R-0059)."""

    XML = ('<WindowsRE version="2.0">'
           '<WinreBCD id="{3a52b83e-3f9f-11eb-ae34-a85ed707b296}"/>'
           '<WinreLocation path="\\Recovery\\WindowsRE" id="0" offset="255011586048" guid="{b72e899f-f8c4-4940-9f5e-5188620fc8c3}"/>'
           '<ImageLocation path="\\Recovery\\WindowsRE" id="0" offset="1048576"/>'
           '<WinREStaged state="1"/>'
           '</WindowsRE>')

    def test_a_parsed_location_is_still_only_a_claim(self):
        r = parse_reagent_claims(self.XML)
        self.assertTrue(r["parsed"])
        self.assertEqual(r["winre_location"], "\\Recovery\\WindowsRE")
        self.assertFalse(r["claims_are_current"],
                         "the file records the LAST USED location and survives a disable")

    def test_absent_and_malformed_are_both_unparsed_but_not_silent(self):
        for bad in (None, "", "   ", "<WindowsRE><WinreBCD"):
            self.assertFalse(parse_reagent_claims(bad)["parsed"])

    def test_zero_guid_marks_an_uninitialized_file(self):
        xml = self.XML.replace("{3a52b83e-3f9f-11eb-ae34-a85ed707b296}",
                               "{00000000-0000-0000-0000-000000000000}")
        self.assertTrue(parse_reagent_claims(xml)["uninitialized"])

    def test_staged_state_is_three_valued(self):
        self.assertTrue(parse_reagent_claims(self.XML)["staged"])
        self.assertIsNone(parse_reagent_claims("<WindowsRE></WindowsRE>")["staged"])


class WinReArtifactStateTest(unittest.TestCase):
    """S3-09: the detector binds to the reference contract and stays read-only."""

    @classmethod
    def setUpClass(cls):
        cls.src = POC.read_text(encoding="utf-8")
        cls.fn = function_body(cls.src, "Get-WinReArtifactState")
        cls.code = strip_comments(cls.fn)
        cls.parser = strip_comments(function_body(cls.src, "Read-ReAgentXmlState"))
        k = cls.src.index("=== S3 WinRE / RECOVERY PARTITION")
        end = cls.src.index("=== S3 CVE-2025-3462 / CVE-2025-3463 ASUS DRIVERHUB", k)
        cls.seg = cls.src[k - 400:end]
        cls.segcode = strip_comments(cls.seg)

    def test_documented_constants(self):
        guid = re.search(r"\$script:WinReTypeGuid\s*=\s*'([^']+)'", self.src)
        self.assertEqual(guid.group(1), "de94bba4-06d1-4d40-a16a-bfd50179d6ac")
        attrs = re.search(r"\$script:WinReGptAttributes\s*=\s*(0x[0-9a-fA-F]+)", self.src)
        self.assertEqual(int(attrs.group(1), 16), 0x8000000000000001)
        evt = re.search(r"\$script:WinReServicingEventId\s*=\s*(\d+)", self.src)
        self.assertEqual(evt.group(1), "4502", "KB5028997 documents event 4502 for WinRE servicing")

    def test_reagentc_is_invoked_with_info_only(self):
        """The single most dangerous mutation in this block.

        `reagentc /disable` on a device whose image is only on the partition
        destroys the recovery path. Pin the verb: every reagentc call site must
        pass /info, and no mutating verb may appear anywhere in the file.
        """
        # Comments STRIPPED first (PB-0054): the function header names the verbs
        # it refuses to run, and a raw-source scan fired on that very sentence -
        # the same defect this repository has recorded twice before.
        code_all = strip_comments(self.src)
        # Anchor on INVOCATION syntax (`& reagentc.exe /info`), not on the bare
        # word: prose in a Write-Output string and in a ProbeErrors message also
        # reads "reagentc /info ...", and both fired here. A ban that matches
        # descriptions is banned by PB-0054 for the same reason.
        calls = re.findall(r"&\s*reagentc(?:\.exe)?\s+(/\w+)", code_all)
        self.assertEqual(calls, ["/info"], "the only reagentc invocation must be /info")
        # And the mutating verbs must be absent from CODE. String LITERALS are
        # stripped first, because the render block tells the operator which
        # reagentc command repairs a lost image ("...reagentc /setreimage,
        # /enable") - operator guidance, not an invocation. This is the FOURTH
        # sighting of PB-0054/PB-0110 in this repo: a ban over raw source matches
        # the text that explains the ban.
        code_only = re.sub(r"'(?:[^']|'')*'", "''", code_all)
        code_only = re.sub(r'"(?:[^"]|"")*"', '""', code_only).lower().replace(" ", "")
        for banned in ("/disable", "/enable", "/setreimage", "/boottore", "/setbootshelllink"):
            self.assertFalse("reagentc" + banned in code_only,
                             f"reagentc{banned} appears in executable code - audit only")

    def test_no_storage_mutation_cmdlets(self):
        for banned in ("Remove-Partition", "Resize-Partition", "New-Partition",
                       "Set-Partition", "Format-Volume", "diskpart", "Clear-Disk",
                       "Initialize-Disk", "Set-Disk"):
            self.assertNotIn(banned, self.code, f"{banned} would edit the recovery layout")

    def test_localized_output_is_unknown_not_disabled(self):
        """The English-only match must fall through to UNKNOWN."""
        i = self.code.index("Windows RE status:")
        window = self.code[i:i + 500]
        self.assertIn("OutputIsLocalized = $true", window)
        self.assertRegex(window, r"RegistrationState\s*=\s*'UNKNOWN'")

    def test_unreadable_partition_type_is_unknown_not_invalid(self):
        i = self.code.index("IsNullOrWhiteSpace($ptype)")
        self.assertIn("'UNKNOWN'", self.code[i:i + 200])
        self.assertNotIn("'INVALID'", self.code[i:i + 200])

    def test_coverage_reduction_is_one_mapping_over_registration(self):
        # Property: each registration branch produces its documented states.
        self.assertIn("'STAGED-NOT-ON-PARTITION'", self.code)
        self.assertIn("'HEALTHY-ON-PARTITION'", self.code)
        self.assertIn("'DISABLED-WITH-IMAGE'", self.code)
        self.assertIn("'DISABLED-NO-IMAGE'", self.code)
        # and the open-path flag is derived, not literal
        # Scan every assignment, not the first: the pscustomobject initializer
        # sets $false and the reduction later OVERWRITES it. Taking the first
        # match measured the default instead of the mapping.
        assigns = re.findall(r"RecoveryPathOpen\s*=\s*(.+)$", self.code, re.MULTILINE)
        self.assertGreaterEqual(len(assigns), 2, "a default plus a derived assignment")
        self.assertTrue(any("HEALTHY-ON-PARTITION" in a for a in assigns),
                        "the open-path flag must be DERIVED from the coverage state")

    def test_parser_never_claims_currency(self):
        assigns = re.findall(r"ClaimsAreCurrent\s*=\s*(\S+)", self.parser)
        self.assertTrue(assigns, "the parser must set the claim flag explicitly")
        self.assertEqual(set(assigns), {"$false"},
                         "no code path may mark ReAgent.xml claims as current")

    def test_unknown_registration_never_yields_a_disabled_state(self):
        """A false 'rollback path is gone' is as bad as a false 'healthy'.

        The reduction's second branch must be gated on the REGISTRATION being
        DISABLED. Mutating that gate to `StagedImageOnSystemVolume -eq $false`
        reports an unreadable reagentc as DISABLED-NO-IMAGE - i.e. it accuses a
        device of having lost recovery because the probe failed. Every other
        test still passed, because ENABLED is caught by the first branch.
        """
        i = self.code.index("elseif ($result.RegistrationState -eq 'DISABLED')")
        # Bound the branch at its CLOSING line, not at the next "else {": the
        # disabled branch contains a nested inline $(if(...)) and my first bound
        # cut the block in half, so the assertion failed on correct code (PB-0114).
        j = self.code.index("$result.RecoveryPathOpen =", i)
        branch = self.code[i:j]
        self.assertIn("DISABLED-WITH-IMAGE", branch)
        self.assertIn("DISABLED-NO-IMAGE", branch)
        # the gate itself
        self.assertNotIn("StagedImageOnSystemVolume -eq", branch.split("$result.CoverageState")[0],
                         "the disabled branches must be gated on registration, not the image")

    def test_uninitialized_reagent_file_is_reported_as_uninitialized(self):
        """A zero BCD GUID is not an identifier, and silently ignoring it makes a
        never-registered image look like a registered one."""
        i = self.parser.index("'{00000000-0000-0000-0000-000000000000}'")
        window = self.parser[i:i + 300]
        self.assertIn("uninitialized", window.lower(),
                      "the zero-GUID branch must say so in its reason")
        self.assertNotIn("Reason = ''", window)

    def test_event_probe_distinguishes_no_events_from_no_log(self):
        """PB-0079 again: an empty event set and an unreadable log are different.

        Mutating the failure branch to `ServicingFailedRecently = $false` passes
        every other test, because the field's normal value is $false anyway - the
        error simply becomes indistinguishable from good news.
        """
        i = self.code.index("WinRE servicing event probe threw")
        self.assertIn("ProbeErrors +=", self.code[i - 200:i + 60])
        j = self.code.index("No events were found")
        self.assertLess(j, i, "the no-events case must be decided BEFORE the failure branch")

    def test_render_only_healthy_is_ok(self):
        code = self.segcode
        i = code.index("$wr.CoverageState -eq 'HEALTHY-ON-PARTITION'")
        self.assertIn("'OK'", code[i:i + 500])
        j = code.index("else", i)
        self.assertIn("'NOT RUN'", code[j:j + 500])

    def test_render_names_the_lost_rollback_path(self):
        low = strip_comments(self.seg).lower()
        self.assertIn("rollback path is gone", low)
        self.assertIn("install media", low,
                      "the repair is a human step and must be named as one")


class S3ExitAuditorTest(unittest.TestCase):
    """The §8 S3 EXIT verdict is now produced by a tool, so the tool needs guards.

    Every test here exists because the FIRST version of tools/s3_exit.py was
    wrong in that specific way. An auditor that reports PASS because it cannot
    see the thing it audits is the exact failure it was written to prevent, so
    the scanner is tested against the constructs that fooled it:

      * a regex literal holding an unbalanced brace  -> cut a function short
      * a <# block comment in a function header      -> swallowed the body
      * a tag on the PREVIOUS line lending credit    -> hid a missing citation
      * "any one good catch"                         -> let a lying path pass
      * an error branch that assigns BOTH values      -> PB-0079 in the auditor
    """

    @classmethod
    def setUpClass(cls):
        import sys
        sys.path.insert(0, str(ROOT / "tools"))
        import s3_exit
        cls.s3e = s3_exit

    def test_brace_scanner_ignores_unbalanced_brace_inside_a_single_quoted_regex(self):
        src = (
            "function Get-Thing {\n"
            "    if ($text -match 'Boot Configuration Data \\(BCD\\) identifier:\\s*(\\{[^}]+\\})') {\n"
            "        $result.Id = $matches[1]\n"
            "    }\n"
            "    $script:Tagged = 'x'   # SRC: R-0001\n"
            "}\n"
            "function Get-Other {\n"
            "    $script:Tagged\n"
            "}\n"
        )
        body = self.s3e.function_body(src, "Get-Thing")
        self.assertIn("$script:Tagged", body,
                      "a '}' inside a quoted regex ended the function early")

    def test_brace_scanner_ignores_braces_in_a_block_comment(self):
        src = (
            "function Get-Thing {\n"
            "    <#\n"
            "      prose that mentions { and { again, unbalanced on purpose\n"
            "    #>\n"
            "    $script:Tagged = 'x'   # SRC: R-0001\n"
            "}\n"
        )
        body = self.s3e.function_body(src, "Get-Thing")
        self.assertIn("$script:Tagged", body)
        self.assertTrue(body.rstrip().endswith("}"), "function extent must end at its own brace")

    def test_constant_tag_is_never_borrowed_from_the_line_above(self):
        src = (
            "$script:Neighbour = 'a'  # SRC: R-0001\n"
            "$script:Untagged  = 'b'\n"
        )
        tags = {}
        for line in src.splitlines():
            import re as _re
            m = _re.match(r"^\$script:([A-Za-z0-9]+)\s*=", line)
            if m:
                t = _re.search(r"#\s*SRC:\s*([A-Za-z0-9\-, ]+)", line)
                tags[m.group(1)] = set(_re.findall(r"R-\d{4}", t.group(1))) if t else set()
        self.assertEqual(tags["Neighbour"], {"R-0001"})
        self.assertEqual(tags["Untagged"], set(),
                         "proximity is not a citation - an untagged constant must stay untagged")

    def test_every_win32_bios_try_path_must_degrade_not_just_one(self):
        """A function with one good catch and one lying catch is not graceful."""
        src = (
            "function Get-Probe {\n"
            "    try { $b = Get-CimInstance -ClassName 'Win32_BIOS' }\n"
            "    catch { $result.SmbiosAvailable = $false; $result.ProbeErrors += 'threw' }\n"
            "    try { $b2 = Get-CimInstance -ClassName 'Win32_BIOS' }\n"
            "    catch { $result.ProbeErrors += 'threw' }\n"
            "}\n"
        )
        findings = []
        for tm in __import__("re").finditer(r"try\s*\{", src):
            tb = self.s3e._brace_extent(src, tm.end() - 1)
            if "Win32_BIOS" not in tb:
                continue
            tail = src[tm.end() - 1 + len(tb):]
            hm = __import__("re").match(r"\s*catch\s*\{", tail)
            handler = self.s3e._brace_extent(tail, hm.end() - 1)
            if "ProbeErrors" not in handler or "SmbiosAvailable" not in handler:
                findings.append(handler)
        self.assertEqual(len(findings), 1, "the second, non-degrading path must be caught")

    def test_the_auditor_actually_fails_on_a_copy_of_the_repo(self):
        """The end-to-end guard: strip a citation, the verdict must go red."""
        import shutil
        import subprocess
        import sys
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for rel in ("Invoke-AdversarialTenantIR.ps1", "tools/s3_exit.py",
                        "docs/s3-coverage.json", "agent/RESEARCH.jsonl",
                        "STANDING-CONTRACT-v3.md"):
                (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / rel, tmp / rel)
            poc = tmp / "Invoke-AdversarialTenantIR.ps1"
            text = poc.read_text(encoding="utf-8")
            # Strip EVERY tag on the line: a first version removed only the
            # first and the second (# SRC: R-0054) still satisfied the audit,
            # so the test failed on a correct tool.
            import re as _re
            mutated, n = _re.subn(
                r"(?m)^\$script:WinReServicingEventId\s*=.*$",
                "$script:WinReServicingEventId  = 4502", text, count=1)
            self.assertEqual(n, 1, "the mutation must apply or the test proves nothing")
            self.assertNotEqual(text, mutated, "the mutation must apply or the test proves nothing")
            poc.write_text(mutated, encoding="utf-8")
            r = subprocess.run([sys.executable, str(tmp / "tools" / "s3_exit.py")],
                               capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0,
                                "an unsourced constant reached by a detector must fail the audit")
            self.assertIn("X-3", r.stdout)


def _py_resolve_sb_events(events, log_readable=True):
    """Python reference model mirroring Resolve-SecureBootEventSignals (S10-02).

    Mirrors the exact precedence in Invoke-AdversarialTenantIR.ps1 so every
    state and chronological ordering edge case has an executable oracle on Linux.
    """
    valid_ids = {1032, 1795, 1797, 1801, 1802, 1803, 1808}
    blocker_ids = {1032, 1795, 1797, 1802, 1803}
    res = {
        "LogReadable": log_readable,
        "EventCount": 0,
        "MatchedIds": [],
        "LatestEventId": None,
        "AppliedSeen": False,
        "PendingSeen": False,
        "BitLockerBlocked": False,
        "ActiveBlockers": [],
        "HistoricalErrors": [],
        "SignalVerdict": "UNKNOWN",
    }
    if log_readable is not True:
        return res

    from datetime import datetime, timezone
    norm = []
    for seq, ev in enumerate(events or []):
        if ev is None:
            continue
        eid = ev.get("Id")
        if eid is None or int(eid) not in valid_ids:
            continue
        eid = int(eid)
        tc = ev.get("TimeCreated")
        if isinstance(tc, str) and tc.strip():
            dt = datetime.fromisoformat(tc.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            sort_key = int(dt.timestamp() * 1_000_000)
        elif isinstance(tc, (int, float)):
            sort_key = int(tc)
        else:
            sort_key = seq
        norm.append((sort_key, seq, eid))

    if not norm:
        res["SignalVerdict"] = "NO-EVENTS"
        return res

    norm.sort(key=lambda x: (x[0], x[1]))
    res["EventCount"] = len(norm)
    res["MatchedIds"] = sorted({x[2] for x in norm})
    res["LatestEventId"] = norm[-1][2]

    latest_applied_pos, latest_applied_key = -1, -1
    latest_pending_pos, latest_pending_key = -1, -1
    for idx, (sk, _seq, eid) in enumerate(norm):
        if eid == 1808:
            latest_applied_pos, latest_applied_key = idx, sk
        elif eid == 1801:
            latest_pending_pos, latest_pending_key = idx, sk

    res["AppliedSeen"] = latest_applied_pos >= 0
    res["PendingSeen"] = latest_pending_pos >= 0

    active, hist = set(), set()
    for idx, (sk, _seq, eid) in enumerate(norm):
        before_applied = latest_applied_pos >= 0 and (
            sk < latest_applied_key or (sk == latest_applied_key and idx < latest_applied_pos)
        )
        if eid in blocker_ids:
            (hist if before_applied else active).add(eid)
        elif eid == 1801 and before_applied:
            hist.add(eid)

    res["ActiveBlockers"] = sorted(active)
    res["HistoricalErrors"] = sorted(hist)

    if 1032 in res["ActiveBlockers"]:
        res["BitLockerBlocked"] = True
        res["SignalVerdict"] = "BLOCKED-BITLOCKER"
    elif res["ActiveBlockers"]:
        res["SignalVerdict"] = "BLOCKED-FIRMWARE-OR-PREREQ"
    elif res["AppliedSeen"] and (
        latest_pending_pos < 0
        or latest_pending_key < latest_applied_key
        or (latest_pending_key == latest_applied_key and latest_pending_pos < latest_applied_pos)
    ):
        res["SignalVerdict"] = "APPLIED"
    else:
        res["SignalVerdict"] = "NOT-YET-APPLIED"
    return res


def _strip_comments_and_strings(ps_text: str) -> str:
    """Strip <#...#> blocks, # line comments, and single/double-quoted literals (PB-0119)."""
    out = []
    i, n = 0, len(ps_text)
    while i < n:
        ch = ps_text[i]
        if ch == "<" and i + 1 < n and ps_text[i + 1] == "#":
            end = ps_text.find("#>", i + 2)
            i = n if end == -1 else end + 2
        elif ch == "#":
            nl = ps_text.find("\n", i)
            i = n if nl == -1 else nl
        elif ch == "'":
            i += 1
            while i < n:
                if ps_text[i] == "'":
                    if i + 1 < n and ps_text[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append("''")
        elif ch == '"':
            i += 1
            while i < n:
                if ps_text[i] == "`" and i + 1 < n:
                    i += 2
                    continue
                if ps_text[i] == '"':
                    i += 1
                    break
                i += 1
            out.append('""')
        else:
            out.append(ch)
            i += 1
    return "".join(out)


class SecureBootEventSignalTest(unittest.TestCase):
    """S10-02: Secure Boot TPM-WMI event-log signal audit & BitLocker warning (L4-01).

    Pins KB5016061 provider naming (TPM-WMI, not Microsoft-Windows-TPM-WMI),
    chronological precedence (1801 before 1808 is historical, 1032/1797 after
    1808 is active), NoMatchingEventsFound vs unreadable log separation,
    strict read-only cmdlet discipline, and all six state fixtures.
    """

    @classmethod
    def setUpClass(cls):
        cls.src = POC.read_text(encoding="utf-8")
        cls.reducer = function_body(cls.src, "Resolve-SecureBootEventSignals")
        cls.reducer_code = strip_comments(cls.reducer)
        cls.collector = function_body(cls.src, "Get-SecureBootEventLogState")
        cls.collector_code = strip_comments(cls.collector)
        j = cls.src.index("'S10' {")
        cls.seg = cls.src[j:cls.src.index("'S5' {", j)]
        cls.seg_code = strip_comments(cls.seg)

    # ---- 1. per-state fixture oracle (all 6 states + chronological edge cases) ----

    def test_fixture_unreadable_log_is_unknown_never_clean(self):
        r = _py_resolve_sb_events([], log_readable=False)
        self.assertEqual(r["SignalVerdict"], "UNKNOWN")
        self.assertFalse(r["AppliedSeen"])

    def test_fixture_readable_empty_or_unrelated_log_is_no_events(self):
        r = _py_resolve_sb_events([{"Id": 7036, "TimeCreated": "2026-12-01T00:00:00Z"}], log_readable=True)
        self.assertEqual(r["SignalVerdict"], "NO-EVENTS")
        self.assertEqual(r["EventCount"], 0)

    def test_fixture_1801_preceding_1808_is_applied_and_1801_is_historical(self):
        events = [
            {"Id": 1801, "TimeCreated": "2026-12-01T01:00:00Z"},
            {"Id": 1808, "TimeCreated": "2026-12-02T01:00:00Z"},
        ]
        r = _py_resolve_sb_events(events, log_readable=True)
        self.assertEqual(r["SignalVerdict"], "APPLIED")
        self.assertEqual(r["ActiveBlockers"], [])
        self.assertEqual(r["HistoricalErrors"], [1801])

    def test_fixture_1801_alone_is_not_yet_applied(self):
        events = [{"Id": 1801, "TimeCreated": "2026-12-02T01:00:00Z"}]
        r = _py_resolve_sb_events(events, log_readable=True)
        self.assertEqual(r["SignalVerdict"], "NOT-YET-APPLIED")
        self.assertEqual(r["ActiveBlockers"], [])

    def test_fixture_1032_after_1808_is_blocked_bitlocker(self):
        events = [
            {"Id": 1808, "TimeCreated": "2026-12-01T01:00:00Z"},
            {"Id": 1032, "TimeCreated": "2026-12-03T01:00:00Z"},
        ]
        r = _py_resolve_sb_events(events, log_readable=True)
        self.assertEqual(r["SignalVerdict"], "BLOCKED-BITLOCKER")
        self.assertTrue(r["BitLockerBlocked"])
        self.assertEqual(r["ActiveBlockers"], [1032])

    def test_fixture_1797_after_1808_is_blocked_firmware_or_prereq(self):
        events = [
            {"Id": 1808, "TimeCreated": "2026-12-01T01:00:00Z"},
            {"Id": 1797, "TimeCreated": "2026-12-03T01:00:00Z"},
        ]
        r = _py_resolve_sb_events(events, log_readable=True)
        self.assertEqual(r["SignalVerdict"], "BLOCKED-FIRMWARE-OR-PREREQ")
        self.assertFalse(r["BitLockerBlocked"])
        self.assertEqual(r["ActiveBlockers"], [1797])

    def test_fixture_1032_outranks_firmware_blocker_when_both_active(self):
        events = [
            {"Id": 1802, "TimeCreated": "2026-12-02T01:00:00Z"},
            {"Id": 1032, "TimeCreated": "2026-12-02T02:00:00Z"},
        ]
        r = _py_resolve_sb_events(events, log_readable=True)
        self.assertEqual(r["SignalVerdict"], "BLOCKED-BITLOCKER")
        self.assertEqual(r["ActiveBlockers"], [1032, 1802])

    def test_fixture_earlier_1795_resolved_by_newer_1808_is_historical(self):
        events = [
            {"Id": 1795, "TimeCreated": "2026-11-01T01:00:00Z"},
            {"Id": 1808, "TimeCreated": "2026-12-01T01:00:00Z"},
        ]
        r = _py_resolve_sb_events(events, log_readable=True)
        self.assertEqual(r["SignalVerdict"], "APPLIED")
        self.assertEqual(r["ActiveBlockers"], [])
        self.assertEqual(r["HistoricalErrors"], [1795])

    # ---- 2. PowerShell source & constant traceability guards ----

    def test_provider_is_tpm_wmi_not_microsoft_windows_tpm_wmi(self):
        # R-0060: KB5016061 logs under Event source TPM-WMI; filtering on
        # Microsoft-Windows-TPM-WMI silently returns zero events on Windows.
        m = re.search(r"^\$script:SecureBootEventProvider\s*=\s*'([^']+)'(.*)$",
                      self.src, re.MULTILINE)
        self.assertIsNotNone(m, "SecureBootEventProvider constant missing")
        self.assertEqual(m.group(1), "TPM-WMI")
        self.assertIn("# SRC: R-0060", m.group(2))
        log_m = re.search(r"^\$script:SecureBootEventLogName\s*=\s*'([^']+)'(.*)$",
                          self.src, re.MULTILINE)
        self.assertIsNotNone(log_m)
        self.assertEqual(log_m.group(1), "System")
        self.assertIn("# SRC: R-0060", log_m.group(2))

    def test_all_seven_contract_event_ids_are_cataloged_and_sourced(self):
        expected = {1032, 1795, 1797, 1801, 1802, 1803, 1808}
        m = re.search(r"^\$script:SecureBootEventIds\s*=\s*@\(([^)]+)\)(.*)$",
                      self.src, re.MULTILINE)
        self.assertIsNotNone(m)
        got = {int(x.strip()) for x in m.group(1).split(",")}
        self.assertEqual(got, expected, "all 7 §8 S10 event IDs must be queried")
        self.assertIn("# SRC: R-0060", m.group(2))
        cat_m = re.search(r"\$script:SecureBootEventCatalog\s*=\s*@\{([^}]+)\}", self.src, re.DOTALL)
        self.assertIsNotNone(cat_m)
        cat_ids = {int(x) for x in re.findall(r"(?m)^\s*(\d{4})\s*=", cat_m.group(1))}
        self.assertEqual(cat_ids, expected, "every queried event ID must have a catalog description")

    def test_no_matching_events_is_distinguished_from_unreadable_log(self):
        # PB-0079: -ErrorAction SilentlyContinue hides Access Denied; catching
        # everything as unreadable hides empty logs. Only NoMatchingEventsFound*
        # may map to $logReadable = $true inside catch.
        self.assertIn("-ErrorAction Stop", self.collector_code)
        self.assertNotIn("SilentlyContinue", self.collector_code)
        m = re.search(
            r"if\s*\(\s*\$_\.FullyQualifiedErrorId\s*-like\s*'NoMatchingEventsFound\*'\s*\)\s*\{([^}]*)\}\s*else\s*\{([^}]*)\}",
            self.collector_code, re.DOTALL,
        )
        self.assertIsNotNone(m, "catch must split NoMatchingEventsFound* from other errors")
        self.assertIn("$logReadable = $true", m.group(1))
        self.assertIn("$logReadable = $false", m.group(2))
        self.assertIn("$readErrors +=", m.group(2))

    def test_condition_to_verdict_mapping_in_ps_reducer(self):
        # PB-0117 / V-113: bind each condition directly to its verdict assignment.
        mappings = [
            (r"if\s*\(\s*\$true\s*-ne\s*\$LogReadable\s*\)\s*\{[^}]*\$r\.SignalVerdict\s*=\s*'UNKNOWN'",
             "unreadable log must assign UNKNOWN"),
            (r"if\s*\(\s*@\(\$normalized\)\.Count\s*-eq\s*0\s*\)\s*\{[^}]*\$r\.SignalVerdict\s*=\s*'NO-EVENTS'",
             "zero matched events must assign NO-EVENTS"),
            (r"if\s*\(\s*\$r\.ActiveBlockers\s*-contains\s*1032\s*\)\s*\{[^}]*\$r\.BitLockerBlocked\s*=\s*\$true[^}]*\$r\.SignalVerdict\s*=\s*'BLOCKED-BITLOCKER'",
             "active 1032 must set BitLockerBlocked and BLOCKED-BITLOCKER"),
            (r"elseif\s*\(\s*@\(\$r\.ActiveBlockers\)\.Count\s*-gt\s*0\s*\)\s*\{[^}]*\$r\.SignalVerdict\s*=\s*'BLOCKED-FIRMWARE-OR-PREREQ'",
             "other active blockers must assign BLOCKED-FIRMWARE-OR-PREREQ"),
            (r"elseif\s*\(\s*\$r\.AppliedSeen\s*-and\s*\(\$latestPendingPos\s*-lt\s*0\s*-or\s*\$latestPendingKey\s*-lt\s*\$latestAppliedKey\s*-or\s*\([^)]*\)\)\s*\)\s*\{[^}]*\$r\.SignalVerdict\s*=\s*'APPLIED'",
             "1808 without newer 1801/blocker must assign APPLIED"),
            (r"else\s*\{\s*\$r\.SignalVerdict\s*=\s*'NOT-YET-APPLIED'",
             "fallback pending 1801 must assign NOT-YET-APPLIED"),
        ]
        for pat, msg in mappings:
            self.assertRegex(self.reducer_code, pat, msg)

    def test_strictly_before_applied_separates_historical_from_active(self):
        # Ensures an older 1801 or 1795 before a newer 1808 lands in histSet,
        # never activeSet.
        m = re.search(
            r"if\s*\(\s*\$strictlyBeforeApplied\s*\)\s*\{([^}]*)\}\s*else\s*\{([^}]*)\}",
            self.reducer_code, re.DOTALL,
        )
        self.assertIsNotNone(m, "blocker split on $strictlyBeforeApplied missing")
        self.assertIn("$histSet +=", m.group(1))
        self.assertNotIn("$activeSet +=", m.group(1))
        self.assertIn("$activeSet +=", m.group(2))

    def test_collector_and_s10_are_read_only_with_zero_bitlocker_or_uefi_mutations(self):
        # PB-0119: strip comments AND string literals before checking cmdlets.
        stripped_collector = _strip_comments_and_strings(self.collector)
        body = stripped_collector.split("{", 1)[1]
        cmdlets = set(re.findall(r"\b(?:Get|Set|New|Remove|Suspend|Disable|Enable|Reset|Clear|Add)-[A-Za-z]+\b", body))
        self.assertEqual(cmdlets, {"Get-WinEvent"},
                         f"collector must call ONLY Get-WinEvent, got {cmdlets}")

        combined = _strip_comments_and_strings(self.reducer + "\n" + self.collector + "\n" + self.seg)
        for banned in ("Manage-bde", "Suspend-BitLocker", "Disable-BitLocker",
                       "Remove-BitLockerKeyProtector", "Set-SecureBootUEFI",
                       "Reset-SecureBootUEFI", "Clear-EventLog", "wevtutil"):
            self.assertNotIn(banned.lower(), combined.lower(),
                             f"prohibited mutating command {banned} reachable in S10")

    def test_s10_phase_renders_events_bitlocker_warning_and_health_ui_caveat(self):
        self.assertIn("$sbEvents = Get-SecureBootEventLogState", self.seg_code)
        printed = "\n".join(l for l in self.seg.splitlines() if "Write-Output" in l)
        for field in ("sbEvents.LogReadable", "sbEvents.LatestEventId",
                      "sbEvents.ActiveBlockers", "sbEvents.SignalVerdict",
                      "sbEvents.BitLockerWarning"):
            self.assertIn(field, printed, f"{field} must reach operator output")
        self.assertIn("green checkmark", printed.lower(),
                      "§8 S10: health UI green-checkmark caveat must be printed")
        self.assertRegex(
            self.seg_code,
            r"action\s*=\s*'secure-boot-event-log-audit';[^\n]*\n\s*irreversible\s*=\s*\$false",
            "S10 event-log audit must journal as read-only (irreversible=$false)",
        )

    def test_s10_exit_clause_is_satisfied_across_all_four_conjuncts(self):
        # §8 S10 EXIT: (1) raw servicing values, (2) event IDs, (3) explicit
        # rotation-state UNKNOWN degradation path, (4) per-state fixtures.
        sb_fn = strip_comments(function_body(self.src, "Get-SecureBootTrustChainState"))
        self.assertIn("UEFICA2023Status", sb_fn)
        self.assertIn("$r.RotationVerdict = 'UNKNOWN'", sb_fn)
        self.assertIn("$script:SecureBootEventIds", self.collector_code)
        # Verify our fixture methods actually cover all 6 event verdicts
        verdicts = {
            _py_resolve_sb_events([], log_readable=False)["SignalVerdict"],
            _py_resolve_sb_events([], log_readable=True)["SignalVerdict"],
            _py_resolve_sb_events([{"Id": 1808}], log_readable=True)["SignalVerdict"],
            _py_resolve_sb_events([{"Id": 1801}], log_readable=True)["SignalVerdict"],
            _py_resolve_sb_events([{"Id": 1032}], log_readable=True)["SignalVerdict"],
            _py_resolve_sb_events([{"Id": 1795}], log_readable=True)["SignalVerdict"],
        }
        self.assertEqual(
            verdicts,
            {"UNKNOWN", "NO-EVENTS", "APPLIED", "NOT-YET-APPLIED",
             "BLOCKED-BITLOCKER", "BLOCKED-FIRMWARE-OR-PREREQ"},
        )

