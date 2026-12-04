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


class DeviceLinkDeclarationTest(unittest.TestCase):
    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        self.code = strip_comments(self.src)
        i = self.src.index("function Get-DeviceLinkState")
        self.fn = self.src[i:i + self.src[i:].index("\nfunction ", 10)]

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
        i = self.src.index("function Get-DeviceLinkState")
        self.fn = self.src[i:i + self.src[i:].index("\nfunction ", 10)]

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


class DeviceLinkSafetyTest(unittest.TestCase):
    """The phase is audit-only. These are the prohibitions, asserted."""

    def setUp(self):
        self.src = POC.read_text(encoding="utf-8")
        self.code = strip_comments(self.src)
        i = self.src.index("function Get-DeviceLinkState")
        self.fn = self.src[i:i + self.src[i:].index("\nfunction ", 10)]

    def test_detector_never_writes_a_firmware_variable(self):
        self.assertNotIn("SetFirmwareEnvironmentVariableW", self.fn,
                         "an audit detector must not contain a firmware write")
        # And the write API must not be reachable from the S2 phase branch either.
        seg = self.code[self.code.index("'S2' {"):]
        seg = seg[:seg.index("'S5' {")]
        self.assertNotIn("SetFirmwareEnvironmentVariableW", seg)

    def test_excluded_marker_namespace_never_reaches_code(self):
        # R-0033 is L1: two non-Microsoft sources that disagree on the name.
        # The rationale comment MAY name it; executable code may not.
        self.assertNotIn("616e2ea6", self.code.lower())
        self.assertNotIn("FORCED_NETWORK_FLAG", self.code)
        self.assertNotIn("Autopilot_Marker", self.code)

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
        self.assertIn("sig_status = 'NOT-PARSED'", seg)
        self.assertNotRegex(seg, r"value_sha256\s*=\s*\$(?!null)")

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

    def test_journal_records_no_value_hash_or_length(self):
        # Names only. A hash or length of a token is still derived from it, and
        # the mutation that set value_sha256 to a literal survived a regex that
        # only rejected $variables.
        seg = self.src[self.src.index("'S2' {"):]
        seg = seg[:seg.index("'S5' {")]
        for field in ("value_sha256", "value_length"):
            m = re.search(rf"{field}\s*=\s*([^;\n]+)", seg)
            self.assertIsNotNone(m, f"{field} missing from the S2 journal entry")
            self.assertEqual(m.group(1).strip(), "$null", f"{field} must be null, got {m.group(1)!r}")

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
        i = self.src.index(f"function {name}")
        return self.src[i:i + self.src[i:].index("\nfunction ", 10)]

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


if __name__ == "__main__":
    unittest.main()
