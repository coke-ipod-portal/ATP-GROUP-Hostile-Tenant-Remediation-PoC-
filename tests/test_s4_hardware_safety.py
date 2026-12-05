"""Tests for S4-02: read-only TPM ownership/state + DFCI BIOS lock & vendor firmware interface audit.

Contract references:
  - §8 S4 (BIOS auth, vendor interfaces, TPM, BitLocker safety — EXIT criteria)
  - §8 S2 / G-009 (DFCI unlock hazard: deleting profile does not unlock BIOS menus)
  - §2.4 / §17.2 / G-005 (never emit TPM OwnerAuth or raw BitLocker recovery keys)
  - §4.3 / §4.4 (every constant backed by an L2 research claim: R-0036, R-0064, R-0065)
"""

from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parent.parent
POC = REPO / "Invoke-AdversarialTenantIR.ps1"


def _strip_comments_and_strings(ps_text: str) -> str:
    """Character-level quote-aware stripper for PowerShell comments and string literals."""
    out = []
    i = 0
    n = len(ps_text)
    in_block_comment = False
    in_sq = False
    in_dq = False
    while i < n:
        ch = ps_text[i]
        nxt = ps_text[i + 1] if i + 1 < n else ""
        if in_block_comment:
            if ch == "#" and nxt == ">":
                in_block_comment = False
                i += 2
                continue
            if ch == "\n":
                out.append("\n")
            i += 1
            continue
        if in_sq:
            if ch == "'":
                if nxt == "'":
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "`" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "<" and nxt == "#":
            in_block_comment = True
            i += 2
            continue
        if ch == "#":
            while i < n and ps_text[i] != "\n":
                i += 1
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_function(src: str, name: str) -> str:
    m = re.search(rf"(?m)^function\s+{re.escape(name)}\s*\{{", src)
    if not m:
        raise AssertionError(f"function {name} not found in PoC")
    start = m.start()
    i = m.end() - 1
    depth = 0
    in_sq = False
    in_dq = False
    in_bc = False
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_bc:
            if ch == "#" and nxt == ">":
                in_bc = False
                i += 2
                continue
            i += 1
            continue
        if in_sq:
            if ch == "'":
                if nxt == "'":
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "`" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "<" and nxt == "#":
            in_bc = True
            i += 2
            continue
        if ch == "#":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start : i + 1]
        i += 1
    raise AssertionError(f"unbalanced braces in function {name}")


def _extract_s4_arm(src: str) -> str:
    m_ip = re.search(r"(?m)^function\s+Invoke-Phase\s*\{", src)
    if not m_ip:
        raise AssertionError("Invoke-Phase not found")
    ip = _extract_function(src, "Invoke-Phase")
    m = re.search(r"(?m)^\s*'S4'\s*\{", ip)
    if not m:
        raise AssertionError("'S4' switch arm not found in Invoke-Phase")
    m_def = re.search(r"(?m)^\s*default\s*\{", ip[m.start():])
    if not m_def:
        raise AssertionError("default arm not found after 'S4'")
    return ip[m.start() : m.start() + m_def.start()]


# Reference mirrors of the PoC pure reducers — verified against PoC branch tokens below.
def _py_resolve_tpm_ownership(
    record,
    query_readable=True,
    query_source="Get-Tpm",
    bitlocker_verdict="UNKNOWN",
):
    if bitlocker_verdict != "NOT-ENCRYPTED":
        hazard = (
            f"CRITICAL: BitLocker host verdict is {bitlocker_verdict} - clearing or "
            "re-initializing the TPM destroys TPM-sealed keys (BitLocker, WHfB/NGC, "
            "Device Association) and triggers BitLocker recovery; verify offline "
            "owner-controlled recovery-key escrow before any human-witnessed TPM clear "
            "(docs/COMPANION-ACTIONS.md)."
        )
    else:
        hazard = (
            "TPM clear destroys WHfB/NGC credentials and Device Association keys; "
            "S4 performs zero TPM mutations - any TPM clear is a human-witnessed "
            "companion action (docs/COMPANION-ACTIONS.md)."
        )

    out = {
        "QueryReadable": query_readable,
        "QuerySource": query_source,
        "TpmPresent": None,
        "TpmReady": None,
        "TpmEnabled": None,
        "TpmActivated": None,
        "TpmOwned": None,
        "LockedOut": None,
        "OwnerAuthPresent": False,
        "OwnerAuthMarker": None,
        "TpmVerdict": "UNKNOWN",
        "TpmReason": "",
        "TpmClearHazard": hazard,
    }
    if not query_readable or record is None:
        out["TpmReason"] = "TPM ownership/state could not be queried"
        return out

    present = record.get("TpmPresent")
    ready = record.get("TpmReady")
    enabled = record.get("TpmEnabled")
    activated = record.get("TpmActivated")
    owned = record.get("TpmOwned")
    locked = record.get("LockedOut")

    if enabled is None and "IsEnabled_InitialValue" in record:
        enabled = record["IsEnabled_InitialValue"]
    if activated is None and "IsActivated_InitialValue" in record:
        activated = record["IsActivated_InitialValue"]
    if owned is None and "IsOwned_InitialValue" in record:
        owned = record["IsOwned_InitialValue"]
    if present is None and query_source == "Win32_Tpm":
        present = True

    out.update(
        {
            "TpmPresent": bool(present) if present is not None else None,
            "TpmReady": bool(ready) if ready is not None else None,
            "TpmEnabled": bool(enabled) if enabled is not None else None,
            "TpmActivated": bool(activated) if activated is not None else None,
            "TpmOwned": bool(owned) if owned is not None else None,
            "LockedOut": bool(locked) if locked is not None else None,
        }
    )

    oa_len = record.get("OwnerAuthLength") or 0
    if not oa_len and record.get("OwnerAuth"):
        oa_len = len(str(record["OwnerAuth"]))
    if oa_len > 0:
        out["OwnerAuthPresent"] = True
        out["OwnerAuthMarker"] = f"«REDACTED:TpmOwnerAuth:{oa_len}»"

    if out["TpmPresent"] is False:
        out["TpmVerdict"] = "ABSENT"
    elif out["TpmPresent"] is not True:
        out["TpmVerdict"] = "UNKNOWN"
    elif out["LockedOut"] is True:
        out["TpmVerdict"] = "LOCKED-OUT"
    elif (
        out["TpmReady"] is True
        and out["TpmOwned"] is True
        and out["TpmEnabled"] is True
        and out["TpmActivated"] is True
    ):
        out["TpmVerdict"] = "OWNED-AND-READY"
    else:
        out["TpmVerdict"] = "PRESENT-NOT-READY"
        if out["TpmReady"] is None and query_source == "Win32_Tpm":
            out["TpmReason"] = "Win32_Tpm does not expose TpmReady or Lockout state"
    return out


def _py_resolve_firmware_interface(hardware_info=None, vendor_probes=None, dfci_state=None):
    hw = hardware_info or {}
    dfci = dfci_state or {}
    probes = vendor_probes or []

    hw_readable = any(
        hw.get(k) for k in ("Manufacturer", "Model", "BiosVersion", "SerialNumber", "SystemUuid")
    )
    dfci_verdict = dfci.get("DfciVerdict") or "UNKNOWN"
    if dfci_verdict == "DFCI-MANAGED":
        bios_lock = "DFCI-LOCKED"
        guidance = "Deleting the Intune DFCI profile does NOT unlock BIOS menus"
    elif dfci_verdict == "NO-KNOWN-DFCI-VARIABLE-PRESENT":
        bios_lock = "DFCI-NOT-DETECTED-IN-KNOWN-NAMESPACES"
        guidance = "does NOT rule out a local BIOS supervisor password"
    else:
        bios_lock = "DFCI-UNKNOWN"
        guidance = "Do NOT assume BIOS menus are unlocked; deleting an Intune DFCI profile never unlocks DFCI"

    present = [p for p in probes if p.get("Available")]
    errors = [p for p in probes if not p.get("Available") and p.get("Error")]
    if present:
        v_verdict = "VENDOR-WMI-PRESENT"
    elif errors:
        v_verdict = "VENDOR-WMI-PROBE-ERROR"
    elif probes:
        v_verdict = "VENDOR-WMI-ABSENT"
    else:
        v_verdict = "UNKNOWN"

    return {
        "HardwareIdReadable": hw_readable,
        "DfciVerdict": dfci_verdict,
        "BiosLockVerdict": bios_lock,
        "DfciUnlockGuidance": guidance,
        "VendorInterfaceVerdict": v_verdict,
        "VendorInterfacesPresentCount": len(present),
        "VendorProbeErrorCount": len(errors),
    }


class S4HardwareSafetyAuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = POC.read_text(encoding="utf-8")
        cls.tpm_reducer = _extract_function(cls.src, "Resolve-TpmOwnershipState")
        cls.tpm_collector = _extract_function(cls.src, "Get-TpmOwnershipState")
        cls.fw_reducer = _extract_function(cls.src, "Resolve-FirmwareInterfaceState")
        cls.fw_collector = _extract_function(cls.src, "Get-FirmwareInterfaceState")
        cls.s4_arm = _extract_s4_arm(cls.src)

    # 1. Source-tagged constants (R-0064, R-0065)
    def test_s4_02_constants_present_and_src_tagged(self):
        self.assertRegex(
            self.src,
            r"\$script:TpmCimNamespace\s*=\s*'Root\\CIMV2\\Security\\MicrosoftTpm'\s*#\s*SRC:\s*R-0064",
        )
        self.assertRegex(
            self.src,
            r"\$script:TpmCimClass\s*=\s*'Win32_Tpm'\s*#\s*SRC:\s*R-0064",
        )
        self.assertRegex(
            self.src,
            r"\$script:TpmOwnerAuthRedactionLabel\s*=\s*'TpmOwnerAuth'\s*#\s*SRC:\s*R-0064",
        )
        for vendor, ns, cls_name in (
            ("HP", r"root\\hp\\instrumentedBIOS", "HP_BiosSetting"),
            ("Lenovo", r"root\\wmi", "Lenovo_BiosSetting"),
            ("Dell", r"root\\dcim\\sysman\\biosattributes", "EnumerationAttribute"),
            ("Dell-Legacy", r"root\\dcim\\sysman", "DCIM_BIOSEnumeration"),
        ):
            self.assertRegex(
                self.src,
                rf"Vendor\s*=\s*'{re.escape(vendor)}';\s*Namespace\s*=\s*'{ns}';\s*ClassName\s*=\s*'{cls_name}'[^\n]*#\s*SRC:\s*R-0065",
                f"vendor BIOS WMI interface for {vendor} missing or untagged",
            )

    # 2. All five TPM verdicts wired into PoC reducer & reachable by fixtures
    def test_tpm_reducer_implements_all_five_verdicts_and_fail_closed_conditions(self):
        code = _strip_comments_and_strings(self.tpm_reducer)
        for verdict in ("UNKNOWN", "ABSENT", "LOCKED-OUT", "OWNED-AND-READY", "PRESENT-NOT-READY"):
            self.assertIn(f"'{verdict}'", self.tpm_reducer)
        # V-113: verify condition -> verdict branches directly in PoC source
        self.assertRegex(
            self.tpm_reducer,
            r"if\s*\(\s*-not\s*\$QueryReadable\s*-or\s*\$null\s*-eq\s*\$TpmRecord\s*\)\s*\{[^}]*\$res\.TpmVerdict\s*=\s*'UNKNOWN'",
        )
        self.assertRegex(
            self.tpm_reducer,
            r"if\s*\(\s*\$res\.TpmPresent\s*-eq\s*\$false\s*\)\s*\{[^}]*\$res\.TpmVerdict\s*=\s*'ABSENT'",
        )
        self.assertRegex(
            self.tpm_reducer,
            r"elseif\s*\(\s*\$res\.LockedOut\s*-eq\s*\$true\s*\)\s*\{[^}]*\$res\.TpmVerdict\s*=\s*'LOCKED-OUT'",
        )
        self.assertRegex(
            self.tpm_reducer,
            r"elseif\s*\(\s*\$res\.TpmReady\s*-eq\s*\$true\s*-and\s*\$res\.TpmOwned\s*-eq\s*\$true\s*-and\s*\$res\.TpmEnabled\s*-eq\s*\$true\s*-and\s*\$res\.TpmActivated\s*-eq\s*\$true\s*\)\s*\{[^}]*\$res\.TpmVerdict\s*=\s*'OWNED-AND-READY'",
        )
        self.assertIn("IsEnabled_InitialValue", self.tpm_reducer)
        self.assertIn("IsActivated_InitialValue", self.tpm_reducer)
        self.assertIn("IsOwned_InitialValue", self.tpm_reducer)
        self.assertIn("$res.TpmVerdict", code)

    def test_tpm_fixtures_reach_all_five_verdicts(self):
        verdicts = {
            _py_resolve_tpm_ownership(None, query_readable=False)["TpmVerdict"],
            _py_resolve_tpm_ownership({"TpmPresent": False})["TpmVerdict"],
            _py_resolve_tpm_ownership(
                {"TpmPresent": True, "TpmReady": True, "TpmEnabled": True,
                 "TpmActivated": True, "TpmOwned": True, "LockedOut": True}
            )["TpmVerdict"],
            _py_resolve_tpm_ownership(
                {"TpmPresent": True, "TpmReady": True, "TpmEnabled": True,
                 "TpmActivated": True, "TpmOwned": True, "LockedOut": False}
            )["TpmVerdict"],
            _py_resolve_tpm_ownership(
                {"TpmPresent": True, "TpmReady": False, "TpmEnabled": True,
                 "TpmActivated": True, "TpmOwned": False, "LockedOut": False}
            )["TpmVerdict"],
        }
        self.assertEqual(
            verdicts,
            {"UNKNOWN", "ABSENT", "LOCKED-OUT", "OWNED-AND-READY", "PRESENT-NOT-READY"},
        )

    def test_win32_tpm_fallback_never_claims_owned_and_ready_without_tpmready(self):
        # R-0064: Win32_Tpm omits TpmReady & LockedOut -> must stay PRESENT-NOT-READY (fail-closed)
        res = _py_resolve_tpm_ownership(
            {
                "IsEnabled_InitialValue": True,
                "IsActivated_InitialValue": True,
                "IsOwned_InitialValue": True,
            },
            query_readable=True,
            query_source="Win32_Tpm",
        )
        self.assertEqual(res["TpmVerdict"], "PRESENT-NOT-READY")
        self.assertIsNone(res["TpmReady"])
        self.assertTrue(res["TpmOwned"])
        self.assertIn("Win32_Tpm does not expose TpmReady", self.tpm_reducer)

    # 3. OwnerAuth redaction (dynamic, zero plaintext leakage)
    def test_owner_auth_is_redacted_to_length_only_at_collection_and_reduction(self):
        secret = "9a8b7c6d5e4f3a2b1c0d9e8f7a6b"
        res = _py_resolve_tpm_ownership(
            {
                "TpmPresent": True, "TpmReady": True, "TpmEnabled": True,
                "TpmActivated": True, "TpmOwned": True, "LockedOut": False,
                "OwnerAuth": secret,
            }
        )
        self.assertTrue(res["OwnerAuthPresent"])
        self.assertEqual(res["OwnerAuthMarker"], f"«REDACTED:TpmOwnerAuth:{len(secret)}»")
        self.assertNotIn(secret, str(res))

        # Collector must reduce $t.OwnerAuth to length only and never assign OwnerAuth property
        self.assertIn("OwnerAuthLength", self.tpm_collector)
        self.assertNotRegex(
            self.tpm_collector,
            r"(?m)^\s*OwnerAuth\s*=",
            "Get-TpmOwnershipState must never copy raw OwnerAuth onto its output object",
        )
        # Reducer must format «REDACTED:{0}:{1}» using TpmOwnerAuthRedactionLabel
        self.assertIn("«REDACTED:{0}:{1}»", self.tpm_reducer)
        self.assertIn("$script:TpmOwnerAuthRedactionLabel", self.tpm_reducer)

    # 4. Cross-coupled TPM clear -> BitLocker lockout hazard
    def test_tpm_clear_hazard_escalates_for_every_non_decrypted_bitlocker_verdict(self):
        for bl_verdict in (
            "UNKNOWN",
            "TPM-BOUND-NO-RECOVERY-PROTECTOR",
            "TPM-BOUND-ESCROW-UNVERIFIED",
            "ENCRYPTED-PROTECTION-OFF-OR-SUSPENDED",
            "ENCRYPTED-NON-TPM-PROTECTORS",
        ):
            res = _py_resolve_tpm_ownership(
                {"TpmPresent": True, "TpmReady": True, "TpmEnabled": True,
                 "TpmActivated": True, "TpmOwned": True, "LockedOut": False},
                bitlocker_verdict=bl_verdict,
            )
            self.assertIn("CRITICAL:", res["TpmClearHazard"])
            self.assertIn(bl_verdict, res["TpmClearHazard"])

        safe = _py_resolve_tpm_ownership(
            {"TpmPresent": True, "TpmReady": True, "TpmEnabled": True,
             "TpmActivated": True, "TpmOwned": True, "LockedOut": False},
            bitlocker_verdict="NOT-ENCRYPTED",
        )
        self.assertNotIn("CRITICAL:", safe["TpmClearHazard"])
        self.assertIn("zero TPM mutations", safe["TpmClearHazard"])
        self.assertRegex(
            self.tpm_reducer,
            r"if\s*\(\s*\$BitLockerHostVerdict\s*-ne\s*'NOT-ENCRYPTED'\s*\)\s*\{[^}]*CRITICAL:",
        )

    # 5. DFCI BIOS lock verdicts & unlock guidance (G-009)
    def test_firmware_interface_reducer_classifies_all_three_dfci_lock_states(self):
        for v in ("DFCI-LOCKED", "DFCI-NOT-DETECTED-IN-KNOWN-NAMESPACES", "DFCI-UNKNOWN"):
            self.assertIn(f"'{v}'", self.fw_reducer)
        self.assertRegex(
            self.fw_reducer,
            r"if\s*\(\s*\$res\.DfciVerdict\s*-eq\s*'DFCI-MANAGED'\s*\)\s*\{[^}]*\$res\.BiosLockVerdict\s*=\s*'DFCI-LOCKED'",
        )
        self.assertRegex(
            self.fw_reducer,
            r"elseif\s*\(\s*\$res\.DfciVerdict\s*-eq\s*'NO-KNOWN-DFCI-VARIABLE-PRESENT'\s*\)\s*\{[^}]*\$res\.BiosLockVerdict\s*=\s*'DFCI-NOT-DETECTED-IN-KNOWN-NAMESPACES'",
        )
        self.assertRegex(
            self.fw_reducer,
            r"else\s*\{[^}]*\$res\.BiosLockVerdict\s*=\s*'DFCI-UNKNOWN'",
        )
        # G-009 unlock guidance must explicitly warn that deleting the profile does NOT unlock
        self.assertIn("Deleting the Intune DFCI profile does NOT unlock BIOS menus", self.fw_reducer)
        self.assertIn("deleting an Intune DFCI profile never unlocks DFCI", self.fw_reducer)

        locked = _py_resolve_firmware_interface(dfci_state={"DfciVerdict": "DFCI-MANAGED"})
        self.assertEqual(locked["BiosLockVerdict"], "DFCI-LOCKED")
        absent = _py_resolve_firmware_interface(dfci_state={"DfciVerdict": "NO-KNOWN-DFCI-VARIABLE-PRESENT"})
        self.assertEqual(absent["BiosLockVerdict"], "DFCI-NOT-DETECTED-IN-KNOWN-NAMESPACES")
        unknown = _py_resolve_firmware_interface(dfci_state={"DfciVerdict": "UNKNOWN"})
        self.assertEqual(unknown["BiosLockVerdict"], "DFCI-UNKNOWN")
        none_state = _py_resolve_firmware_interface(dfci_state=None)
        self.assertEqual(none_state["BiosLockVerdict"], "DFCI-UNKNOWN")

    # 6. Vendor BIOS WMI interface classification (present, error, absent, unknown)
    def test_firmware_interface_reducer_classifies_vendor_wmi_states_fail_closed(self):
        for v in ("VENDOR-WMI-PRESENT", "VENDOR-WMI-PROBE-ERROR", "VENDOR-WMI-ABSENT", "UNKNOWN"):
            self.assertIn(f"'{v}'", self.fw_reducer)

        present = _py_resolve_firmware_interface(
            vendor_probes=[
                {"Vendor": "HP", "Namespace": r"root\hp\instrumentedBIOS", "ClassName": "HP_BiosSetting", "Available": True, "SettingCount": 42, "Error": None},
                {"Vendor": "Lenovo", "Namespace": r"root\wmi", "ClassName": "Lenovo_BiosSetting", "Available": False, "SettingCount": 0, "Error": None},
            ]
        )
        self.assertEqual(present["VendorInterfaceVerdict"], "VENDOR-WMI-PRESENT")

        err = _py_resolve_firmware_interface(
            vendor_probes=[
                {"Vendor": "Dell", "Namespace": r"root\dcim\sysman\biosattributes", "ClassName": "EnumerationAttribute", "Available": False, "SettingCount": 0, "Error": "Access denied"},
            ]
        )
        self.assertEqual(err["VendorInterfaceVerdict"], "VENDOR-WMI-PROBE-ERROR")

        absent = _py_resolve_firmware_interface(
            vendor_probes=[
                {"Vendor": "HP", "Namespace": r"root\hp\instrumentedBIOS", "ClassName": "HP_BiosSetting", "Available": False, "SettingCount": 0, "Error": None},
            ]
        )
        self.assertEqual(absent["VendorInterfaceVerdict"], "VENDOR-WMI-ABSENT")

        unprobed = _py_resolve_firmware_interface(vendor_probes=[])
        self.assertEqual(unprobed["VendorInterfaceVerdict"], "UNKNOWN")

    # 7. SMBIOS hardware identifier collector uses Win32_ComputerSystem, Win32_BIOS, Win32_ComputerSystemProduct
    def test_firmware_interface_collector_reads_smbios_hardware_ids_and_reuses_get_dfci_state(self):
        for cls_name in ("Win32_ComputerSystem", "Win32_BIOS", "Win32_ComputerSystemProduct"):
            self.assertIn(f"'{cls_name}'", self.fw_collector)
        self.assertIn("Get-DfciState", _strip_comments_and_strings(self.fw_collector))
        hw_ok = _py_resolve_firmware_interface(
            hardware_info={"Manufacturer": "LENOVO", "Model": "20XW", "BiosVersion": "N32ET86W", "SerialNumber": "PF000001", "SystemUuid": "0000-1111"}
        )
        self.assertTrue(hw_ok["HardwareIdReadable"])
        hw_empty = _py_resolve_firmware_interface(hardware_info={})
        self.assertFalse(hw_empty["HardwareIdReadable"])

    # 8. Strict read-only cmdlet allowlists & zero destructive TPM/BIOS/vendor WMI calls
    def test_s4_02_collectors_and_reducers_are_strictly_read_only(self):
        tpm_body = _strip_comments_and_strings(self.tpm_collector).split("{", 1)[1]
        tpm_cmds = set(re.findall(
            r"\b(?:Get|Set|New|Remove|Suspend|Disable|Enable|Reset|Clear|Add|Initialize|Unblock|Invoke)-[A-Za-z]+\b",
            tpm_body,
        ))
        self.assertEqual(
            tpm_cmds,
            {"Get-Command", "Get-Tpm", "Get-CimInstance"},
            f"Get-TpmOwnershipState called unexpected cmdlets: {tpm_cmds}",
        )

        fw_body = _strip_comments_and_strings(self.fw_collector).split("{", 1)[1]
        fw_cmds = set(re.findall(
            r"\b(?:Get|Set|New|Remove|Suspend|Disable|Enable|Reset|Clear|Add|Initialize|Unblock|Invoke)-[A-Za-z]+\b",
            fw_body,
        ))
        self.assertEqual(
            fw_cmds,
            {"Get-CimInstance", "Get-DfciState"},
            f"Get-FirmwareInterfaceState called unexpected cmdlets: {fw_cmds}",
        )

        combined = _strip_comments_and_strings(
            "\n".join([self.tpm_reducer, self.tpm_collector, self.fw_reducer, self.fw_collector, self.s4_arm])
        )
        for banned in (
            "Clear-Tpm", "Initialize-Tpm", "Disable-TpmAutoProvisioning",
            "Set-TpmOwnerAuth", "Unblock-Tpm", "SetPhysicalPresenceRequest",
            "TakeOwnership", "ChangeOwnerAuth", "ResetAuthLockOut", "ResetSrkAuth",
            "SetBIOSSetting", "SetBiosAttributes", "SetBiosSetting",
            "SaveBiosSettings", "LoadDefaultSettings", "SetBiosPassword",
            "Invoke-CimMethod", "Set-FirmwareEnvironmentVariable",
        ):
            self.assertNotIn(
                banned.lower(),
                combined.lower(),
                f"prohibited mutating command/method {banned} reachable in S4-02",
            )

    # 9. S4 execution order: BitLocker FIRST -> TPM ownership -> DFCI/vendor firmware interfaces
    def test_s4_phase_executes_bitlocker_first_then_tpm_then_firmware_interfaces(self):
        arm_code = _strip_comments_and_strings(self.s4_arm)
        i_bl = arm_code.find("$bl = Get-BitLockerSafetyState")
        i_tpm = arm_code.find("$tpm = Get-TpmOwnershipState -BitLockerHostVerdict $bl.HostVerdict")
        i_fw = arm_code.find("$fwIf = Get-FirmwareInterfaceState")
        self.assertGreater(i_bl, -1, "BitLocker collector missing in S4")
        self.assertGreater(i_tpm, i_bl, "TPM audit must execute AFTER BitLocker-first audit")
        self.assertGreater(i_fw, i_tpm, "Firmware interface / DFCI audit must execute AFTER TPM audit")

    # 10. S4 journals all 3 read-only actions (irreversible=$false, zero secrets) and emits NOT RUN on UNKNOWN
    def test_s4_phase_journals_tpm_and_firmware_interfaces_and_flags_unknown_as_not_run(self):
        self.assertRegex(
            self.s4_arm,
            r"action\s*=\s*'tpm-ownership-audit';[^\n]*\n\s*irreversible\s*=\s*\$false",
        )
        self.assertRegex(
            self.s4_arm,
            r"action\s*=\s*'firmware-interface-dfci-audit';[^\n]*\n\s*irreversible\s*=\s*\$false",
        )
        # Never journal raw OwnerAuth
        self.assertNotIn("$tpm.OwnerAuth", self.s4_arm.replace("$tpm.OwnerAuthMarker", ""))
        # UNKNOWN TPM or DFCI/vendor probe error must emit NOT RUN, never OK
        self.assertRegex(
            self.s4_arm,
            r"if\s*\(\s*\$tpm\.TpmVerdict\s*-eq\s*'UNKNOWN'\s*\)\s*\{[^}]*Write-Status\s+-Status\s+'NOT RUN'\s+-PhaseId\s+'S4'",
        )
        self.assertRegex(
            self.s4_arm,
            r"if\s*\(\s*\$fwIf\.BiosLockVerdict\s*-eq\s*'DFCI-UNKNOWN'\s*-or\s*\$fwIf\.VendorInterfaceVerdict\s*-eq\s*'VENDOR-WMI-PROBE-ERROR'\s*\)\s*\{[^}]*Write-Status\s+-Status\s+'NOT RUN'\s+-PhaseId\s+'S4'",
        )
        # Queue placeholder must be gone now that S4-02 is implemented
        self.assertNotIn("queued (L4-03)", self.s4_arm)

    # 11. S4 operator output surfaces TPM hazard and DFCI unlock guidance
    def test_s4_phase_renders_tpm_and_dfci_fields_to_operator_output(self):
        printed = "\n".join(l for l in self.s4_arm.splitlines() if "Write-Output" in l)
        for field in (
            "tpm.TpmVerdict",
            "tpm.TpmReason",
            "tpm.TpmClearHazard",
            "tpm.OwnerAuthMarker",
            "fwIf.BiosLockVerdict",
            "fwIf.DfciUnlockGuidance",
            "fwIf.VendorInterfaceVerdict",
            "fwIf.VendorInterfaceNote",
        ):
            self.assertIn(field, printed, f"{field} must reach operator output in S4")

    # 12. No bare '#' inside single-quoted string literals in S4-02 functions (PB-0127)
    def test_no_hash_inside_single_quoted_strings_in_s4_02(self):
        chunk = "\n".join([self.tpm_reducer, self.tpm_collector, self.fw_reducer, self.fw_collector, self.s4_arm])
        for m in re.finditer(r"'([^']*)'", chunk):
            self.assertNotIn(
                "#",
                m.group(1),
                f"bare '#' inside single-quoted string breaks naive comment strippers (PB-0127): {m.group(0)}",
            )

    # 13. SMBIOS degradation parity (S3 X-4 / PB-0128): Win32_BIOS records SmbiosAvailable=$false + ProbeErrors on throw AND empty result
    def test_smbios_collector_records_degradation_on_throw_and_empty_result(self):
        self.assertRegex(
            self.fw_collector,
            r"Win32_BIOS returned nothing[^}]*SmbiosAvailable\s*=\s*\$false|SmbiosAvailable\s*=\s*\$false[^}]*Win32_BIOS returned nothing",
            "empty Win32_BIOS result must set SmbiosAvailable=$false and record ProbeErrors",
        )
        self.assertRegex(
            self.fw_collector,
            r"catch\s*\{[^}]*SmbiosAvailable\s*=\s*\$false[^}]*ProbeErrors",
            "Win32_BIOS catch must set SmbiosAvailable=$false and record ProbeErrors",
        )


if __name__ == "__main__":
    unittest.main()
