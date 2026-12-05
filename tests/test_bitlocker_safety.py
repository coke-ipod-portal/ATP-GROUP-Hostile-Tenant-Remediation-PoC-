"""S4-01: BitLocker-first read-only protector inventory & safety audit tests (L4-02).

Covers all six volume/host states, multi-volume worst-state precedence, the
ProtectionStatus=Off clear-key/suspended trap (R-0062), plaintext 48-digit
RecoveryPassword redaction (§2.4, §17.2, G-005, R-0063), strict read-only
cmdlet discipline, and condition-to-verdict structural guards (V-113).
"""
from __future__ import annotations

import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
POC = ROOT / "Invoke-AdversarialTenantIR.ps1"

TPM_TYPES = {"Tpm", "TpmPin", "TpmStartupKey", "TpmPinStartupKey", "TpmCertificate", "TpmNetworkKey"}
RECOV_TYPES = {"RecoveryPassword", "NumericalPassword", "ExternalKey"}


def _function_body(src: str, name: str) -> str:
    m = re.search(rf"function\s+{re.escape(name)}\s*\{{", src)
    if not m:
        raise AssertionError(f"function {name} not found")
    start = m.start()
    depth = 0
    i = m.end() - 1
    in_sq = in_dq = False
    while i < len(src):
        ch = src[i]
        if ch == "<" and not in_sq and not in_dq and src[i:i + 2] == "<#":
            end = src.find("#>", i + 2)
            i = len(src) if end == -1 else end + 2
            continue
        if ch == "#" and not in_sq and not in_dq:
            nl = src.find("\n", i)
            i = len(src) if nl == -1 else nl + 1
            continue
        if ch == "'" and not in_dq:
            if in_sq and i + 1 < len(src) and src[i + 1] == "'":
                i += 2
                continue
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            if in_dq and i > 0 and src[i - 1] == "`":
                i += 1
                continue
            in_dq = not in_dq
        elif not in_sq and not in_dq:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return src[start:i + 1]
        i += 1
    raise AssertionError(f"unbalanced braces in {name}")


def _strip_comments(ps_text: str) -> str:
    no_block = re.sub(r"<#.*?#>", "", ps_text, flags=re.DOTALL)
    return "\n".join(l for l in no_block.splitlines() if not l.lstrip().startswith("#"))


def _strip_comments_and_strings(ps_text: str) -> str:
    """Strip <#...#> blocks, # line comments, and quoted literals (PB-0119)."""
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


def _py_resolve_bitlocker_safety(volumes, query_readable=True, query_source="Get-BitLockerVolume"):
    """Python reference model mirroring Resolve-BitLockerSafetyState (S4-01)."""
    res = {
        "QueryReadable": query_readable,
        "QuerySource": query_source,
        "VolumeCount": 0,
        "Volumes": [],
        "TpmBoundVolumes": [],
        "VolumesMissingRecov": [],
        "HostVerdict": "UNKNOWN",
        "FirmwareChangeWarning": "BITLOCKER STATE UNKNOWN",
    }
    if query_readable is not True:
        return res
    vols = [v for v in (volumes or []) if v is not None]
    if not vols:
        return res

    reports = []
    tpm_bound = set()
    missing_recov = set()
    for v in vols:
        mp = str(v.get("MountPoint") or "(unlabelled)")
        v_status = str(v.get("VolumeStatus") or "").strip()
        p_status = str(v.get("ProtectionStatus") or "").strip()
        l_status = str(v.get("LockStatus") or "").strip()
        enc_pct = float(v["EncryptionPercentage"]) if v.get("EncryptionPercentage") is not None else -1.0

        safe_prots = []
        ptypes = set()
        for kp in (v.get("KeyProtector") or []):
            if kp is None:
                continue
            ktype = str(kp.get("KeyProtectorType") or "Unknown")
            ptypes.add(ktype)
            raw_pw = kp.get("RecoveryPassword")
            rec_len = len(str(raw_pw)) if raw_pw is not None else int(kp.get("RecoverySecretLength") or 0)
            marker = f"«REDACTED:BitLockerRecoveryPassword:{rec_len}»" if rec_len > 0 else None
            # NEVER retain raw RecoveryPassword digits.
            safe_prots.append({
                "KeyProtectorId": kp.get("KeyProtectorId"),
                "KeyProtectorType": ktype,
                "HasRecoverySecret": rec_len > 0,
                "RecoverySecretMarker": marker,
            })

        has_tpm = bool(ptypes & TPM_TYPES)
        has_recov = bool(ptypes & RECOV_TYPES)

        if l_status == "Locked" or p_status in ("Unknown", "2", "") or v_status in ("Unknown", ""):
            verdict = "UNKNOWN"
        elif v_status == "FullyDecrypted" and p_status in ("Off", "0") and enc_pct == 0.0:
            verdict = "NOT-ENCRYPTED"
        elif p_status in ("Off", "0", "Suspended"):
            verdict = "ENCRYPTED-PROTECTION-OFF-OR-SUSPENDED"
        elif p_status in ("On", "1") and has_tpm and not has_recov:
            verdict = "TPM-BOUND-NO-RECOVERY-PROTECTOR"
        elif p_status in ("On", "1") and has_tpm and has_recov:
            verdict = "TPM-BOUND-ESCROW-UNVERIFIED"
        elif p_status in ("On", "1"):
            verdict = "ENCRYPTED-NON-TPM-PROTECTORS"
        else:
            verdict = "UNKNOWN"

        if has_tpm:
            tpm_bound.add(mp)
        if verdict == "TPM-BOUND-NO-RECOVERY-PROTECTOR":
            missing_recov.add(mp)
        reports.append({
            "MountPoint": mp,
            "Protectors": safe_prots,
            "ProtectorTypes": sorted(ptypes),
            "HasTpmProtector": has_tpm,
            "HasRecoveryProtector": has_recov,
            "VolumeVerdict": verdict,
        })

    res["VolumeCount"] = len(reports)
    res["Volumes"] = reports
    res["TpmBoundVolumes"] = sorted(tpm_bound)
    res["VolumesMissingRecov"] = sorted(missing_recov)
    verdicts = {r["VolumeVerdict"] for r in reports}

    if "TPM-BOUND-NO-RECOVERY-PROTECTOR" in verdicts:
        res["HostVerdict"] = "TPM-BOUND-NO-RECOVERY-PROTECTOR"
        res["FirmwareChangeWarning"] = "CRITICAL BITLOCKER LOCKOUT HAZARD"
    elif "UNKNOWN" in verdicts:
        res["HostVerdict"] = "UNKNOWN"
        res["FirmwareChangeWarning"] = "BITLOCKER STATE UNKNOWN"
    elif "TPM-BOUND-ESCROW-UNVERIFIED" in verdicts:
        res["HostVerdict"] = "TPM-BOUND-ESCROW-UNVERIFIED"
        res["FirmwareChangeWarning"] = "HIGH BITLOCKER RECOVERY RISK"
    elif "ENCRYPTED-PROTECTION-OFF-OR-SUSPENDED" in verdicts:
        res["HostVerdict"] = "ENCRYPTED-PROTECTION-OFF-OR-SUSPENDED"
        res["FirmwareChangeWarning"] = "BITLOCKER CAUTION"
    elif "ENCRYPTED-NON-TPM-PROTECTORS" in verdicts:
        res["HostVerdict"] = "ENCRYPTED-NON-TPM-PROTECTORS"
        res["FirmwareChangeWarning"] = "BITLOCKER NOTICE"
    else:
        res["HostVerdict"] = "NOT-ENCRYPTED"
        res["FirmwareChangeWarning"] = "BITLOCKER NOTICE"
    return res


class BitLockerSafetyAuditTest(unittest.TestCase):
    """S4-01 tests: BitLocker protector inventory, redaction, and firmware-risk warning."""

    @classmethod
    def setUpClass(cls):
        cls.src = POC.read_text(encoding="utf-8")
        cls.reducer = _function_body(cls.src, "Resolve-BitLockerSafetyState")
        cls.reducer_code = _strip_comments(cls.reducer)
        cls.collector = _function_body(cls.src, "Get-BitLockerSafetyState")
        cls.collector_code = _strip_comments(cls.collector)
        j = cls.src.index("'S4' {")
        cls.seg = cls.src[j:cls.src.index("default {", j)]
        cls.seg_code = _strip_comments(cls.seg)

    # ---- 1. per-state fixture oracle (all 6 states + multi-volume precedence) ----

    def test_fixture_unreadable_query_is_unknown_never_unencrypted(self):
        r = _py_resolve_bitlocker_safety([], query_readable=False)
        self.assertEqual(r["HostVerdict"], "UNKNOWN")
        self.assertIn("UNKNOWN", r["FirmwareChangeWarning"])

    def test_fixture_zero_volumes_is_unknown_fail_closed(self):
        r = _py_resolve_bitlocker_safety([], query_readable=True)
        self.assertEqual(r["HostVerdict"], "UNKNOWN")

    def test_fixture_locked_volume_is_unknown(self):
        vols = [{
            "MountPoint": "D:", "VolumeStatus": "FullyEncrypted",
            "ProtectionStatus": "Unknown", "EncryptionPercentage": 100,
            "LockStatus": "Locked", "KeyProtector": [],
        }]
        r = _py_resolve_bitlocker_safety(vols, query_readable=True)
        self.assertEqual(r["HostVerdict"], "UNKNOWN")

    def test_fixture_fully_decrypted_zero_pct_off_is_not_encrypted(self):
        vols = [{
            "MountPoint": "C:", "VolumeStatus": "FullyDecrypted",
            "ProtectionStatus": "Off", "EncryptionPercentage": 0,
            "LockStatus": "Unlocked", "KeyProtector": [],
        }]
        r = _py_resolve_bitlocker_safety(vols, query_readable=True)
        self.assertEqual(r["HostVerdict"], "NOT-ENCRYPTED")

    def test_fixture_encrypted_with_protection_off_is_not_unencrypted(self):
        # R-0062: Suspended or Waiting-for-Activation (clear key) has
        # ProtectionStatus=Off while disk data IS encrypted.
        vols = [{
            "MountPoint": "C:", "VolumeStatus": "FullyEncrypted",
            "ProtectionStatus": "Off", "EncryptionPercentage": 100,
            "LockStatus": "Unlocked",
            "KeyProtector": [{"KeyProtectorId": "{1}", "KeyProtectorType": "Tpm"}],
        }]
        r = _py_resolve_bitlocker_safety(vols, query_readable=True)
        self.assertEqual(r["HostVerdict"], "ENCRYPTED-PROTECTION-OFF-OR-SUSPENDED")
        self.assertNotEqual(r["HostVerdict"], "NOT-ENCRYPTED")

    def test_fixture_tpm_only_without_recovery_protector_is_critical(self):
        vols = [{
            "MountPoint": "C:", "VolumeStatus": "FullyEncrypted",
            "ProtectionStatus": "On", "EncryptionPercentage": 100,
            "LockStatus": "Unlocked",
            "KeyProtector": [{"KeyProtectorId": "{1}", "KeyProtectorType": "Tpm"}],
        }]
        r = _py_resolve_bitlocker_safety(vols, query_readable=True)
        self.assertEqual(r["HostVerdict"], "TPM-BOUND-NO-RECOVERY-PROTECTOR")
        self.assertEqual(r["VolumesMissingRecov"], ["C:"])
        self.assertIn("CRITICAL", r["FirmwareChangeWarning"])

    def test_fixture_tpm_plus_recovery_password_is_escrow_unverified(self):
        vols = [{
            "MountPoint": "C:", "VolumeStatus": "FullyEncrypted",
            "ProtectionStatus": "On", "EncryptionPercentage": 100,
            "LockStatus": "Unlocked",
            "KeyProtector": [
                {"KeyProtectorId": "{1}", "KeyProtectorType": "Tpm"},
                {"KeyProtectorId": "{2}", "KeyProtectorType": "RecoveryPassword"},
            ],
        }]
        r = _py_resolve_bitlocker_safety(vols, query_readable=True)
        self.assertEqual(r["HostVerdict"], "TPM-BOUND-ESCROW-UNVERIFIED")
        self.assertIn("HIGH", r["FirmwareChangeWarning"])

    def test_fixture_non_tpm_encrypted_volume_is_classified_separately(self):
        vols = [{
            "MountPoint": "D:", "VolumeStatus": "FullyEncrypted",
            "ProtectionStatus": "On", "EncryptionPercentage": 100,
            "LockStatus": "Unlocked",
            "KeyProtector": [{"KeyProtectorId": "{3}", "KeyProtectorType": "Password"}],
        }]
        r = _py_resolve_bitlocker_safety(vols, query_readable=True)
        self.assertEqual(r["HostVerdict"], "ENCRYPTED-NON-TPM-PROTECTORS")

    def test_fixture_multi_volume_worst_state_precedence(self):
        vols = [
            {"MountPoint": "D:", "VolumeStatus": "FullyDecrypted", "ProtectionStatus": "Off",
             "EncryptionPercentage": 0, "LockStatus": "Unlocked", "KeyProtector": []},
            {"MountPoint": "C:", "VolumeStatus": "FullyEncrypted", "ProtectionStatus": "On",
             "EncryptionPercentage": 100, "LockStatus": "Unlocked",
             "KeyProtector": [{"KeyProtectorId": "{1}", "KeyProtectorType": "TpmPin"}]},
        ]
        r = _py_resolve_bitlocker_safety(vols, query_readable=True)
        self.assertEqual(r["HostVerdict"], "TPM-BOUND-NO-RECOVERY-PROTECTOR")
        self.assertEqual(r["TpmBoundVolumes"], ["C:"])

    # ---- 2. negative redaction test (§2.4, §17.2, G-005, R-0063) ----

    def test_recovery_password_48_digits_are_redacted_and_never_emitted(self):
        # Construct synthetic 48-digit BitLocker recovery password dynamically
        # so no literal secret-shaped string exists in the test file.
        fake_48 = "-".join(["111111", "222222", "333333", "444444",
                            "555555", "666666", "777777", "888888"])
        vols = [{
            "MountPoint": "C:", "VolumeStatus": "FullyEncrypted",
            "ProtectionStatus": "On", "EncryptionPercentage": 100,
            "LockStatus": "Unlocked",
            "KeyProtector": [
                {"KeyProtectorId": "{A}", "KeyProtectorType": "Tpm"},
                {"KeyProtectorId": "{B}", "KeyProtectorType": "RecoveryPassword",
                 "RecoveryPassword": fake_48},
            ],
        }]
        r = _py_resolve_bitlocker_safety(vols, query_readable=True)
        blob = json.dumps(r)
        self.assertNotIn(fake_48, blob, "raw 48-digit RecoveryPassword leaked!")
        self.assertNotIn("222222-333333", blob)
        self.assertIn(f"REDACTED:BitLockerRecoveryPassword:{len(fake_48)}", blob)

        # In PowerShell source, property/key access to RecoveryPassword
        # (.RecoveryPassword or ['RecoveryPassword']) may ONLY appear in a
        # null/presence guard or an immediate .Length measurement into $recLen —
        # NEVER copied into an output object, Write-Output, or Add-JournalEntry.
        self.assertNotIn("RecoveryPassword", self.seg_code,
                         "S4 output/journal must never touch RecoveryPassword")
        prop_pat = re.compile(r"(?:\.RecoveryPassword\b|\['RecoveryPassword'\])")
        for line in self.reducer_code.splitlines() + self.collector_code.splitlines():
            if prop_pat.search(line):
                is_guard = line.lstrip().startswith("if (") and "$null -ne" in line
                is_len = "$recLen =" in line and ".Length" in line
                self.assertTrue(
                    is_guard or is_len,
                    f"raw RecoveryPassword property accessed outside presence-guard / .Length redaction: {line}",
                )

    # ---- 3. PowerShell source, traceability, and read-only safety guards ----

    def test_bitlocker_constants_are_sourced_with_r0062_and_r0063(self):
        ns = re.search(r"^\$script:BitLockerCimNamespace\s*=\s*'([^']+)'(.*)$", self.src, re.MULTILINE)
        self.assertIsNotNone(ns)
        self.assertEqual(ns.group(1), r"Root\CIMV2\Security\MicrosoftVolumeEncryption")
        self.assertIn("# SRC: R-0062", ns.group(2))

        cls_m = re.search(r"^\$script:BitLockerCimClass\s*=\s*'([^']+)'(.*)$", self.src, re.MULTILINE)
        self.assertIsNotNone(cls_m)
        self.assertEqual(cls_m.group(1), "Win32_EncryptableVolume")
        self.assertIn("# SRC: R-0062", cls_m.group(2))

        red = re.search(r"^\$script:BitLockerRedactionLabel\s*=\s*'([^']+)'(.*)$", self.src, re.MULTILINE)
        self.assertIsNotNone(red)
        self.assertEqual(red.group(1), "BitLockerRecoveryPassword")
        self.assertIn("# SRC: R-0063", red.group(2))

    def test_cim_fallback_never_calls_get_key_protector_numerical_password(self):
        # R-0063: CIM path must query protector IDs/types ONLY, never fetch
        # the plaintext numerical password into process memory.
        stripped = _strip_comments_and_strings(self.collector)
        self.assertNotIn("GetKeyProtectorNumericalPassword", self.collector_code)
        self.assertIn("GetKeyProtectors", self.collector_code)
        self.assertIn("GetKeyProtectorType", self.collector_code)
        self.assertIn("Get-CimInstance", stripped)

    def test_condition_to_verdict_mappings_in_ps_reducer(self):
        # V-113 / PB-0117: bind each condition directly to its verdict assignment.
        mappings = [
            (r"if\s*\(\s*\$true\s*-ne\s*\$QueryReadable\s*\)\s*\{[^}]*\$r\.HostVerdict\s*=\s*'UNKNOWN'",
             "unreadable query must assign UNKNOWN"),
            (r"if\s*\(\s*\$volList\.Count\s*-eq\s*0\s*\)\s*\{[^}]*\$r\.HostVerdict\s*=\s*'UNKNOWN'",
             "zero volumes must assign UNKNOWN"),
            (r"elseif\s*\(\s*\$vNorm\s*-eq\s*'FullyDecrypted'\s*-and\s*\$pNorm\s*-in\s*@\(\s*'Off'\s*,\s*'0'\s*\)\s*-and\s*\$pctVal\s*-eq\s*0\.0\s*\)\s*\{[^}]*\$vVerdict\s*=\s*'NOT-ENCRYPTED'",
             "NOT-ENCRYPTED requires FullyDecrypted + Off + 0%"),
            (r"elseif\s*\(\s*\$pNorm\s*-in\s*@\(\s*'Off'\s*,\s*'0'\s*,\s*'Suspended'\s*\)\s*\)\s*\{[^}]*\$vVerdict\s*=\s*'ENCRYPTED-PROTECTION-OFF-OR-SUSPENDED'",
             "encrypted with ProtectionStatus Off/Suspended must not map to NOT-ENCRYPTED"),
            (r"elseif\s*\(\s*\$pNorm\s*-in\s*@\(\s*'On'\s*,\s*'1'\s*\)\s*-and\s*\$hasTpm\s*-and\s*\(-not\s*\$hasRecov\)\s*\)\s*\{[^}]*\$vVerdict\s*=\s*'TPM-BOUND-NO-RECOVERY-PROTECTOR'",
             "TPM-bound without recovery protector must map to TPM-BOUND-NO-RECOVERY-PROTECTOR"),
            (r"elseif\s*\(\s*\$pNorm\s*-in\s*@\(\s*'On'\s*,\s*'1'\s*\)\s*-and\s*\$hasTpm\s*-and\s*\$hasRecov\s*\)\s*\{[^}]*\$vVerdict\s*=\s*'TPM-BOUND-ESCROW-UNVERIFIED'",
             "TPM-bound with local recovery protector must map to TPM-BOUND-ESCROW-UNVERIFIED"),
            (r"if\s*\(\s*\$verdicts\s*-contains\s*'TPM-BOUND-NO-RECOVERY-PROTECTOR'\s*\)\s*\{[^}]*\$r\.HostVerdict\s*=\s*'TPM-BOUND-NO-RECOVERY-PROTECTOR'",
             "host verdict must prioritize TPM-BOUND-NO-RECOVERY-PROTECTOR first"),
        ]
        for pat, msg in mappings:
            self.assertRegex(self.reducer_code, pat, msg)

    def test_collector_and_s4_are_read_only_with_zero_bitlocker_or_tpm_mutations(self):
        # PB-0119: strip comments AND string literals before checking cmdlets.
        stripped_collector = _strip_comments_and_strings(self.collector)
        body = stripped_collector.split("{", 1)[1]
        cmdlets = set(re.findall(
            r"\b(?:Get|Set|New|Remove|Suspend|Disable|Enable|Reset|Clear|Add|Backup|BackupToAAD|Invoke)-[A-Za-z]+\b",
            body,
        ))
        self.assertEqual(
            cmdlets,
            {"Get-Command", "Get-BitLockerVolume", "Get-CimInstance", "Invoke-CimMethod"},
            f"collector called unexpected cmdlets: {cmdlets}",
        )

        combined = _strip_comments_and_strings(self.reducer + "\n" + self.collector + "\n" + self.seg)
        for banned in (
            "Manage-bde", "Suspend-BitLocker", "Disable-BitLocker", "Enable-BitLocker",
            "Add-BitLockerKeyProtector", "Remove-BitLockerKeyProtector",
            "Backup-BitLockerKeyProtector", "BackupToAAD-BitLockerKeyProtector",
            "Clear-Tpm", "Disable-TpmAutoProvisioning",
            "Set-SecureBootUEFI", "Reset-SecureBootUEFI", "wmic",
        ):
            self.assertNotIn(banned.lower(), combined.lower(),
                             f"prohibited mutating command {banned} reachable in S4")

    def test_s4_registered_as_implemented_and_non_mutating(self):
        self.assertRegex(
            self.src,
            r"Id = 'S4';[^\n]*Mutating = \$false;[^\n]*Firmware = \$true;[^\n]*Implemented = \$true",
            "S4 must be registered Implemented=$true, Mutating=$false, Firmware=$true",
        )

    def test_s4_phase_renders_firmware_risk_warning_escrow_guidance_and_journal(self):
        self.assertIn("$bl = Get-BitLockerSafetyState", self.seg_code)
        printed = "\n".join(l for l in self.seg.splitlines() if "Write-Output" in l)
        for field in ("bl.QuerySource", "bl.HostVerdict", "bl.HostReason",
                      "bl.FirmwareChangeWarning", "bl.EscrowGuidance"):
            self.assertIn(field, printed, f"{field} must reach operator output")
        self.assertRegex(
            self.seg_code,
            r"action\s*=\s*'bitlocker-protector-audit';[^\n]*\n\s*irreversible\s*=\s*\$false",
            "S4 BitLocker audit must journal as read-only (irreversible=$false)",
        )

    def test_s4_unknown_verdict_emits_not_run_status_never_ok(self):
        self.assertRegex(
            self.seg_code,
            r"if\s*\(\s*\$bl\.HostVerdict\s*-eq\s*'UNKNOWN'\s*\)\s*\{[^}]*Write-Status\s+-Status\s+'NOT RUN'\s+-PhaseId\s+'S4'",
            "UNKNOWN BitLocker state must emit NOT RUN, never OK",
        )

    def test_all_six_host_verdicts_are_reachable_by_fixtures(self):
        got = {
            _py_resolve_bitlocker_safety([], query_readable=False)["HostVerdict"],
            _py_resolve_bitlocker_safety([
                {"MountPoint": "C:", "VolumeStatus": "FullyDecrypted", "ProtectionStatus": "Off",
                 "EncryptionPercentage": 0, "LockStatus": "Unlocked", "KeyProtector": []}
            ])["HostVerdict"],
            _py_resolve_bitlocker_safety([
                {"MountPoint": "C:", "VolumeStatus": "FullyEncrypted", "ProtectionStatus": "Off",
                 "EncryptionPercentage": 100, "LockStatus": "Unlocked", "KeyProtector": []}
            ])["HostVerdict"],
            _py_resolve_bitlocker_safety([
                {"MountPoint": "C:", "VolumeStatus": "FullyEncrypted", "ProtectionStatus": "On",
                 "EncryptionPercentage": 100, "LockStatus": "Unlocked",
                 "KeyProtector": [{"KeyProtectorId": "{1}", "KeyProtectorType": "Tpm"}]}
            ])["HostVerdict"],
            _py_resolve_bitlocker_safety([
                {"MountPoint": "C:", "VolumeStatus": "FullyEncrypted", "ProtectionStatus": "On",
                 "EncryptionPercentage": 100, "LockStatus": "Unlocked",
                 "KeyProtector": [
                     {"KeyProtectorId": "{1}", "KeyProtectorType": "Tpm"},
                     {"KeyProtectorId": "{2}", "KeyProtectorType": "RecoveryPassword"},
                 ]}
            ])["HostVerdict"],
            _py_resolve_bitlocker_safety([
                {"MountPoint": "D:", "VolumeStatus": "FullyEncrypted", "ProtectionStatus": "On",
                 "EncryptionPercentage": 100, "LockStatus": "Unlocked",
                 "KeyProtector": [{"KeyProtectorId": "{3}", "KeyProtectorType": "Password"}]}
            ])["HostVerdict"],
        }
        self.assertEqual(
            got,
            {
                "UNKNOWN",
                "NOT-ENCRYPTED",
                "ENCRYPTED-PROTECTION-OFF-OR-SUSPENDED",
                "TPM-BOUND-NO-RECOVERY-PROTECTOR",
                "TPM-BOUND-ESCROW-UNVERIFIED",
                "ENCRYPTED-NON-TPM-PROTECTORS",
            },
        )
