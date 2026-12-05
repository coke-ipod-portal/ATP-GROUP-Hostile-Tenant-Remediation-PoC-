"""L5-02 (S6-01): Post-reboot evidence, rogue-device fingerprints & bounded watch plan.

Exercises the pure S6 decision logic in Python and pins the matching source
invariants in Invoke-AdversarialTenantIR.ps1 (PB-0025 / V-113):
  - Compare-PostRebootEvidence 5-state classification + reboot-timestamp proof
  - Test-RogueDeviceFingerprint L2 pattern matching (R-0071) & non-match honesty
  - Get-WatchTaskPlan opt-in bounded plan + single-command Unregister-ScheduledTask symmetry (R-0072)
  - Read-only safety: S6 never auto-invokes Register-ScheduledTask in Audit mode
"""
import re
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POC = ROOT / "Invoke-AdversarialTenantIR.ps1"

ROGUE_PATTERNS = [
    ("RFP-01", "build-no-hwid", "10.0.19041.928", "R-0071"),
    ("RFP-02", "name-exact", "GraphSpy-Device", "R-0071"),
    ("RFP-03", "name-regex", r"^Device-", "R-0071"),
    ("RFP-04", "ua-substring", "python-requests", "R-0071"),
]


def compare_post_reboot_evidence(
    *,
    boot_readable=False,
    baseline_utc=None,
    last_boot_utc=None,
    baseline_enrollments=0,
    current_enrollments=0,
    enterprise_mgmt_tasks=0,
    dcsvc_running=False,
    ime_present=False,
    ev75=0,
    ev76=0,
    watch_installed=False,
):
    """Python reference oracle mirroring Compare-PostRebootEvidence."""
    reboot_verified = False
    if boot_readable and baseline_utc and last_boot_utc:
        try:
            b_dt = datetime.fromisoformat(baseline_utc.replace("Z", "+00:00")).astimezone(timezone.utc)
            l_dt = datetime.fromisoformat(last_boot_utc.replace("Z", "+00:00")).astimezone(timezone.utc)
            reboot_verified = l_dt > b_dt
        except ValueError:
            reboot_verified = False

    indicators = []
    if current_enrollments > baseline_enrollments:
        indicators.append("new-enrollment-guid")
    if ev75 > 0:
        indicators.append("event-75-auto-mdm-enroll-succeeded")
    if enterprise_mgmt_tasks > 0:
        indicators.append("enterprisemgmt-tasks-present")
    if dcsvc_running:
        indicators.append("dcsvc-running")
    if ime_present:
        indicators.append("ime-present")
    if ev76 > 0:
        indicators.append("event-76-auto-mdm-enroll-failed")

    if not boot_readable and ev75 == 0 and ev76 == 0 and current_enrollments == 0:
        verdict = "UNKNOWN"
    elif ev75 > 0 or current_enrollments > baseline_enrollments:
        verdict = "RE-ENROLLED"
    elif ev76 > 0 or enterprise_mgmt_tasks > 0 or dcsvc_running or ime_present:
        verdict = "RE-ENROLLMENT-ATTEMPTED"
    elif not reboot_verified:
        verdict = "PRE-REBOOT-ONLY"
    else:
        verdict = "STABLE-POST-REBOOT"

    return {
        "reboot_verified": reboot_verified,
        "indicators": indicators,
        "watch_installed": watch_installed,
        "verdict": verdict,
    }


def match_rogue_device(*, display_name=None, os_version=None, hwids_present=True, user_agent=None, extra_patterns=()):
    """Python reference oracle mirroring Test-RogueDeviceFingerprint."""
    hits = []
    for pid, kind, pat, src in list(ROGUE_PATTERNS) + list(extra_patterns):
        matched = False
        if kind == "build-no-hwid":
            matched = (not hwids_present) and bool(os_version) and os_version.strip() == pat
        elif kind == "name-regex":
            matched = bool(display_name) and bool(re.search(pat, display_name))
        elif kind == "name-exact":
            matched = bool(display_name) and display_name.strip() == pat
        elif kind == "ua-substring":
            matched = bool(user_agent) and (pat.lower() in user_agent.lower())
        if matched:
            hits.append(pid)
    return {"match_count": len(hits), "matched": hits, "verdict": "PATTERN-MATCH" if hits else "NO-PATTERN-MATCH"}


class S6PostRebootWatchTest(unittest.TestCase):
    """L5-02 (S6-01) model & PoC source verification (PB-0135/PB-0136, G-109/G-110)."""

    @classmethod
    def setUpClass(cls):
        cls.text = POC.read_text(encoding="utf-8")

    def _fn_body(self, fn_name):
        return self.text.split(f"function {fn_name}", 1)[1].split("\nfunction ", 1)[0]

    def test_compare_post_reboot_unknown_when_boot_and_signals_unreadable(self):
        r = compare_post_reboot_evidence(boot_readable=False)
        self.assertEqual(r["verdict"], "UNKNOWN")
        self.assertFalse(r["reboot_verified"])

    def test_compare_post_reboot_re_enrolled_on_event75_or_new_guid(self):
        r1 = compare_post_reboot_evidence(
            boot_readable=True, baseline_utc="2026-12-04T01:00:00Z", last_boot_utc="2026-12-04T02:00:00Z",
            ev75=1,
        )
        self.assertEqual(r1["verdict"], "RE-ENROLLED")
        self.assertIn("event-75-auto-mdm-enroll-succeeded", r1["indicators"])

        r2 = compare_post_reboot_evidence(
            boot_readable=True, baseline_utc="2026-12-04T01:00:00Z", last_boot_utc="2026-12-04T02:00:00Z",
            baseline_enrollments=0, current_enrollments=1,
        )
        self.assertEqual(r2["verdict"], "RE-ENROLLED")
        self.assertIn("new-enrollment-guid", r2["indicators"])

    def test_compare_post_reboot_attempted_on_event76_or_dcsvc_or_ime_or_tasks(self):
        for kwargs in (
            {"ev76": 1},
            {"enterprise_mgmt_tasks": 2},
            {"dcsvc_running": True},
            {"ime_present": True},
        ):
            r = compare_post_reboot_evidence(
                boot_readable=True, baseline_utc="2026-12-04T01:00:00Z", last_boot_utc="2026-12-04T02:00:00Z",
                **kwargs,
            )
            self.assertEqual(r["verdict"], "RE-ENROLLMENT-ATTEMPTED", f"failed for {kwargs}")

    def test_compare_post_reboot_pre_reboot_only_when_no_reboot_after_baseline(self):
        r1 = compare_post_reboot_evidence(
            boot_readable=True, baseline_utc="2026-12-04T02:00:00Z", last_boot_utc="2026-12-04T01:00:00Z",
        )
        self.assertEqual(r1["verdict"], "PRE-REBOOT-ONLY")
        self.assertFalse(r1["reboot_verified"])

        r2 = compare_post_reboot_evidence(boot_readable=True, last_boot_utc="2026-12-04T02:00:00Z")
        self.assertEqual(r2["verdict"], "PRE-REBOOT-ONLY")

    def test_compare_post_reboot_stable_only_after_verified_reboot_with_zero_recurrence(self):
        r = compare_post_reboot_evidence(
            boot_readable=True, baseline_utc="2026-12-04T01:00:00Z", last_boot_utc="2026-12-04T02:00:00Z",
        )
        self.assertEqual(r["verdict"], "STABLE-POST-REBOOT")
        self.assertTrue(r["reboot_verified"])
        self.assertEqual(r["indicators"], [])

    def test_rogue_device_matcher_catches_all_l2_patterns_and_extra_campaign_patterns(self):
        self.assertIn("RFP-01", match_rogue_device(os_version="10.0.19041.928", hwids_present=False)["matched"])
        self.assertIn("RFP-02", match_rogue_device(display_name="GraphSpy-Device")["matched"])
        self.assertIn("RFP-03", match_rogue_device(display_name="Device-1234ABCD")["matched"])
        self.assertIn("RFP-04", match_rogue_device(user_agent="python-requests/2.32.5")["matched"])
        # Caller-supplied campaign pattern (never hardcoded in PoC)
        extra = [("CAMP-01", "name-regex", r"^MH-[0-9A-F]{16}$", "R-0071")]
        self.assertIn("CAMP-01", match_rogue_device(display_name="MH-51FB898341CEA47A", extra_patterns=extra)["matched"])

    def test_rogue_device_matcher_negative_cases_stay_clean(self):
        clean = match_rogue_device(
            display_name="CORP-LAPTOP-042", os_version="10.0.26100.2894", hwids_present=True, user_agent="Mozilla/5.0",
        )
        self.assertEqual(clean["verdict"], "NO-PATTERN-MATCH")
        self.assertEqual(clean["match_count"], 0)
        # 10.0.19041.928 WITH hardware IDs must not trip build-no-hwid rule RFP-01
        with_hwid = match_rogue_device(display_name="OLD-WIN10-BOX", os_version="10.0.19041.928", hwids_present=True)
        self.assertNotIn("RFP-01", with_hwid["matched"])

    def test_poc_s6_registered_implemented_and_read_only(self):
        self.assertRegex(self.text, r"Id = 'S6';[^\n]*Mutating = \$false[^\n]*Implemented = \$true")

    def test_poc_s6_constants_and_patterns_carry_live_l2_src_tags(self):
        for pat in (
            r"\$script:S6WatchTaskName\s*=.*# SRC: R-0072",
            r"\$script:S6WatchTaskPath\s*=.*# SRC: R-0072",
            r"\$script:S6MdmDiagnosticsLog\s*=.*# SRC: R-0072",
            r"\$script:S6MdmEventSuccessId\s*=\s*75\s*# SRC: R-0072",
            r"\$script:S6MdmEventFailureId\s*=\s*76\s*# SRC: R-0072",
            r"Id = 'RFP-01'.*10\.0\.19041\.928.*# SRC: R-0071",
            r"Id = 'RFP-02'.*GraphSpy-Device.*# SRC: R-0071",
            r"Id = 'RFP-04'.*python-requests.*# SRC: R-0071",
        ):
            self.assertRegex(self.text, pat)

    def test_poc_compare_post_reboot_pins_all_five_verdicts_and_conditions(self):
        body = self._fn_body("Compare-PostRebootEvidence")
        self.assertIn("if ($lDt -gt $bDt) { $rebootVerified = $true }", body)
        self.assertIn("elseif ($MdmEnrollSuccessEvents -gt 0 -or $CurrentEnrollmentCount -gt $BaselineEnrollmentCount) {", body)
        self.assertIn("elseif ($MdmEnrollFailureEvents -gt 0 -or $EnterpriseMgmtTaskCount -gt 0 -or $DcsvcRunning -or $ImePresent) {", body)
        self.assertIn("elseif (-not $rebootVerified) {", body)
        for v in ("UNKNOWN", "RE-ENROLLED", "RE-ENROLLMENT-ATTEMPTED", "PRE-REBOOT-ONLY", "STABLE-POST-REBOOT"):
            self.assertIn(f"'{v}'", body)

    def test_poc_rogue_device_matcher_does_not_ship_volatile_or_uncorroborated_names(self):
        block = self.text.split("$script:S6RogueDevicePatterns =", 1)[1].split("function Compare-PostRebootEvidence", 1)[0]
        for excluded in ("iAuthFlow-Device", "MH-[0-9A-F]", "DESKTOP-"):
            self.assertNotIn(excluded, block)
        self.assertIn("R-0071", block)
        fn_body = self._fn_body("Test-RogueDeviceFingerprint")
        self.assertIn("[object[]]$ExtraPatterns = @()", fn_body)

    def test_poc_watch_task_plan_has_single_command_removal_symmetry_and_bounds(self):
        body = self._fn_body("Get-WatchTaskPlan")
        self.assertIn("Unregister-ScheduledTask -TaskName '{0}' -TaskPath '{1}' -Confirm:`$false", body)
        self.assertIn("RequiresWhatIf       = $true", body)
        self.assertIn("RequiresConfirmation = $true", body)
        self.assertIn("Irreversible         = $false", body)
        self.assertIn("BoundedDurationHours = $script:S6WatchMaxHours", body)

    def test_poc_s6_collector_uses_cim_not_wmic_and_never_registers_task(self):
        body = self._fn_body("Get-PostRebootWatchState")
        self.assertIn("Get-CimInstance -ClassName Win32_OperatingSystem", body)
        self.assertNotIn("Win32_BIOS", body)
        self.assertNotIn("Register-ScheduledTask", body)
        self.assertNotIn("Unregister-ScheduledTask", body)

    def test_poc_s6_switch_arm_placed_after_s4_journals_and_states_post_reboot_caveat(self):
        s4_idx = self.text.find("'S4' {")
        s6_idx = self.text.find("'S6' {")
        self.assertGreater(s4_idx, -1)
        self.assertGreater(s6_idx, s4_idx, "'S6' arm must follow 'S4' so legacy 'S5' slices remain bounded")
        s6_body = self.text.split("'S6' {", 1)[1].split("default {", 1)[0]
        self.assertIn("Get-PostRebootWatchState", s6_body)
        self.assertIn("Get-WatchTaskPlan", s6_body)
        self.assertIn("post-reboot-watch-audit", s6_body)
        self.assertIn("PostRebootCaveat", s6_body)
        self.assertNotIn("Register-ScheduledTask", s6_body)

    def test_poc_s6_post_reboot_caveat_warns_reassociation_can_recur(self):
        body = self._fn_body("Compare-PostRebootEvidence")
        self.assertIn("Re-association can occur on the next check-in if any management channel survived", body)


if __name__ == "__main__":
    unittest.main()
