"""L5-02 (S6-01): Post-reboot evidence, rogue-device fingerprints & bounded watch plan.

Exercises the pure S6 decision logic in Python and pins the matching source
invariants in Invoke-AdversarialTenantIR.ps1 (PB-0025 / V-113):
  - Compare-PostRebootEvidence 5-state classification + reboot-timestamp proof
  - Test-RogueDeviceFingerprint L2 pattern matching (R-0071) & non-match honesty
  - Get-WatchTaskPlan opt-in bounded plan + single-command Unregister-ScheduledTask symmetry (R-0072)
  - Read-only safety: S6 never auto-invokes Register-ScheduledTask in Audit mode
"""
import base64
import json
import re
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import journal as jmod  # noqa: E402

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
    baseline_chain_valid=True,
    baseline_enrollments=0,
    current_enrollments=0,
    enterprise_mgmt_tasks=0,
    dcsvc_running=False,
    ime_present=False,
    ev75=0,
    ev76=0,
    new_mdm_certs=0,
    new_policy_providers=0,
    ngc_recreated=False,
    prt_issued_after_reboot=False,
    device_code_success=0,
    device_code_blocked=0,
    watch_installed=False,
):
    """Python reference oracle mirroring Compare-PostRebootEvidence."""
    reboot_verified = False
    if baseline_chain_valid and boot_readable and baseline_utc and last_boot_utc:
        try:
            b_dt = datetime.fromisoformat(baseline_utc.replace("Z", "+00:00")).astimezone(timezone.utc)
            l_dt = datetime.fromisoformat(last_boot_utc.replace("Z", "+00:00")).astimezone(timezone.utc)
            reboot_verified = l_dt > b_dt
        except ValueError:
            reboot_verified = False

    indicators = []
    if not baseline_chain_valid:
        indicators.append("baseline-journal-chain-invalid")
    if current_enrollments > baseline_enrollments:
        indicators.append("new-enrollment-guid")
    if ev75 > 0:
        indicators.append("event-75-auto-mdm-enroll-succeeded")
    if new_mdm_certs > 0:
        indicators.append("mdm-cert-reprovisioned")
    if new_policy_providers > 0:
        indicators.append("policy-provider-reapplied")
    if ngc_recreated:
        indicators.append("ngc-whfb-key-recreated")
    if prt_issued_after_reboot:
        indicators.append("prt-issued-after-reboot")
    if device_code_success > 0:
        indicators.append("device-code-auth-succeeded")
    if enterprise_mgmt_tasks > 0:
        indicators.append("enterprisemgmt-tasks-present")
    if dcsvc_running:
        indicators.append("dcsvc-running")
    if ime_present:
        indicators.append("ime-present")
    if ev76 > 0:
        indicators.append("event-76-auto-mdm-enroll-failed")
    if device_code_blocked > 0:
        indicators.append("device-code-auth-blocked")

    re_enrolled = (
        ev75 > 0
        or current_enrollments > baseline_enrollments
        or new_mdm_certs > 0
        or new_policy_providers > 0
        or ngc_recreated
        or prt_issued_after_reboot
        or device_code_success > 0
    )
    attempted = (
        ev76 > 0
        or enterprise_mgmt_tasks > 0
        or dcsvc_running
        or ime_present
        or device_code_blocked > 0
    )

    if not baseline_chain_valid:
        verdict = "BASELINE-CHAIN-INVALID"
    elif not boot_readable and not re_enrolled and not attempted and current_enrollments == 0:
        verdict = "UNKNOWN"
    elif re_enrolled:
        verdict = "RE-ENROLLED"
    elif attempted:
        verdict = "RE-ENROLLMENT-ATTEMPTED"
    elif not reboot_verified:
        verdict = "PRE-REBOOT-ONLY"
    else:
        verdict = "STABLE-POST-REBOOT"

    return {
        "baseline_chain_valid": baseline_chain_valid,
        "reboot_verified": reboot_verified,
        "indicators": indicators,
        "watch_installed": watch_installed,
        "verdict": verdict,
    }


def check_watch_task_symmetry(plan: dict) -> dict:
    """Python reference oracle mirroring Test-WatchTaskSymmetry."""
    failures = []
    name = str(plan.get("TaskName") or "")
    path = str(plan.get("TaskPath") or "")
    hours = int(plan.get("BoundedDurationHours") or 0)
    if not name.strip():
        failures.append("missing-task-name")
    if not path.strip():
        failures.append("missing-task-path")
    if hours < 1 or hours > 168:
        failures.append("unbounded-duration")
    if not bool(plan.get("RequiresWhatIf")):
        failures.append("missing-whatif-gate")
    if not bool(plan.get("RequiresConfirmation")):
        failures.append("missing-confirmation-gate")
    if bool(plan.get("Irreversible")):
        failures.append("marked-irreversible")
    inst = str(plan.get("InstallCommand") or "")
    rem = str(plan.get("RemoveCommand") or "")
    if "Register-ScheduledTask" not in inst or name not in inst or path not in inst:
        failures.append("install-command-target-mismatch")
    if (
        not rem.startswith("Unregister-ScheduledTask")
        or ";" in rem
        or name not in rem
        or path not in rem
        or "-Confirm:$false" not in rem
    ):
        failures.append("remove-command-symmetry-mismatch")
    return {"symmetric": len(failures) == 0, "failures": failures}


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
        self.assertIn("if (-not $BaselineChainValid) {", body)
        self.assertIn("elseif ($reEnrolled) {", body)
        self.assertIn("elseif ($attempted) {", body)
        self.assertIn("elseif (-not $rebootVerified) {", body)
        for v in (
            "BASELINE-CHAIN-INVALID",
            "UNKNOWN",
            "RE-ENROLLED",
            "RE-ENROLLMENT-ATTEMPTED",
            "PRE-REBOOT-ONLY",
            "STABLE-POST-REBOOT",
        ):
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


class S6ExitFixtureHarnessTest(unittest.TestCase):
    """L5-03 (S6-02 / §8 S6 EXIT): disposable fixture tests for watch symmetry,
    hash-chained S7 baseline-vs-post-reboot diff, and all S6 recurrence channels
    (PB-0137 / PB-0138, G-111 / G-112).
    """

    @classmethod
    def setUpClass(cls):
        cls.text = POC.read_text(encoding="utf-8")

    def _fn_body(self, fn_name):
        return self.text.split(f"function {fn_name}", 1)[1].split("\nfunction ", 1)[0]

    def _canonical_plan(self):
        return {
            "TaskName": "AntiTenant-PostReboot-Watch",
            "TaskPath": r"\AntiTenantIR\\",
            "BoundedDurationHours": 72,
            "RequiresWhatIf": True,
            "RequiresConfirmation": True,
            "Irreversible": False,
            "InstallCommand": (
                r"New-ScheduledTaskAction -Execute 'powershell.exe' ; "
                r"New-ScheduledTaskTrigger -AtStartup ; "
                r"Register-ScheduledTask -TaskName 'AntiTenant-PostReboot-Watch' -TaskPath '\AntiTenantIR\\'"
            ),
            "RemoveCommand": (
                r"Unregister-ScheduledTask -TaskName 'AntiTenant-PostReboot-Watch' "
                r"-TaskPath '\AntiTenantIR\\' -Confirm:$false"
            ),
        }

    def test_disposable_watch_task_install_remove_is_byte_identical(self):
        """§8 S6 EXIT: install watch task on disposable store, reverse -> byte-identical."""
        plan = self._canonical_plan()
        self.assertTrue(check_watch_task_symmetry(plan)["symmetric"])

        store = jmod.Fixture({"existing_unrelated_task": "kept-intact"})
        before_digest = store.digest()
        task_key = plan["TaskPath"] + plan["TaskName"]

        with tempfile.TemporaryDirectory() as tmp:
            j = jmod.Journal.create(Path(tmp), mode="Remediate", tenant_id="00000000-0000-0000-0000-000000000001")
            mut = jmod.Mutation(target=task_key, action="create", new_value=plan["InstallCommand"])
            jmod.apply_mutations(store, j, "S6", [mut])
            self.assertIn(task_key, store.values)
            self.assertNotEqual(store.digest(), before_digest)

            ok, reason, entries = jmod.Journal.verify(j.path)
            self.assertTrue(ok, reason)
            self.assertEqual(entries, 2)

            undone, refused = jmod.reverse_journal(store, j)
            self.assertEqual(undone, [task_key])
            self.assertEqual(refused, [])
            self.assertEqual(store.digest(), before_digest)
            self.assertNotIn(task_key, store.values)

    def test_disposable_watch_task_whatif_plan_mutates_nothing(self):
        """§8 S6 + G-006: -WhatIf enumerates watch mutation with zero state change."""
        plan = self._canonical_plan()
        store = jmod.Fixture({"baseline_key": "untouched"})
        before = store.digest()
        mut = jmod.Mutation(target=plan["TaskPath"] + plan["TaskName"], action="create", new_value=plan["InstallCommand"])
        preview = jmod.plan_readonly(store, [mut])
        self.assertEqual(store.digest(), before)
        self.assertEqual(len(preview["reversible"]), 1)
        self.assertEqual(len(preview["irreversible"]), 0)

    def test_watch_symmetry_verifier_rejects_broken_or_unbounded_plans(self):
        good = self._canonical_plan()
        self.assertTrue(check_watch_task_symmetry(good)["symmetric"])

        for field, bad_val, expected_fail in (
            ("BoundedDurationHours", 0, "unbounded-duration"),
            ("BoundedDurationHours", 500, "unbounded-duration"),
            ("RequiresWhatIf", False, "missing-whatif-gate"),
            ("RequiresConfirmation", False, "missing-confirmation-gate"),
            ("Irreversible", True, "marked-irreversible"),
            ("RemoveCommand", "Unregister-ScheduledTask -TaskName 'Wrong' -TaskPath '\\Other\\' -Confirm:$false", "remove-command-symmetry-mismatch"),
            ("RemoveCommand", good["RemoveCommand"] + " ; Write-Output extra", "remove-command-symmetry-mismatch"),
        ):
            mutated = dict(good)
            mutated[field] = bad_val
            res = check_watch_task_symmetry(mutated)
            self.assertFalse(res["symmetric"], f"should fail for {field}={bad_val}")
            self.assertIn(expected_fail, res["failures"])

    def test_disposable_hash_chained_baseline_journal_proves_stable_post_reboot(self):
        """§8 S6 EXIT: valid S7 baseline journal + later LastBootUpTime -> STABLE-POST-REBOOT."""
        with tempfile.TemporaryDirectory() as tmp:
            j = jmod.Journal.create(Path(tmp), mode="Audit")
            rec = j.add(
                "S6",
                jmod.Mutation(target=r"\AntiTenantIR\AntiTenant-PostReboot-Watch", action="overwrite",
                              prior="verdict=PRE-REBOOT-ONLY;reboot=False;enrollments=0;ev75=0;ev76=0;watch=False",
                              new_value="post-reboot-watch-audit"),
                note="baseline capture",
            )
            chain_ok, reason, _ = jmod.Journal.verify(j.path)
            self.assertTrue(chain_ok, reason)

            res = compare_post_reboot_evidence(
                boot_readable=True,
                baseline_utc=rec["utc"],
                last_boot_utc="2099-01-01T00:00:00Z",
                baseline_chain_valid=chain_ok,
                baseline_enrollments=0,
                current_enrollments=0,
            )
            self.assertEqual(res["verdict"], "STABLE-POST-REBOOT")
            self.assertTrue(res["reboot_verified"])

    def test_disposable_tampered_baseline_journal_fails_closed(self):
        """§2.4 + §8 S6/S7: any 1-byte tamper in prior baseline journal -> BASELINE-CHAIN-INVALID."""
        with tempfile.TemporaryDirectory() as tmp:
            j = jmod.Journal.create(Path(tmp), mode="Audit")
            rec = j.add(
                "S6",
                jmod.Mutation(target=r"\AntiTenantIR\AntiTenant-PostReboot-Watch", action="overwrite",
                              prior="verdict=PRE-REBOOT-ONLY;enrollments=0",
                              new_value="post-reboot-watch-audit"),
            )
            raw = j.path.read_text(encoding="utf-8")
            j.path.write_text(raw.replace("enrollments=0", "enrollments=9", 1), encoding="utf-8")

            chain_ok, _, _ = jmod.Journal.verify(j.path)
            self.assertFalse(chain_ok)

            res = compare_post_reboot_evidence(
                boot_readable=True,
                baseline_utc=rec["utc"],
                last_boot_utc="2099-01-01T00:00:00Z",
                baseline_chain_valid=chain_ok,
            )
            self.assertEqual(res["verdict"], "BASELINE-CHAIN-INVALID")
            self.assertFalse(res["reboot_verified"])
            self.assertIn("baseline-journal-chain-invalid", res["indicators"])

    def test_all_s6_reenrollment_recurrence_channels_classify_reenrolled(self):
        """§8 S6 EXIT: cert, policy, NGC/WHfB, PRT, device-code success all classify RE-ENROLLED."""
        cases = [
            ({"new_mdm_certs": 1}, "mdm-cert-reprovisioned"),
            ({"new_policy_providers": 2}, "policy-provider-reapplied"),
            ({"ngc_recreated": True}, "ngc-whfb-key-recreated"),
            ({"prt_issued_after_reboot": True}, "prt-issued-after-reboot"),
            ({"device_code_success": 1}, "device-code-auth-succeeded"),
        ]
        for kwargs, indicator in cases:
            res = compare_post_reboot_evidence(
                boot_readable=True,
                baseline_utc="2026-12-04T01:00:00Z",
                last_boot_utc="2026-12-04T02:00:00Z",
                **kwargs,
            )
            self.assertEqual(res["verdict"], "RE-ENROLLED", f"failed for {kwargs}")
            self.assertIn(indicator, res["indicators"])

    def test_blocked_device_code_event_classifies_attempted_not_reenrolled(self):
        res = compare_post_reboot_evidence(
            boot_readable=True,
            baseline_utc="2026-12-04T01:00:00Z",
            last_boot_utc="2026-12-04T02:00:00Z",
            device_code_blocked=3,
        )
        self.assertEqual(res["verdict"], "RE-ENROLLMENT-ATTEMPTED")
        self.assertIn("device-code-auth-blocked", res["indicators"])

    def test_s6_baseline_journal_redacts_synthetic_jwt_and_prt_material(self):
        """G-005 / §17.2: synthetic secret tokens never land raw in disposable S6 journal."""
        hdr = base64.urlsafe_b64encode(b'{"alg":"RS256"}').decode("ascii").rstrip("=")
        pay = base64.urlsafe_b64encode(b'{"tid":"hostile-tenant"}').decode("ascii").rstrip("=")
        fake_jwt = ".".join((hdr, pay, "FAKESIGNATUREBYTES123456"))
        with tempfile.TemporaryDirectory() as tmp:
            j = jmod.Journal.create(Path(tmp), mode="Audit")
            j.add(
                "S6",
                jmod.Mutation(target="prt-cache-check", action="overwrite", prior=fake_jwt, new_value=None, secret=True),
                note="redaction-check",
            )
            raw_on_disk = j.path.read_text(encoding="utf-8")
            self.assertNotIn(fake_jwt, raw_on_disk)
            self.assertIn(jmod.sha256_text(fake_jwt), raw_on_disk)

    def test_poc_compare_post_reboot_covers_all_s6_channels_and_fail_closed_chain(self):
        body = self._fn_body("Compare-PostRebootEvidence")
        for token in (
            "[bool]$BaselineChainValid = $true",
            "[int]$NewMdmCertCount = 0",
            "[int]$NewPolicyProviderCount = 0",
            "[bool]$NgcKeyRecreated = $false",
            "[bool]$PrtIssuedAfterReboot = $false",
            "[int]$DeviceCodeSuccessEvents = 0",
            "[int]$DeviceCodeBlockedEvents = 0",
            "if (-not $BaselineChainValid) { $indicators += 'baseline-journal-chain-invalid' }",
            "if (-not $BaselineChainValid) {\n        $verdict = 'BASELINE-CHAIN-INVALID'",
        ):
            self.assertIn(token, body)

    def test_poc_test_watch_task_symmetry_pins_all_guards(self):
        body = self._fn_body("Test-WatchTaskSymmetry")
        for token in (
            "if ([int]$Plan.BoundedDurationHours -lt 1 -or [int]$Plan.BoundedDurationHours -gt 168)",
            "if (-not [bool]$Plan.RequiresWhatIf)",
            "if (-not [bool]$Plan.RequiresConfirmation)",
            "if ([bool]$Plan.Irreversible)",
            "if (-not $rem.StartsWith('Unregister-ScheduledTask') -or $rem.Contains(';')",
            "-Confirm:$false",
            "Symmetric = (@($failures).Count -eq 0)",
        ):
            self.assertIn(token, body)

    def test_poc_get_s6_baseline_from_journal_verifies_chain_and_fails_closed(self):
        body = self._fn_body("Get-S6BaselineFromJournal")
        self.assertIn("$chain = Test-JournalChain -Path $Path", body)
        self.assertIn("if (-not $chain.Valid) {", body)
        self.assertIn("$chainValid = $false", body)
        self.assertIn("post-reboot-watch-audit", body)
        self.assertIn("enrollments=(\\d+)", body)

    def test_poc_s6_switch_arm_wires_baseline_loader_symmetry_and_refusal(self):
        s6_body = self.text.split("'S6' {", 1)[1].split("default {", 1)[0]
        for token in (
            "Get-S6BaselineFromJournal -Path $priorJournalPath",
            "Test-WatchTaskSymmetry -Plan $watchPlan",
            "-BaselineChainValid $baseline.ChainValid",
            "watch-symmetry={1};baseline-chain={2}",
            "if ($s6.Verdict -eq 'BASELINE-CHAIN-INVALID')",
            "Write-Status -Status 'REFUSED' -PhaseId 'S6'",
        ):
            self.assertIn(token, s6_body)

    def test_poc_s6_functions_preserve_single_return_shape_for_v103(self):
        for fn in ("Compare-PostRebootEvidence", "Test-RogueDeviceFingerprint", "Get-WatchTaskPlan", "Test-WatchTaskSymmetry", "Get-S6BaselineFromJournal"):
            body = self._fn_body(fn)
            self.assertEqual(body.count("return [pscustomobject]@{"), 1, f"{fn} should have one canonical return shape")

    def test_poc_s6_keeps_zero_register_scheduled_task_invocations_and_zero_bios_reads(self):
        s6_section = self.text.split("# --- S6 post-reboot evidence", 1)[1].split("# --- gates ---", 1)[0]
        self.assertNotIn("Win32_BIOS", s6_section)
        self.assertNotIn("wmic", s6_section.lower())
        # Register-ScheduledTask may appear ONLY as a data string inside Get-WatchTaskPlan / Test-WatchTaskSymmetry
        for fn in ("Compare-PostRebootEvidence", "Test-RogueDeviceFingerprint", "Get-S6BaselineFromJournal", "Get-PostRebootWatchState"):
            self.assertNotIn("Register-ScheduledTask", self._fn_body(fn))


if __name__ == "__main__":
    unittest.main()
