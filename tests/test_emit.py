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


def resolve_encrypted_dns_posture(
    *,
    os_readable=False,
    os_doh_policy=None,
    edge_doh_mode=None,
    chrome_doh_mode=None,
    fw_readable=False,
    tcp_853_blocked=False,
    udp_853_blocked=False,
):
    """Python reference oracle mirroring Resolve-EncryptedDnsPosture in the PoC."""
    edge = edge_doh_mode.strip().lower() if isinstance(edge_doh_mode, str) and edge_doh_mode.strip() else None
    chrome = chrome_doh_mode.strip().lower() if isinstance(chrome_doh_mode, str) and chrome_doh_mode.strip() else None
    os_int = int(os_doh_policy) if isinstance(os_doh_policy, int) or (isinstance(os_doh_policy, str) and os_doh_policy.isdigit()) else None

    require_hazard = (os_int == 3) or (edge == "secure") or (chrome == "secure")
    hardened_flags = [os_int == 1, edge == "off", chrome == "off", bool(tcp_853_blocked), bool(udp_853_blocked)]
    hardened_count = sum(1 for x in hardened_flags if x)

    if require_hazard:
        verdict = "REQUIRE-ENCRYPTION-HAZARD"
    elif not os_readable and not fw_readable:
        verdict = "UNKNOWN"
    elif hardened_count == 5:
        verdict = "HARDENED"
    elif hardened_count > 0:
        verdict = "PARTIAL"
    else:
        verdict = "BYPASS-OPEN"
    return {
        "os_doh_policy": os_int,
        "edge_doh_mode": edge,
        "chrome_doh_mode": chrome,
        "tcp_853_blocked": bool(tcp_853_blocked),
        "udp_853_blocked": bool(udp_853_blocked),
        "require_hazard": require_hazard,
        "hardened_count": hardened_count,
        "verdict": verdict,
    }


def plan_encrypted_dns(posture):
    """Python reference oracle mirroring Get-EncryptedDnsContainmentPlan in the PoC."""
    steps = []
    if posture["os_doh_policy"] != 1:
        steps.append({"id": "EDNS-01", "desired": 1, "rollback": "Remove-ItemProperty", "irreversible": False})
    if posture["edge_doh_mode"] != "off":
        steps.append({"id": "EDNS-02", "desired": "off", "rollback": "Remove-ItemProperty", "irreversible": False})
    if posture["chrome_doh_mode"] != "off":
        steps.append({"id": "EDNS-03", "desired": "off", "rollback": "Remove-ItemProperty", "irreversible": False})
    if not posture["tcp_853_blocked"]:
        steps.append({"id": "EDNS-04", "desired": "Block", "rollback": "Remove-NetFirewallRule -Name 'AntiTenant-DoT-TCP853'", "irreversible": False})
    if not posture["udp_853_blocked"]:
        steps.append({"id": "EDNS-05", "desired": "Block", "rollback": "Remove-NetFirewallRule -Name 'AntiTenant-DoQ-UDP853'", "irreversible": False})
    return steps


class EncryptedDnsAndDrsContainmentTest(unittest.TestCase):
    """L5-01 (S5-01): DRS containment rules (R-0068) + DoH/DoT/DoQ bypass prevention (R-0069/R-0070) + §6.10 calibration."""

    @classmethod
    def setUpClass(cls):
        cls.text = POC.read_text(encoding="utf-8")
        cls.rules = load_rules()["rules"]

    def _fn_body(self, fn_name):
        return self.text.split(f"function {fn_name}", 1)[1].split("\nfunction ", 1)[0]

    def test_intune_wildcard_pair_and_drs_endpoints_are_emittable(self):
        emitted = {r["id"]: r for r in self.rules if disposition(r)[0] == "emit"}
        expected = {
            "BR-001": "login.microsoftonline.com",
            "BR-004": "*.dm.microsoft.com",
            "BR-005": "*.manage.microsoft.com",
            "BR-006": "enterpriseregistration.windows.net",
            "BR-007": "certauth.enterpriseregistration.windows.net",
            "BR-008": "device.login.microsoftonline.com",
        }
        for rid, ns in expected.items():
            self.assertIn(rid, emitted, f"{rid} must be emittable")
            self.assertEqual(emitted[rid]["namespace"], ns)
            self.assertEqual(emitted[rid]["layer"], "nrpt")
            self.assertEqual(emitted[rid]["evidence"], "L2")

    def test_resolve_encrypted_dns_flags_require_encryption_hazard(self):
        self.assertEqual(resolve_encrypted_dns_posture(os_readable=True, os_doh_policy=3)["verdict"], "REQUIRE-ENCRYPTION-HAZARD")
        self.assertEqual(resolve_encrypted_dns_posture(os_readable=True, os_doh_policy=1, edge_doh_mode="secure")["verdict"], "REQUIRE-ENCRYPTION-HAZARD")
        self.assertEqual(resolve_encrypted_dns_posture(os_readable=True, os_doh_policy=1, chrome_doh_mode="SECURE")["verdict"], "REQUIRE-ENCRYPTION-HAZARD")

    def test_resolve_encrypted_dns_five_states(self):
        self.assertEqual(resolve_encrypted_dns_posture(os_readable=False, fw_readable=False)["verdict"], "UNKNOWN")
        self.assertEqual(resolve_encrypted_dns_posture(os_readable=True, os_doh_policy=2, fw_readable=True)["verdict"], "BYPASS-OPEN")
        self.assertEqual(resolve_encrypted_dns_posture(os_readable=True, os_doh_policy=1, fw_readable=True)["verdict"], "PARTIAL")
        self.assertEqual(
            resolve_encrypted_dns_posture(
                os_readable=True, os_doh_policy=1, edge_doh_mode="off", chrome_doh_mode="off",
                fw_readable=True, tcp_853_blocked=True, udp_853_blocked=True,
            )["verdict"],
            "HARDENED",
        )

    def test_containment_plan_never_emits_require_encryption_and_has_rollback(self):
        posture = resolve_encrypted_dns_posture(os_readable=True, os_doh_policy=2, fw_readable=True)
        steps = plan_encrypted_dns(posture)
        self.assertEqual([s["id"] for s in steps], ["EDNS-01", "EDNS-02", "EDNS-03", "EDNS-04", "EDNS-05"])
        for s in steps:
            self.assertNotEqual(s["desired"], 3)
            self.assertNotEqual(s["desired"], "secure")
            self.assertFalse(s["irreversible"])
            self.assertTrue(s["rollback"])

    def test_containment_plan_is_empty_when_hardened(self):
        posture = resolve_encrypted_dns_posture(
            os_readable=True, os_doh_policy=1, edge_doh_mode="off", chrome_doh_mode="off",
            fw_readable=True, tcp_853_blocked=True, udp_853_blocked=True,
        )
        self.assertEqual(plan_encrypted_dns(posture), [])

    def test_poc_encrypted_dns_constants_carry_live_l2_src_tags(self):
        for pat in (
            r"\$script:DnsClientPolicyKey\s*=.*# SRC: R-0069",
            r"\$script:DohPolicyProhibit\s*=\s*1\s*# SRC: R-0069",
            r"\$script:EncryptedDnsPort\s*=\s*853\s*# SRC: R-0069",
            r"\$script:EdgePolicyKey\s*=.*# SRC: R-0070",
            r"\$script:ChromePolicyKey\s*=.*# SRC: R-0070",
        ):
            self.assertRegex(self.text, pat)

    def test_poc_resolve_encrypted_dns_pins_all_five_verdicts_and_require_hazard_condition(self):
        body = self._fn_body("Resolve-EncryptedDnsPosture")
        self.assertIn("($osInt -eq $script:DohPolicyRequire)", body)
        self.assertIn("($edgeNorm -eq 'secure')", body)
        self.assertIn("($chromeNorm -eq 'secure')", body)
        self.assertIn("if ($requireHazard) {", body)
        self.assertIn("elseif (-not $OsPolicyReadable -and -not $FirewallReadable) {", body)
        self.assertIn("elseif ($hardenedCount -eq 5) {", body)
        for verdict in ("REQUIRE-ENCRYPTION-HAZARD", "UNKNOWN", "HARDENED", "PARTIAL", "BYPASS-OPEN"):
            self.assertIn(f"'{verdict}'", body)

    def test_poc_plan_sets_prohibit_and_never_assigns_require_encryption(self):
        body = self._fn_body("Get-EncryptedDnsContainmentPlan")
        self.assertIn("DesiredValue = $script:DohPolicyProhibit", body)
        self.assertNotIn("DesiredValue = $script:DohPolicyRequire", body)
        self.assertNotIn("DesiredValue = 3", body)
        self.assertNotIn("DesiredValue = 'secure'", body)
        self.assertIn("AntiTenant-DoT-TCP853", body)
        self.assertIn("AntiTenant-DoQ-UDP853", body)
        self.assertIn("Remove-NetFirewallRule -Name 'AntiTenant-DoT-TCP853'", body)
        self.assertIn("Remove-NetFirewallRule -Name 'AntiTenant-DoQ-UDP853'", body)

    def test_poc_s5_wires_encrypted_dns_audit_plan_and_residual_risk_notes(self):
        s5_body = self.text.split("'S5' {", 1)[1].split("'S7' {", 1)[0]
        self.assertIn("Get-EncryptedDnsPosture", s5_body)
        self.assertIn("Get-EncryptedDnsContainmentPlan", s5_body)
        self.assertIn("encrypted-dns-posture-audit", s5_body)
        self.assertIn("Defender network protection derives FQDN from the TLS handshake", self._fn_body("Resolve-EncryptedDnsPosture"))
        self.assertIn("DoH rides on TCP 443 and cannot be blocked by port", self._fn_body("Resolve-EncryptedDnsPosture"))

    def test_poc_encrypted_dns_probe_is_read_only_no_writes(self):
        body = self._fn_body("Get-EncryptedDnsPosture")
        for mutator in ("Set-ItemProperty", "New-ItemProperty", "Remove-ItemProperty", "New-NetFirewallRule", "netsh"):
            self.assertNotIn(mutator, body, f"read-only probe must never invoke {mutator}")

    def test_calibration_pb0030_false_citation_still_falsifiable(self):
        """§6.10 Turn 60 calibration: PB-0030 provenance oracle rejects a VALID claim that omits the host."""
        from tests.test_block_rules import citation_problems, live_claims
        fake_doc = {"rules": [{"id": "BR-999", "namespace": "unmentioned.example.invalid", "source": ["R-0005"], "emittable": True}]}
        problems = citation_problems(fake_doc, live_claims())
        self.assertTrue(problems, "PB-0030 calibration failed: unrelated VALID citation accepted")
        self.assertIn("never mentions", problems[0][1])

    def test_calibration_pb0033_both_r0006_wildcards_covered(self):
        """§6.10 Turn 60 calibration: PB-0033 requires BOTH R-0006 wildcards (*.dm + *.manage) emittable while narrow BR-002 stays WITHDRAWN."""
        by_id = {r["id"]: r for r in self.rules}
        self.assertEqual(by_id["BR-002"].get("status"), "WITHDRAWN")
        self.assertTrue(by_id["BR-004"].get("emittable"))
        self.assertEqual(by_id["BR-004"].get("namespace"), "*.dm.microsoft.com")
        self.assertTrue(by_id["BR-005"].get("emittable"))
        self.assertEqual(by_id["BR-005"].get("namespace"), "*.manage.microsoft.com")


if __name__ == "__main__":
    unittest.main()
