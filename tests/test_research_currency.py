"""Executable guards for R-Cycle research currency, supersession, and S5 denylist provenance.

Contract references:
  - §4.3 (two independent sources for L2, quotes <= 25 words)
  - §4.4 (no expired claim backing a # SRC: constant)
  - §7.3 / §7.4 (research expiry rotation, watchlist currency, R-0004 supersession)
  - §8 S5 (emittable block rules must cite VALID, unexpired, L2+ research claims;
           AADSTS530036 documented accurately as cloud-side CA protocol-tracking signal)
"""

import datetime as dt
import json
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parent.parent
RESEARCH_PATH = REPO / "agent" / "RESEARCH.jsonl"
BLOCK_RULES_PATH = REPO / "data" / "block-rules.json"
COMPANION_DOC = REPO / "docs" / "COMPANION-ACTIONS.md"
POC_PATH = REPO / "Invoke-AdversarialTenantIR.ps1"

CONFIDENCE_RANK = {"L0": 0, "L1": 1, "L2": 2, "L3": 3, "L4": 4}


def load_research(path: Path = RESEARCH_PATH) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def emittable_rule_currency_problems(
    rules_doc: dict,
    claims: list[dict],
    today: dt.date | None = None,
) -> list[str]:
    """Return problems for any emittable S5 block rule citing missing/expired/non-VALID/<L2 research."""
    today = today or dt.date.today()
    by_id = {c["id"]: c for c in claims}
    problems: list[str] = []
    for rule in rules_doc.get("rules", []):
        if not rule.get("emittable"):
            continue
        rid = rule.get("id", "?")
        sources = rule.get("source") or []
        if not sources:
            problems.append(f"{rid}: emittable rule cites no research IDs")
            continue
        for src_id in sources:
            claim = by_id.get(src_id)
            if claim is None:
                problems.append(f"{rid}: cites unknown claim {src_id}")
                continue
            if claim.get("status") != "VALID":
                problems.append(f"{rid}: cites non-VALID claim {src_id} (status={claim.get('status')})")
                continue
            conf = claim.get("confidence", "L0")
            if CONFIDENCE_RANK.get(conf, 0) < 2:
                problems.append(f"{rid}: cites sub-L2 claim {src_id} (confidence={conf})")
            try:
                exp = dt.date.fromisoformat(str(claim.get("expires_on")))
            except (TypeError, ValueError):
                problems.append(f"{rid}: claim {src_id} has unparseable expires_on={claim.get('expires_on')!r}")
                continue
            if exp <= today:
                problems.append(f"{rid}: cites expired claim {src_id} (expires_on={exp})")
    return problems


def unresolved_expired_claims(claims: list[dict], today: dt.date | None = None) -> list[str]:
    """Return IDs of EXPIRED claims lacking a VALID, unexpired superseding claim."""
    today = today or dt.date.today()
    superseded_by_valid: set[str] = set()
    for c in claims:
        if c.get("status") != "VALID":
            continue
        sup = c.get("supersedes")
        if not sup:
            continue
        try:
            exp = dt.date.fromisoformat(str(c.get("expires_on")))
        except (TypeError, ValueError):
            continue
        if exp > today:
            superseded_by_valid.add(sup)
    return [
        c["id"]
        for c in claims
        if c.get("status") == "EXPIRED" and c["id"] not in superseded_by_valid
    ]


def expiring_within(claims: list[dict], today: dt.date, days: int = 30) -> list[str]:
    """Return VALID claim IDs expiring within (0, days] from today, sorted by expiry date."""
    horizon = today + dt.timedelta(days=days)
    hits: list[tuple[dt.date, str]] = []
    for c in claims:
        if c.get("status") != "VALID":
            continue
        exp = dt.date.fromisoformat(str(c["expires_on"]))
        if today < exp <= horizon:
            hits.append((exp, c["id"]))
    hits.sort()
    return [cid for _, cid in hits]


def unrotated_expiring_claims(claims: list[dict], today: dt.date, days: int = 14) -> list[str]:
    """Return VALID claims expiring within (0, days] lacking a VALID L2+ superseding claim beyond horizon."""
    horizon = today + dt.timedelta(days=days)
    supersedes_map = {
        c["id"]: c.get("supersedes")
        for c in claims
        if c.get("status") == "VALID" and c.get("supersedes")
    }
    rotated: set[str] = set()
    for c in claims:
        if c.get("status") != "VALID":
            continue
        sup = c.get("supersedes")
        if not sup:
            continue
        if CONFIDENCE_RANK.get(c.get("confidence", "L0"), 0) < 2:
            continue
        try:
            exp = dt.date.fromisoformat(str(c.get("expires_on")))
        except (TypeError, ValueError):
            continue
        if exp > horizon:
            cur = sup
            seen: set[str] = set()
            while cur and cur not in seen:
                seen.add(cur)
                rotated.add(cur)
                cur = supersedes_map.get(cur)
    return [cid for cid in expiring_within(claims, today, days=days) if cid not in rotated]


class ResearchCurrencyAndSupersessionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.claims = load_research()
        cls.by_id = {c["id"]: c for c in cls.claims}
        cls.rules_doc = json.loads(BLOCK_RULES_PATH.read_text(encoding="utf-8"))
        cls.poc_src = POC_PATH.read_text(encoding="utf-8")
        cls.companion = COMPANION_DOC.read_text(encoding="utf-8")
        cls.today = dt.date.today()

    def test_every_emittable_s5_block_rule_cites_valid_unexpired_l2_research(self):
        problems = emittable_rule_currency_problems(self.rules_doc, self.claims, self.today)
        self.assertEqual(problems, [], f"stale or sub-L2 S5 rule provenance: {problems}")

    def test_synthetic_expired_or_l1_s5_rule_source_is_rejected(self):
        fake_rules = {"rules": [{"id": "BR-999", "emittable": True, "source": ["R-9001", "R-9002"]}]}
        fake_claims = [
            {"id": "R-9001", "status": "VALID", "confidence": "L2", "expires_on": "2020-01-01"},
            {"id": "R-9002", "status": "VALID", "confidence": "L1", "expires_on": "2099-01-01"},
        ]
        probs = emittable_rule_currency_problems(fake_rules, fake_claims, dt.date(2026, 12, 4))
        self.assertEqual(len(probs), 2)
        self.assertTrue(any("expired claim R-9001" in p for p in probs))
        self.assertTrue(any("sub-L2 claim R-9002" in p for p in probs))

    def test_every_expired_claim_is_superseded_and_backs_no_poc_constant(self):
        unresolved = unresolved_expired_claims(self.claims, self.today)
        self.assertEqual(unresolved, [], f"EXPIRED claims without VALID superseding claim: {unresolved}")

        poc_refs = set(re.findall(r"# SRC:\s*(R-\d{4})", self.poc_src))
        expired_ids = {c["id"] for c in self.claims if c.get("status") == "EXPIRED"}
        self.assertEqual(
            sorted(poc_refs & expired_ids),
            [],
            "an EXPIRED claim still backs a # SRC: constant in the PoC",
        )

    def test_r0004_retained_as_expired_and_superseded_by_l2_r0066(self):
        self.assertEqual(self.by_id["R-0004"]["status"], "EXPIRED")
        r66 = self.by_id["R-0066"]
        self.assertEqual(r66["status"], "VALID")
        self.assertEqual(r66["confidence"], "L2")
        self.assertEqual(r66.get("supersedes"), "R-0004")
        self.assertIn("isMdmEnrollmentDuringRegistrationDisabled", r66["claim"])
        self.assertIn("mobileDeviceManagementPolicy", r66["claim"])

    def test_r0067_promotes_aadsts530036_to_l2_as_cloud_protocol_tracking_signal(self):
        r67 = self.by_id["R-0067"]
        self.assertEqual(r67["status"], "VALID")
        self.assertEqual(r67["confidence"], "L2")
        self.assertIn("AADSTS530036", r67["claim"])
        self.assertIn("protocol tracking", r67["claim"].lower())
        self.assertIn("01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9", r67["claim"])
        self.assertIn("cloud-side", r67["claim"].lower())

    def test_r0068_re_verifies_s5_denylist_and_drs_endpoints(self):
        r68 = self.by_id["R-0068"]
        self.assertEqual(r68["status"], "VALID")
        self.assertEqual(r68["confidence"], "L2")
        for token in (
            "login.microsoftonline.com",
            "*.dm.microsoft.com",
            "*.manage.microsoft.com",
            "enterpriseregistration.windows.net",
            "device.login.microsoftonline.com",
        ):
            self.assertIn(token, r68["claim"], f"R-0068 missing expected endpoint {token}")

    def test_l4_rcycle_claims_satisfy_l2_two_sources_and_25_word_quote_cap(self):
        for cid in ("R-0066", "R-0067", "R-0068"):
            c = self.by_id[cid]
            urls = {s["url"] for s in c["sources"] if s.get("url", "").startswith("https://")}
            self.assertGreaterEqual(len(urls), 2, f"{cid} L2 claim needs >=2 distinct https URLs")
            for s in c["sources"]:
                wc = len(s["quote"].split())
                self.assertLessEqual(wc, 25, f"{cid} quote exceeds 25 words ({wc})")
            self.assertGreater(dt.date.fromisoformat(c["expires_on"]), self.today)

    def test_companion_actions_documents_aadsts530036_as_cloud_only_not_local_dns(self):
        flat = " ".join(self.companion.split())
        self.assertIn("AADSTS530036", flat)
        self.assertIn("protocol tracking", flat.lower())
        self.assertIn("Original transfer method", flat)
        self.assertIn("local DNS/NRPT containment never", flat)
        self.assertIn("R-0068", flat)
        self.assertIn("enterpriseregistration.windows.net", flat)

    def test_expiring_within_helper_identifies_upcoming_30_day_rotations(self):
        # Evaluated deterministically at 2026-12-04: R-0007 and R-0037 expire 2026-12-18 (14d).
        upcoming = expiring_within(self.claims, dt.date(2026, 12, 4), days=30)
        self.assertIn("R-0007", upcoming)
        self.assertIn("R-0037", upcoming)
        self.assertIn("R-0067", upcoming)
        self.assertNotIn("R-0004", upcoming)
        self.assertNotIn("R-0066", upcoming)


class Lap5RCycleCurrencyTest(unittest.TestCase):
    """Lap 5 R-Cycle (L5-04) proactive rotation and §7.4 watchlist guards."""

    @classmethod
    def setUpClass(cls):
        cls.claims = load_research()
        cls.by_id = {c["id"]: c for c in cls.claims}
        cls.companion = COMPANION_DOC.read_text(encoding="utf-8")
        cls.today = dt.date.today()

    def test_zero_unrotated_imminent_14_day_expiries(self):
        unrotated = unrotated_expiring_claims(self.claims, dt.date(2026, 12, 4), days=14)
        self.assertEqual(
            unrotated,
            [],
            f"imminent-expiry claims lacking VALID L2 superseding claim beyond 14d horizon: {unrotated}",
        )

    def test_unrotated_expiring_claims_catches_missing_or_sub_l2_supersession(self):
        synthetic = [
            {"id": "R-8001", "status": "VALID", "confidence": "L2", "expires_on": "2026-12-18"},
            {"id": "R-8002", "status": "VALID", "confidence": "L2", "expires_on": "2026-12-18"},
            {"id": "R-8003", "status": "VALID", "confidence": "L1", "supersedes": "R-8002", "expires_on": "2027-03-04"},
            {"id": "R-8004", "status": "VALID", "confidence": "L2", "expires_on": "2026-12-18"},
            {"id": "R-8005", "status": "VALID", "confidence": "L2", "supersedes": "R-8004", "expires_on": "2027-03-04"},
        ]
        got = unrotated_expiring_claims(synthetic, dt.date(2026, 12, 4), days=14)
        self.assertEqual(got, ["R-8001", "R-8002"])

    def test_r0073_proactively_supersedes_r0007_with_l2_device_code_ca_guidance(self):
        r73 = self.by_id["R-0073"]
        self.assertEqual(r73["status"], "VALID")
        self.assertEqual(r73["confidence"], "L2")
        self.assertEqual(r73.get("supersedes"), "R-0007")
        self.assertIn("microsoft.com/devicelogin", r73["claim"])
        self.assertIn("login.microsoftonline.com", r73["claim"])
        self.assertIn("BR-003", r73["claim"])
        self.assertGreater(dt.date.fromisoformat(r73["expires_on"]), dt.date(2026, 12, 18))

    def test_r0074_proactively_supersedes_r0037_preserving_three_value_enum_and_readonly_policy(self):
        r74 = self.by_id["R-0074"]
        self.assertEqual(r74["status"], "VALID")
        self.assertEqual(r74["confidence"], "L2")
        self.assertEqual(r74.get("supersedes"), "R-0037")
        for token in (
            "UEFICA2023Status",
            "NotStarted",
            "InProgress",
            "Updated",
            "WindowsUEFICA2023Capable",
            "AvailableUpdatesPolicy",
            "0x5944",
        ):
            self.assertIn(token, r74["claim"], f"R-0074 missing {token}")
        self.assertGreater(dt.date.fromisoformat(r74["expires_on"]), dt.date(2026, 12, 18))

    def test_r0075_records_kb5132953_pca2011_expiration_wdac_hazard_and_cve_2026_97631_status(self):
        r75 = self.by_id["R-0075"]
        self.assertEqual(r75["status"], "VALID")
        self.assertEqual(r75["confidence"], "L2")
        for token in (
            "KB5132953",
            "2026-10-19",
            "Windows Production PCA 2011",
            "Windows UEFI CA 2023",
            "WDAC",
            "CVE-2026-97631",
            "edk2-stable202611",
            "NOT in CISA KEV",
            "PatchState must remain UNKNOWN",
        ):
            self.assertIn(token, r75["claim"], f"R-0075 missing {token}")

    def test_l5_rcycle_claims_satisfy_l2_two_sources_and_25_word_quote_cap(self):
        for cid in ("R-0073", "R-0074", "R-0075"):
            c = self.by_id[cid]
            urls = {s["url"] for s in c["sources"] if s.get("url", "").startswith("https://")}
            self.assertGreaterEqual(len(urls), 2, f"{cid} L2 claim needs >=2 distinct https URLs")
            for s in c["sources"]:
                wc = len(s["quote"].split())
                self.assertLessEqual(wc, 25, f"{cid} quote exceeds 25 words ({wc})")
            self.assertGreater(dt.date.fromisoformat(c["expires_on"]), self.today)

    def test_companion_actions_documents_kb5132953_frozen_bootloader_and_wdac_pinning(self):
        flat = " ".join(self.companion.split())
        for token in (
            "KB5132953",
            "R-0075",
            "R-0073",
            "R-0074",
            "October 19, 2026",
            "frozen in static binary form",
            "WDAC",
            "AvailableUpdatesPolicy",
            "edk2-stable202611",
        ):
            self.assertIn(token, flat, f"COMPANION-ACTIONS.md missing {token}")

    def test_all_research_claims_have_unique_ids_and_recent_claims_obey_quote_cap(self):
        seen: set[str] = set()
        for c in self.claims:
            cid = c["id"]
            self.assertNotIn(cid, seen, f"duplicate claim ID {cid}")
            seen.add(cid)
            num = int(cid.split("-")[1])
            if num >= 66:
                for s in c.get("sources", []):
                    wc = len(str(s.get("quote", "")).split())
                    self.assertLessEqual(wc, 25, f"{cid} quote exceeds 25 words ({wc})")


class Lap6RCycleCurrencyTest(unittest.TestCase):
    """L6-04 (§7.4, §4.3): Lap 6 R-Cycle cohort rotation, MC1509780, and S5 denylist currency."""

    @classmethod
    def setUpClass(cls):
        cls.claims = load_research()
        cls.by_id = {c["id"]: c for c in cls.claims}
        cls.companion = COMPANION_DOC.read_text(encoding="utf-8")

    def test_lap6_claims_rotate_five_2027_01_03_entries_with_valid_supersession(self):
        expected = {
            "R-0076": "R-0043",
            "R-0077": "R-0047",
            "R-0078": "R-0048",
            "R-0079": "R-0060",
            "R-0080": "R-0071",
        }
        for new_id, old_id in expected.items():
            c = self.by_id[new_id]
            self.assertEqual(c["status"], "VALID")
            self.assertEqual(c["confidence"], "L2")
            self.assertEqual(c.get("supersedes"), old_id)
            self.assertGreater(dt.date.fromisoformat(c["expires_on"]), dt.date(2027, 1, 3))

    def test_r0081_and_r0082_cover_mc1509780_and_trouter_s5_denylist_currency(self):
        r81 = self.by_id["R-0081"]
        self.assertEqual(r81["status"], "VALID")
        self.assertEqual(r81["confidence"], "L2")
        for tok in ("MC1509780", "January 15, 2027", "EnterpriseEnrollment", "discovery.svc"):
            self.assertIn(tok, r81["claim"])
        r82 = self.by_id["R-0082"]
        self.assertEqual(r82["status"], "VALID")
        self.assertEqual(r82["confidence"], "L2")
        for tok in ("AzureFrontDoor.MicrosoftSecurity", "*.trouter.communications.svc.cloud.microsoft", "BR-009"):
            self.assertIn(tok, r82["claim"])

    def test_r0080_corroborates_468_devices_and_deletion_before_revoke_order(self):
        r80 = self.by_id["R-0080"]
        for tok in ("468 rogue device", "326 identities", "305 organizations", "10.0.19041.928", "revokeSignInSessions"):
            self.assertIn(tok, r80["claim"])

    def test_lap6_claims_meet_l2_distinct_urls_and_25_word_quote_cap(self):
        for cid in ("R-0076", "R-0077", "R-0078", "R-0079", "R-0080", "R-0081", "R-0082"):
            c = self.by_id[cid]
            urls = {s["url"] for s in c["sources"] if s.get("url", "").startswith("https://")}
            self.assertGreaterEqual(len(urls), 2, f"{cid} needs >=2 distinct https URLs")
            for s in c["sources"]:
                self.assertLessEqual(len(s["quote"].split()), 25)
            self.assertGreater(dt.date.fromisoformat(c["expires_on"]), dt.date(2026, 12, 5))

    def test_companion_actions_documents_lap6_mc1509780_trouter_and_corroboration(self):
        flat = " ".join(self.companion.split())
        for tok in (
            "MC1509780",
            "R-0081",
            "R-0082",
            "R-0080",
            "*.trouter.communications.svc.cloud.microsoft",
            "468 rogue devices / 326 identities / 305 organizations",
            "discovery.svc",
        ):
            self.assertIn(tok, flat, f"COMPANION-ACTIONS.md missing {tok}")

    def test_remaining_unrotated_jan_03_cohort_reduced_to_three(self):
        unrotated = unrotated_expiring_claims(self.claims, dt.date(2026, 12, 5), 29)
        self.assertEqual(set(unrotated), set())


class Lap7RCycleCurrencyTest(unittest.TestCase):
    """L7-01 (§7.4, §4.3): Complete Jan-03 cohort rotation (R-0083..R-0085) & Dec 2026 watchlist (R-0086)."""

    @classmethod
    def setUpClass(cls):
        cls.claims = load_research()
        cls.by_id = {c["id"]: c for c in cls.claims}
        cls.companion = COMPANION_DOC.read_text(encoding="utf-8")

    def test_zero_unrotated_jan_03_claims_remain(self):
        unrotated = unrotated_expiring_claims(self.claims, dt.date(2026, 12, 5), 29)
        self.assertEqual(unrotated, [], f"unrotated 29-day expiring claims remain: {unrotated}")

    def test_lap7_claims_rotate_remaining_jan_03_cohort_with_valid_l2_supersession(self):
        expected = {
            "R-0083": "R-0061",
            "R-0084": "R-0067",
            "R-0085": "R-0075",
        }
        for new_id, old_id in expected.items():
            c = self.by_id[new_id]
            self.assertEqual(c["status"], "VALID")
            self.assertEqual(c["confidence"], "L2")
            self.assertEqual(c.get("supersedes"), old_id)
            self.assertGreater(dt.date.fromisoformat(c["expires_on"]), dt.date(2027, 1, 3))

    def test_r0085_preserves_kb5132953_and_dec_2026_cve_2026_97631_kev_status(self):
        r85 = self.by_id["R-0085"]
        for tok in ("KB5132953", "2026-10-19", "WDAC", "CVE-2026-97631", "NOT in CISA KEV", "2026-12-02", "UNKNOWN"):
            self.assertIn(tok, r85["claim"])

    def test_r0086_records_ghostcode_intune_persistence_and_l2_sources(self):
        r86 = self.by_id["R-0086"]
        self.assertEqual(r86["status"], "VALID")
        self.assertEqual(r86["confidence"], "L2")
        for tok in ("GhostCode", "Intune enrollment survived token revocation", "1,186 failed", "Suspicious Entra device join or registration"):
            self.assertIn(tok, r86["claim"])
        for cid in ("R-0083", "R-0084", "R-0085", "R-0086"):
            c = self.by_id[cid]
            urls = {s["url"] for s in c["sources"] if s.get("url", "").startswith("https://")}
            self.assertGreaterEqual(len(urls), 2, f"{cid} needs >=2 distinct https URLs")
            for s in c["sources"]:
                self.assertLessEqual(len(s["quote"].split()), 25)

    def test_companion_actions_documents_lap7_rotation_and_ghostcode_intune_persistence(self):
        flat = " ".join(self.companion.split())
        for tok in (
            "R-0083",
            "R-0084",
            "R-0085",
            "R-0086",
            "GhostCode",
            "Intune enrollment survived token revocation",
            "Suspicious Entra device join or registration",
        ):
            self.assertIn(tok, flat, f"COMPANION-ACTIONS.md missing {tok}")


class Lap8RCycleCurrencyTest(unittest.TestCase):
    """L8-02 (§7.4, §4.3): Rotate Jan-04 cohort (R-0087..R-0093) & Lap 8 firmware/servicing watchlist."""

    @classmethod
    def setUpClass(cls):
        cls.claims = load_research()
        cls.by_id = {c["id"]: c for c in cls.claims}
        cls.companion = COMPANION_DOC.read_text(encoding="utf-8")

    def test_zero_unrotated_30d_claims_remain_past_jan_04(self):
        unrotated = unrotated_expiring_claims(self.claims, dt.date(2026, 12, 5), 30)
        self.assertEqual(unrotated, [], f"unrotated 30-day expiring claims remain: {unrotated}")
        exp30 = set(expiring_within(self.claims, dt.date(2026, 12, 5), 30))
        for cid in ("R-0076", "R-0077", "R-0079", "R-0080", "R-0082", "R-0085", "R-0086"):
            self.assertIn(cid, exp30)

    def test_lap8_claims_rotate_all_seven_jan_04_claims_with_valid_l2_supersession(self):
        expected = {
            "R-0087": "R-0076",
            "R-0088": "R-0077",
            "R-0089": "R-0079",
            "R-0090": "R-0080",
            "R-0091": "R-0082",
            "R-0092": "R-0085",
            "R-0093": "R-0086",
        }
        for new_id, old_id in expected.items():
            c = self.by_id[new_id]
            self.assertEqual(c["status"], "VALID")
            self.assertEqual(c["confidence"], "L2")
            self.assertEqual(c.get("supersedes"), old_id)
            self.assertGreater(dt.date.fromisoformat(c["expires_on"]), dt.date(2027, 1, 4))

    def test_lap8_claims_meet_l2_distinct_urls_and_25_word_quote_cap(self):
        for cid in ("R-0087", "R-0088", "R-0089", "R-0090", "R-0091", "R-0092", "R-0093"):
            c = self.by_id[cid]
            urls = {s["url"] for s in c["sources"] if s.get("url", "").startswith("https://")}
            self.assertGreaterEqual(len(urls), 2, f"{cid} needs >=2 distinct https URLs")
            for s in c["sources"]:
                wc = len(s["quote"].split())
                self.assertLessEqual(wc, 25, f"{cid} quote exceeds 25 words ({wc})")

    def test_lap8_firmware_and_servicing_watchlist_facts_recorded(self):
        r88 = self.by_id["R-0088"]
        for tok in ("mu_basecore", "edk2-stable202611", "HPESBHF05190", "NOT in CISA KEV"):
            self.assertIn(tok, r88["claim"])
        r89 = self.by_id["R-0089"]
        for tok in ("UEFICA2023Status", "1801", "1808", "GPO"):
            self.assertIn(tok, r89["claim"])
        r92 = self.by_id["R-0092"]
        for tok in ("KB5132953", "2026-10-19", "NOT in CISA KEV"):
            self.assertIn(tok, r92["claim"])

    def test_companion_actions_documents_lap8_rotation_and_watchlist(self):
        flat = " ".join(self.companion.split())
        for tok in (
            "Lap 8 R-Cycle",
            "R-0087",
            "R-0093",
            "mu_basecore",
            "KB5132953",
            "User session compromised by device code phishing",
            "no longer return accurate data",
        ):
            self.assertIn(tok, flat, f"COMPANION-ACTIONS.md missing {tok}")


if __name__ == "__main__":
    unittest.main()
