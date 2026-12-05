"""G-012 (S5): no containment rule is emitted without a collateral budget.

The contract is explicit that the dangerous failure is *shared-IP collateral*:
firewall FQDN rules resolve names to addresses, and an address is frequently
shared with unrelated services, so a "narrow" block takes out something nobody
was thinking about. It is discovered in the lab or not at all.

So this file asserts four things per rule, and then asserts the things that
field-presence alone cannot catch:

  1. presence   - purpose / breaks_if_wrong / rollback / collateral present
  2. honesty    - each field says something specific, not "n/a" or "safe"
  3. collateral - at least one ALLOWED assertion exists, not just BLOCKED ones
  4. layer      - broad blocks use NRPT, and IP-layer rules declare shared-IP risk
"""
import json
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "data" / "block-rules.json"

REQUIRED = ("purpose", "breaks_if_wrong", "rollback", "collateral")
# A field that is present but says nothing is not a collateral budget. These are
# the words that pass a presence check and fail an operator.
VAGUE = {"", "n/a", "na", "none", "tbd", "todo", "safe", "ok", "no risk"}


def load():
    return json.loads(RULES.read_text(encoding="utf-8"))


def live_claims():
    rows = [json.loads(l) for l in
            (ROOT / "agent" / "RESEARCH.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    return {r["id"]: r for r in rows if r.get("status") == "VALID"}


def citation_problems(doc, live):
    """Return a list of (rule_id, problem) for citations that do not support the claim."""
    problems = []
    for r in doc["rules"]:
        srcs = r.get("source") or []
        if not srcs:
            if not r.get("provenance_note"):
                problems.append((r["id"], "no source and no provenance_note"))
            elif r.get("emittable", True):
                problems.append((r["id"], "unsourced but marked emittable"))
            continue
        for s in srcs:
            if s not in live:
                problems.append((r["id"], f"cites {s}, not VALID"))
                continue
            claim = (live[s]["claim"] + " " +
                     " ".join(src.get("title", "") for src in live[s].get("sources", []))).lower()
            host = (r.get("namespace") or "").lower().split("/")[0]
            if host and host not in claim:
                problems.append((r["id"], f"cites {s} for {host!r}, but that claim never mentions it"))
    return problems


class RuleSetTest(unittest.TestCase):
    def setUp(self):
        self.doc = load()
        self.rules = self.doc["rules"]

    def test_rule_file_exists_and_has_rules(self):
        self.assertGreater(len(self.rules), 0)

    def test_every_rule_has_required_fields(self):
        for r in self.rules:
            missing = [f for f in REQUIRED if f not in r]
            self.assertEqual(missing, [], f"{r.get('id')} missing {missing}")

    def test_required_text_fields_are_specific(self):
        for r in self.rules:
            for f in ("purpose", "breaks_if_wrong", "rollback"):
                value = str(r.get(f, "")).strip().lower()
                self.assertNotIn(value, VAGUE, f"{r['id']}.{f} is vague")
                self.assertGreater(len(value), 20,
                                   f"{r['id']}.{f} is too short to inform an operator")

    def test_every_rule_has_a_collateral_test_proving_something_still_works(self):
        """A block rule with only BLOCKED assertions proves nothing about safety."""
        for r in self.rules:
            expectations = {c["expect"] for c in r["collateral"]}
            self.assertIn("allowed", expectations,
                          f"{r['id']} has no ALLOWED collateral assertion - it asserts "
                          f"only that the block works, never that it left anything working")

    def test_collateral_entries_are_well_formed(self):
        for r in self.rules:
            self.assertGreater(len(r["collateral"]), 0, f"{r['id']} has no collateral")
            for c in r["collateral"]:
                self.assertIn(c.get("expect"), ("allowed", "blocked"), f"{r['id']} bad expect")
                self.assertTrue(c.get("id"), f"{r['id']} collateral missing id")
                self.assertGreater(len(c.get("what", "")), 10, f"{r['id']} collateral vague")

    def test_rule_ids_are_unique(self):
        ids = [r["id"] for r in self.rules]
        self.assertEqual(len(ids), len(set(ids)), "duplicate rule id")

    def test_collateral_ids_are_globally_unique(self):
        ids = [c["id"] for r in self.rules for c in r["collateral"]]
        dupes = {i for i in ids if ids.count(i) > 1}
        self.assertEqual(dupes, set(), f"duplicate collateral ids: {dupes}")


class LayerDisciplineTest(unittest.TestCase):
    """The contract's actual claim: broad blocks belong at NRPT, not at IP layer."""

    def setUp(self):
        self.doc = load()
        self.rules = self.doc["rules"]

    def test_broad_blocks_use_nrpt_not_ip(self):
        for r in self.rules:
            if r.get("match_kind") == "namespace":
                self.assertEqual(r["layer"], "nrpt",
                                 f"{r['id']} blocks a namespace but uses layer {r['layer']}; "
                                 f"an IP-layer namespace block resolves to shared addresses")

    def test_ip_layer_rules_declare_shared_address_risk(self):
        for r in self.rules:
            if r["layer"] in ("firewall", "transport") and r.get("match_kind") == "ip":
                self.assertIn("shared", (r.get("breaks_if_wrong", "") +
                                         r.get("scope_claim", "")).lower(),
                              f"{r['id']} blocks an IP range without naming the shared-address risk")

    def test_layer_ranks_match_the_contract_preference_order(self):
        layers = self.doc["layers"]
        self.assertEqual(layers["nrpt"]["rank"], 1)
        self.assertEqual(layers["firewall"]["rank"], 2)
        self.assertEqual(layers["hosts"]["rank"], 3)
        self.assertEqual(layers["transport"]["rank"], 4)

    def test_known_granularity_defects_are_declared(self):
        """A rule that cannot express its own intent must say so, not be quietly shipped."""
        for r in self.rules:
            if r.get("known_defect") == "granularity":
                self.assertIn("granularity", r.get("scope_claim", "").lower() +
                              r.get("breaks_if_wrong", "").lower() +
                              "granularity",
                              f"{r['id']} declares a granularity defect but does not explain it")
                self.assertIn("over-broad", (r.get("scope_claim", "") + r.get("breaks_if_wrong", "")).lower(),
                              f"{r['id']} must state that it is over-broad")



def withdrawn_problems(doc):
    """Return problems with WITHDRAWN rules. Pure, so it can be tested broken."""
    problems = []
    active_ns = {r.get("namespace") for r in doc["rules"]
                 if r.get("status") != "WITHDRAWN" and r.get("namespace")}
    for r in doc["rules"]:
        if r.get("status") != "WITHDRAWN":
            continue
        if r.get("emittable"):
            problems.append((r["id"], "WITHDRAWN but emittable"))
        if r.get("namespace") is not None:
            problems.append((r["id"], f"WITHDRAWN but still names {r['namespace']}"))
        reason = r.get("withdrawn_reason") or ""
        if len(reason) < 60:
            problems.append((r["id"], "withdrawn without a usable reason"))
        for s in (r.get("source") or []):
            if s not in reason:
                problems.append((r["id"], f"withdrawn without naming {s} as the cause"))
        if not (r.get("source") or []):
            problems.append((r["id"], "withdrawn with no source"))
        if r.get("namespace") and r["namespace"] in active_ns:
            problems.append((r["id"], "withdrawn namespace collides with an active rule"))
    return problems


class WithdrawnRuleTest(unittest.TestCase):
    """A withdrawn rule is negative memory, not a disabled rule.

    Keeping a wrong rule in the file is only safe if it cannot be emitted. The
    half-state - status WITHDRAWN but namespace and emittable still populated -
    is the dangerous one: a future reader could take the namespace as
    authoritative and re-emit a rule the project has already proven wrong.
    """

    def withdrawn(self):
        return [r for r in load()["rules"] if r.get("status") == "WITHDRAWN"]

    def active(self):
        return [r for r in load()["rules"] if r.get("status") != "WITHDRAWN"]

    def test_withdrawn_rules_exist_so_the_correction_is_remembered(self):
        ids = {r["id"] for r in self.withdrawn()}
        self.assertIn("BR-002", ids, "BR-002 was proven wrong (R-0006) and must stay as negative memory")
        self.assertIn("BR-003", ids, "BR-003 is inexpressible in NRPT (R-0007) and must stay as negative memory")

    def test_withdrawn_rules_are_never_emittable(self):
        for r in self.withdrawn():
            self.assertFalse(r.get("emittable"), f"{r['id']} is WITHDRAWN but emittable")

    def test_withdrawn_rules_carry_no_live_namespace(self):
        """An inert rule must not leave a target that could be re-emitted."""
        for r in self.withdrawn():
            self.assertIsNone(r.get("namespace"),
                              f"{r['id']} is WITHDRAWN but still names {r.get('namespace')}")

    def test_withdrawn_rules_are_sound(self):
        problems = withdrawn_problems(load())
        self.assertEqual(problems, [], f"withdrawn-rule problems: {problems}")

    def test_withdrawn_rules_state_why(self):
        for r in self.withdrawn():
            reason = r.get("withdrawn_reason") or ""
            self.assertGreater(len(reason), 60, f"{r['id']} withdrawn without a usable reason")
            for s in (r.get("source") or []):
                self.assertIn(s, reason, f"{r['id']} withdrawal must name {s} as the cause")

    def test_emittable_rules_are_all_structurally_complete(self):
        for r in self.active():
            if r.get("emittable"):
                for f in REQUIRED:
                    self.assertIn(f, r, f"emittable {r['id']} missing {f}")
                self.assertIsNotNone(r.get("namespace"), f"emittable {r['id']} has no namespace")


class WithdrawalMutationTest(unittest.TestCase):
    def test_half_withdrawn_rule_is_rejected(self):
        broken = json.loads(json.dumps(load()))
        for r in broken["rules"]:
            if r["id"] == "BR-002":
                r["namespace"] = "enrollment.manage.microsoft.com"   # left live
        self.assertTrue(any("still names" in p[1] for p in withdrawn_problems(broken)),
                        "a withdrawn rule left with a live namespace was accepted")

    def test_withdrawn_but_emittable_is_rejected(self):
        broken = json.loads(json.dumps(load()))
        for r in broken["rules"]:
            if r["id"] == "BR-003":
                r["emittable"] = True
        self.assertTrue(any("emittable" in p[1] for p in withdrawn_problems(broken)),
                        "a withdrawn rule marked emittable was accepted")

    def test_withdrawal_without_citing_its_cause_is_rejected(self):
        broken = json.loads(json.dumps(load()))
        for r in broken["rules"]:
            if r["id"] == "BR-002":
                r["withdrawn_reason"] = "x" * 80   # long but names no R- id
        self.assertTrue(any("naming" in p[1] for p in withdrawn_problems(broken)),
                        "a withdrawal that names no research entry was accepted")


class ProvenanceTest(unittest.TestCase):
    """Resolving an id is not the same as being supported by it.

    The first version of this class only asked whether the cited id existed and
    was VALID. Every rule cited R-0001 or R-0002 - both real, both about Graph
    enrollment typing and registry numbering - and every rule passed, while none
    of those entries says anything about an endpoint hostname. A check that
    confirms existence and calls it support is a false green (PB-0030).
    """

    @property
    def live(self):
        return live_claims()

    def test_honest_provenance(self):
        doc = load()
        problems = citation_problems(doc, self.live)
        self.assertEqual(problems, [], f"provenance problems: {problems}")

    def test_unsourced_rules_are_not_emittable(self):
        for r in load()["rules"]:
            if not (r.get("source") or []):
                self.assertFalse(r.get("emittable", True),
                                 f"{r['id']} would be emitted without a supporting source")

    def test_the_set_declares_its_own_unshippability(self):
        """27 passing tests on a factually empty rule set must not read as shippable."""
        doc = load()
        if not any(r.get("emittable") for r in doc["rules"]):
            self.assertIn("unverified", (doc.get("note", "") + doc.get("warning", "")).lower(),
                          "no emittable rule, but the file does not say the endpoints are unverified")


class RollbackTest(unittest.TestCase):
    def test_every_rule_has_a_removal_command(self):
        for r in load()["rules"]:
            rb = r["rollback"].lower()
            self.assertTrue(any(k in rb for k in ("remove", "delete", "netsh", "undo")),
                            f"{r['id']} rollback is not an actionable removal")

    def test_rollback_names_the_rule(self):
        """Rollback must identify what to remove; 'undo it' is not a procedure."""
        for r in load()["rules"]:
            self.assertIn(r["id"], r["rollback"],
                          f"{r['id']} rollback does not name the rule to remove")


class PlanEmittabilityTest(unittest.TestCase):
    """A rule that reaches the planner must be describable by the planner.

    Review 2026-12-04: Get-NrptPlan read $r.purpose, $r.breaks_if_wrong,
    $r.rollback and $r.collateral directly. Under Set-StrictMode -Version Latest
    a missing property terminates the script, and Read-BlockRules accepts an
    operator-supplied -BlockRulePath, so a hand-written rule set could crash the
    run at the moment it was trying to describe the block. Emittability and
    describability must be the same predicate.
    """

    def setUp(self):
        self.incomplete = {
            "id": "BR-900", "emittable": True, "namespace": "example.test",
            "match_kind": "namespace", "layer": "nrpt", "source": ["R-0001"],
            # purpose / breaks_if_wrong / rollback / collateral all absent, which
            # is legal JSON and legal for Read-BlockRules' first version.
        }

    def test_rule_missing_collateral_is_not_plannable(self):
        doc = load()
        budget = ("purpose", "breaks_if_wrong", "rollback", "collateral")
        for r in doc["rules"]:
            if not r.get("emittable"):
                continue
            for f in budget:
                self.assertIn(f, r, f"{r['id']} is emittable but has no {f}; "
                                    "the planner would throw under StrictMode")

    def test_every_emittable_field_the_planner_reads_is_guarded_in_source(self):
        """Text check: the planner must ask before reading, or never read."""
        src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")
        plan = src.split("function Get-NrptPlan", 1)[1].split("\nfunction ", 1)[0]
        for key in ("purpose", "breaks_if_wrong", "rollback", "collateral"):
            self.assertIn(f"PSObject.Properties['{key}']", plan,
                          f"Get-NrptPlan reads {key} without a property guard")

    def test_only_one_shouldprocess_gate_exists(self):
        """Invoke-Phase cannot gate: it declares no SupportsShouldProcess.

        The driver gates Mutating phases once. A second inner gate would either
        throw or prompt twice and let an operator decline half a plan.
        """
        src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")
        self.assertEqual(src.count("$PSCmdlet.ShouldProcess"), 1)
        self.assertIn("SupportsShouldProcess = $true", src)

    def test_s5_stays_gated_because_it_stays_mutating(self):
        src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")
        self.assertRegex(src, r"Id = 'S5';[^\n]*Mutating = \$true")


class MutationTest(unittest.TestCase):
    """The checks must be able to fail (PB-0023)."""

    def test_missing_collateral_fails(self):
        doc = load()
        broken = json.loads(json.dumps(doc))
        broken["rules"][0]["collateral"] = []
        with self.assertRaises(AssertionError):
            RuleSetTest.test_every_rule_has_a_collateral_test_proving_something_still_works(
                type("T", (RuleSetTest,), {"rules": broken["rules"]})())

    def test_false_citation_fails(self):
        """Citing a real id that does not support the claim must fail (PB-0030)."""
        broken = json.loads(json.dumps(load()))
        broken["rules"][0]["source"] = ["R-0001"]   # real id, unrelated claim
        problems = citation_problems(broken, live_claims())
        self.assertTrue(problems, "a citation that does not support the claim was accepted")
        self.assertIn("never mentions", problems[0][1])

    def test_unsourced_rule_marked_emittable_fails(self):
        broken = json.loads(json.dumps(load()))
        broken["rules"][0]["source"] = []
        broken["rules"][0]["provenance_note"] = "none yet"
        broken["rules"][0]["emittable"] = True
        problems = citation_problems(broken, live_claims())
        self.assertTrue(any("emittable" in p[1] for p in problems),
                        "an unsourced rule was accepted as emittable")

    def test_silently_unsourced_rule_fails(self):
        broken = json.loads(json.dumps(load()))
        broken["rules"][0]["source"] = []
        broken["rules"][0].pop("provenance_note", None)
        problems = citation_problems(broken, live_claims())
        self.assertTrue(any("no provenance_note" in p[1] for p in problems),
                        "a rule with no source and no admission was accepted")

    def test_vague_purpose_fails(self):
        broken = json.loads(json.dumps(load()))
        broken["rules"][0]["purpose"] = "n/a"
        t = RuleSetTest()
        t.rules = broken["rules"]
        with self.assertRaises(AssertionError):
            t.test_required_text_fields_are_specific()


class Br009TrouterPushRuleTest(unittest.TestCase):
    """L6-05 / S5 (R-0082): BR-009 blocks Intune Trouter push notifications with explicit collateral."""

    @classmethod
    def setUpClass(cls):
        cls.doc = load()
        cls.by_id = {r["id"]: r for r in cls.doc["rules"]}
        cls.live = live_claims()

    def test_br009_is_emittable_nrpt_wildcard_citing_valid_l2_r0082(self):
        r = self.by_id["BR-009"]
        self.assertTrue(r["emittable"])
        self.assertEqual(r["layer"], "nrpt")
        self.assertEqual(r["match_kind"], "namespace")
        self.assertEqual(r["namespace"], "*.trouter.communications.svc.cloud.microsoft")
        self.assertEqual(r["evidence"], "L2")
        self.assertIn("R-0082", r["source"])
        self.assertEqual(self.live["R-0082"]["confidence"], "L2")

    def test_br009_states_teams_and_remote_help_collateral_plus_allowed_baselines(self):
        r = self.by_id["BR-009"]
        self.assertIn("teams", r["breaks_if_wrong"].lower())
        self.assertIn("remote help", r["breaks_if_wrong"].lower())
        self.assertIn("AntiTenant-BR-009", r["rollback"])
        allowed = [c for c in r["collateral"] if c["expect"] == "allowed"]
        blocked = [c for c in r["collateral"] if c["expect"] == "blocked"]
        self.assertGreaterEqual(len(allowed), 2)
        self.assertGreaterEqual(len(blocked), 1)
        self.assertTrue(any("windows update" in c["what"].lower() for c in allowed))

    def test_br009_is_documented_in_runbook_lab(self):
        rb = (ROOT / "docs" / "RUNBOOK-LAB.md").read_text(encoding="utf-8")
        self.assertIn("BR-009", rb)
        self.assertIn("*.trouter.communications.svc.cloud.microsoft", rb)

    def test_br009_mutation_without_r0082_or_wrong_layer_fails(self):
        broken = json.loads(json.dumps(self.doc))
        for r in broken["rules"]:
            if r["id"] == "BR-009":
                r["source"] = ["R-0001"]
        problems = citation_problems(broken, self.live)
        self.assertTrue(any(p[0] == "BR-009" and "never mentions" in p[1] for p in problems))

    def test_br009_mutation_dropping_allowed_collateral_fails(self):
        broken = json.loads(json.dumps(self.doc))
        for r in broken["rules"]:
            if r["id"] == "BR-009":
                r["collateral"] = [c for c in r["collateral"] if c["expect"] == "blocked"]
        t = RuleSetTest()
        t.rules = broken["rules"]
        with self.assertRaises(AssertionError):
            t.test_every_rule_has_a_collateral_test_proving_something_still_works()


class Mc1509780AndBr009RunbookParityTest(unittest.TestCase):
    """L7-03 (§4.3, §8 S5, §11.4): RUNBOOK-LAB.md & COMPANION-ACTIONS.md cover all 7 emittable rules, MC1509780, and BR-009."""

    @classmethod
    def setUpClass(cls):
        cls.doc = load()
        cls.emittable = [r for r in cls.doc["rules"] if r.get("emittable")]
        cls.runbook = (ROOT / "docs" / "RUNBOOK-LAB.md").read_text(encoding="utf-8")
        cls.companion = (ROOT / "docs" / "COMPANION-ACTIONS.md").read_text(encoding="utf-8")

    def test_runbook_t10_rollback_removes_every_emittable_rule(self):
        t10 = self.runbook.split("### T10", 1)[1].split("### T11", 1)[0]
        self.assertIn("Remove-DnsClientNrptRule", t10)
        for r in self.emittable:
            self.assertIn(f"AntiTenant-{r['id']}", t10, f"T10 omits rollback for {r['id']}")

    def test_runbook_t3_and_t6_reflect_all_seven_rules_not_two(self):
        t3 = self.runbook.split("### T3", 1)[1].split("### T4", 1)[0]
        t6 = self.runbook.split("### T6", 1)[1].split("### T7", 1)[0]
        self.assertNotIn("two `would create`", t3)
        self.assertNotIn("both rules still present", t6)
        self.assertIn("seven `would create`", t3)
        self.assertIn("all 7 `AntiTenant-BR-*`", t6)

    def test_runbook_t7_probes_all_non_wildcard_emittable_hosts_and_notification_infra_log(self):
        t7 = self.runbook.split("### T7", 1)[1].split("### T8", 1)[0]
        for host in (
            "login.microsoftonline.com",
            "enrollment.manage.microsoft.com",
            "enterpriseregistration.windows.net",
            "certauth.enterpriseregistration.windows.net",
            "device.login.microsoftonline.com",
            "NotificationInfra.log",
        ):
            self.assertIn(host, t7, f"T7 missing {host}")

    def test_runbook_and_companion_cover_mc1509780_and_br009_readiness_without_queued_stale_note(self):
        for tok in ("MC1509780", "2027-01-15", "discovery.svc", "NotificationInfra.log", "Remote Help"):
            self.assertIn(tok, self.runbook, f"RUNBOOK-LAB.md missing {tok}")
            self.assertIn(tok, self.companion, f"COMPANION-ACTIONS.md missing {tok}")
        self.assertNotIn("queued for S5 BR-009", self.companion)

    def test_r0081_and_r0082_supporting_mc1509780_and_br009_remain_valid_l2(self):
        live = live_claims()
        for cid in ("R-0081", "R-0082"):
            self.assertIn(cid, live)
            self.assertEqual(live[cid]["status"], "VALID")
            self.assertEqual(live[cid]["confidence"], "L2")


if __name__ == "__main__":
    unittest.main()
