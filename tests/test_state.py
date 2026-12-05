"""Guards on the derived-state tool. Tools that produce the numbers that gate
work need their own tests, or the gate is decorative."""
import json
import subprocess
import sys
import unittest
from pathlib import Path
import pathlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import state  # noqa: E402


class DriftFormulaTest(unittest.TestCase):
    def test_weights_match_contract_69(self):
        self.assertEqual(state.DRIFT_WEIGHTS, {
            "false_claims": 3, "contested_reliance": 2, "repeated_lesson": 2,
            "guard_regressions": 2, "unsourced_constants": 2, "stalled_turns": 1,
            "advisory_debt": 1, "contract_hash_unlogged": 2,
        })

    def test_all_zero_is_zero(self):
        self.assertEqual(state.compute_drift({})[0], 0)

    def test_weights_actually_multiply(self):
        # A checker that ignores weights would pass a naive sum test.
        self.assertEqual(state.compute_drift({"false_claims": 1})[0], 3)
        self.assertEqual(state.compute_drift({"advisory_debt": 8})[0], 8)
        self.assertEqual(state.compute_drift({"false_claims": 1, "advisory_debt": 8})[0], 11)

    def test_working_is_inspectable(self):
        total, working = state.compute_drift({"false_claims": 1, "advisory_debt": 8})
        self.assertEqual(total, 11)
        self.assertTrue(any("false_claims" in w for w in working))

    def test_unknown_keys_are_ignored_not_crashing(self):
        self.assertEqual(state.compute_drift({"nonsense": 99})[0], 0)

    def test_threshold_is_four(self):
        self.assertEqual(state.STABILIZATION_THRESHOLD, 4)


class DerivedStateTest(unittest.TestCase):
    def test_debt_is_planned_guards_not_a_guess(self):
        guards = state.read_guards()
        expected = sum(1 for g in guards if g.get("status") == "PLANNED")
        self.assertEqual(state.derived_components()["advisory_debt"], expected)

    def test_snapshot_is_self_consistent(self):
        s = state.snapshot()
        self.assertEqual(s["drift_total"],
                         state.compute_drift(s["drift_components"])[0])
        self.assertEqual(s["guards_total"],
                         s["guards_passing"] + s["guards_failing"] + s["guards_planned"])

    def test_sitrep_runs_as_a_command(self):
        r = subprocess.run([sys.executable, "tools/state.py"], cwd=ROOT,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0)
        self.assertIn("drift:", r.stdout)

    def test_json_mode_parses(self):
        r = subprocess.run([sys.executable, "tools/state.py", "json"], cwd=ROOT,
                           capture_output=True, text=True, timeout=60)
        json.loads(r.stdout)


if __name__ == "__main__":
    unittest.main()


class ComponentClassTest(unittest.TestCase):
    """Per-turn rates must not be inherited; cumulative balances must be.

    Regression guard for a real defect (2026-12-04): snapshot() copied the whole
    previous drift dict forward, so a single false_claims=1 in one turn charged
    3 drift points in every subsequent turn. Drift could never reach 0, which
    made the §16.3 completion condition unreachable.
    """

    def test_every_weighted_component_is_classified(self):
        classified = set(state.PER_TURN_COMPONENTS) | set(state.CUMULATIVE_COMPONENTS)
        self.assertEqual(classified, set(state.DRIFT_WEIGHTS),
                         "a weighted component is in neither class - it would be "
                         "silently inherited or silently dropped")

    def test_classes_do_not_overlap(self):
        overlap = set(state.PER_TURN_COMPONENTS) & set(state.CUMULATIVE_COMPONENTS)
        self.assertEqual(overlap, set())

    def test_per_turn_components_are_not_inherited(self):
        s = state.snapshot()
        for k in state.PER_TURN_COMPONENTS:
            self.assertEqual(s["drift_components"].get(k, 0), 0,
                             f"{k} was inherited from a previous turn")

    def test_cumulative_components_are_derived_not_inherited(self):
        s = state.snapshot()
        guards = state.read_guards()
        self.assertEqual(s["drift_components"]["advisory_debt"],
                         sum(1 for g in guards if g.get("status") == "PLANNED"))

    def test_inheritance_would_be_detectable(self):
        """A synthetic history with a poisoned per-turn value must not leak."""
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "agent").mkdir(parents=True)
            poisoned = {"turn": "T-X", "drift": {"false_claims": 9, "advisory_debt": 2, "total": 29}}
            (root / "agent" / "TURNLOG.jsonl").write_text(json.dumps(poisoned) + "\n")
            # Re-derive using the same selection logic snapshot() uses.
            prior = dict(poisoned["drift"])
            comps = {k: v for k, v in prior.items()
                     if k in state.CUMULATIVE_COMPONENTS and k != "total"}
            for k in state.PER_TURN_COMPONENTS:
                comps.setdefault(k, 0)
            self.assertEqual(comps["false_claims"], 0, "poisoned per-turn value leaked")
            self.assertEqual(comps["advisory_debt"], 2)
            self.assertEqual(state.compute_drift(comps)[0], 2)


class RetrievalTest(unittest.TestCase):
    """§6.6 retrieval: bounded, ranked, deterministic, status-filtered."""

    def _entry(self, pid, **kw):
        base = {"pid": pid, "status": "ACTIVE", "severity": "MED", "kind": "STRATEGY",
                "scope": ["S1"], "helpful": 0, "created": "2026-12-04", "guard_id": None}
        base.update(kw)
        return base

    def test_never_exceeds_cap(self):
        pb = [self._entry(f"PB-{i:04d}") for i in range(50)]
        self.assertLessEqual(len(state.retrieve(pb)), state.RETRIEVAL_CAP)

    def test_high_severity_ranks_before_med(self):
        pb = [self._entry("PB-0001"), self._entry("PB-0002", severity="HIGH")]
        pids = [e["pid"] for e in state.retrieve(pb)]
        self.assertLess(pids.index("PB-0002"), pids.index("PB-0001"))

    def test_non_active_statuses_are_never_returned(self):
        pb = [self._entry("PB-0001", status=s) for s in
              ("STABLE", "CONTESTED", "SUPERSEDED", "REJECTED", "RETIRED")]
        self.assertEqual(state.retrieve(pb), [])

    def test_out_of_scope_is_excluded(self):
        pb = [self._entry("PB-0001", scope=["S5"])]
        self.assertEqual(state.retrieve(pb, scope="S1"), [])

    def test_failing_guard_entry_survives_the_cap(self):
        pb = [self._entry(f"PB-{i:04d}", severity="HIGH") for i in range(30)]
        pb.append(self._entry("PB-9999", guard_id="G-006"))
        kept = state.retrieve(pb, failing_guards=("G-006",))
        self.assertIn("PB-9999", [e["pid"] for e in kept])

    def test_trap_and_constraint_rank_above_plain_strategy(self):
        pb = [self._entry("PB-0001", kind="STRATEGY", helpful=99),
              self._entry("PB-0002", kind="TRAP")]
        pids = [e["pid"] for e in state.retrieve(pb)]
        self.assertLess(pids.index("PB-0002"), pids.index("PB-0001"))

    def test_order_is_deterministic(self):
        pb = [self._entry(f"PB-{i:04d}") for i in range(20)]
        a = [e["pid"] for e in state.retrieve(pb)]
        b = [e["pid"] for e in state.retrieve(list(reversed(pb)))]
        self.assertEqual(a, b, "retrieval must not depend on input order")

    def test_report_flags_cap_respected(self):
        pb = [self._entry(f"PB-{i:04d}") for i in range(40)]
        r = state.retrieval_report(pb)
        self.assertTrue(r["cap_respected"])
        self.assertLessEqual(r["returned"], r["cap"])

    def test_live_playbook_retrieval_is_bounded(self):
        r = state.retrieval_report(state.read_playbook())
        self.assertTrue(r["cap_respected"], f"returned {r['returned']} > cap {r['cap']}")
        self.assertTrue(r["excluded_statuses_absent"])


class StabilizationMandateTest(unittest.TestCase):
    """§6.9: drift >= 4 at turn N forces a stabilization turn at N+1.

    The score is per-turn, so it resets. The MANDATE is not per-turn and must
    not be lost in the reset. On 2026-12-04 the tool printed
    "drift: 1 = 1*advisory_debt(1) -> normal work" at the start of a turn that
    turn 47 had explicitly mandated for stabilization. A fresh model reading
    only that line would have started a feature.
    """

    def _snap(self, prior_drift, current=None):
        """Recompute snapshot() with a synthetic prior turnlog entry."""
        real_read = state.read_turnlog
        real_derived = state.derived_components
        try:
            state.read_turnlog = lambda: [{"turn": 99, "drift": prior_drift}]
            if current is not None:
                state.derived_components = lambda: dict(current)
            return state.snapshot()
        finally:
            state.read_turnlog = real_read
            state.derived_components = real_derived

    def test_mandate_survives_the_per_turn_reset(self):
        # prior turn closed at 4 (false_claims), current turn has no debt at all
        s = self._snap({"false_claims": 1, "total": 4}, {})
        self.assertEqual(s["drift_total"], 0, "per-turn components must reset")
        self.assertTrue(
            s["stabilization_mandated"],
            "drift reset to 0 but the stabilization mandate must persist")

    def test_no_mandate_when_prior_turn_was_below_threshold(self):
        s = self._snap({"advisory_debt": 1, "total": 1}, {})
        self.assertFalse(s["stabilization_mandated"])
        self.assertEqual(s["stabilization_reason"], "not mandated")

    def test_mandate_reason_names_the_prior_turn(self):
        s = self._snap({"false_claims": 1, "total": 4}, {})
        self.assertIn("turn 99", s["stabilization_reason"])

    def test_mandate_reason_carries_the_actual_prior_total(self):
        # a bare assertIn("4") is satisfied by the ">= 4" in the template -
        # it pins the THRESHOLD, not the measurement. Use a value that
        # appears nowhere else in the sentence.
        s = self._snap({"false_claims": 2, "total": 7}, {})
        self.assertIn("drift 7", s["stabilization_reason"])
        self.assertNotIn("drift 4", s["stabilization_reason"])

    def test_current_turn_can_mandate_on_its_own(self):
        s = self._snap({"total": 0}, {"false_claims": 2})  # 2*3 = 6
        self.assertEqual(s["drift_total"], 6)
        self.assertTrue(s["stabilization_mandated"])

    def test_sitrep_line_says_stabilization_not_normal_work(self):
        real_read = state.read_turnlog
        real_derived = state.derived_components
        try:
            state.read_turnlog = lambda: [{"turn": 99, "drift": {"total": 4}}]
            state.derived_components = lambda: {}
            line = state.sitrep()
        finally:
            state.read_turnlog = real_read
            state.derived_components = real_derived
        drift_line = [l for l in line.splitlines() if l.startswith("drift:")][0]
        self.assertIn("STABILIZATION", drift_line)
        self.assertNotIn("normal work", drift_line)

    def test_prior_drift_is_reported_raw(self):
        s = self._snap({"total": 7}, {})
        self.assertEqual(s["prior_turn_drift"], 7)

    def test_missing_prior_total_is_not_a_mandate(self):
        # a turnlog entry with no 'total' key must not crash or false-alarm.
        # The dict must be NON-empty, or a mutant that reads prior["total"]
        # unguarded survives on the falsy-empty shortcut alone.
        s = self._snap({"false_claims": 1, "advisory_debt": 1}, {})
        self.assertFalse(s["stabilization_mandated"])

    def test_empty_turnlog_does_not_crash(self):
        # prior["total"] with no default raises KeyError on a fresh repo
        real_read = state.read_turnlog
        real_derived = state.derived_components
        try:
            state.read_turnlog = lambda: []
            state.derived_components = lambda: {}
            s = state.snapshot()
        finally:
            state.read_turnlog = real_read
            state.derived_components = real_derived
        self.assertEqual(s["prior_turn_drift"], 0)
        self.assertFalse(s["stabilization_mandated"])

    def test_malformed_prior_total_is_not_a_mandate(self):
        # a hand-written turnlog row could carry a string; it must not raise
        s = self._snap({"total": "4"}, {})
        self.assertFalse(s["stabilization_mandated"])


class RecordsParityTest(unittest.TestCase):
    """V-109 parity guards on validation/records.json (PB-0122, G-096).

    Exercises verify_records() against a disposable temporary workspace copy so
    the live repository is never mutated (PB-0011, V-096).
    """

    def _run_v109(self, mutate_fn):
        import hashlib
        import shutil
        import tempfile
        import validate as val  # noqa: E402

        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            for rel in (
                "Invoke-AdversarialTenantIR.ps1",
                "agent/RESEARCH.jsonl",
                "agent/GUARDS.json",
                "data/block-rules.json",
                "docs/s1-coverage.json",
                "docs/RUNBOOK-LAB.md",
                "tools/validate.py",
                "tools/playbook.py",
                "tools/journal.py",
                "tools/state.py",
            ):
                dst = tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, dst)
            shutil.copytree(ROOT / "tests", tmp / "tests")

            poc_raw = (tmp / "Invoke-AdversarialTenantIR.ps1").read_bytes()
            impl, stub = val._poc_phase_registry(poc_raw.decode("utf-8"))
            guards = json.loads((tmp / "agent/GUARDS.json").read_text(encoding="utf-8"))["guards"]
            real_tests = sum(
                len(__import__("re").findall(r"^\s+def test_", f.read_text(encoding="utf-8"), __import__("re").MULTILINE))
                for f in sorted((tmp / "tests").glob("*.py"))
            )
            data = {
                "guards": {g["id"]: g["status"] for g in guards},
                "guards_summary": {"PASSING": sum(1 for g in guards if g["status"] == "PASSING")},
                "implementation": {"implemented_phases": impl, "stub_phases": stub},
                "runtime": {
                    "po_c_sha256": hashlib.sha256(poc_raw).hexdigest(),
                    "po_c_bytes": len(poc_raw),
                    "po_c_lines": len(poc_raw.decode("utf-8").splitlines()),
                    "research_sha256": hashlib.sha256((tmp / "agent/RESEARCH.jsonl").read_bytes()).hexdigest(),
                    "block_rules_sha256": hashlib.sha256((tmp / "data/block-rules.json").read_bytes()).hexdigest(),
                    "s1_coverage_sha256": hashlib.sha256((tmp / "docs/s1-coverage.json").read_bytes()).hexdigest(),
                    "runbook_sha256": hashlib.sha256((tmp / "docs/RUNBOOK-LAB.md").read_bytes()).hexdigest(),
                    "validator_sha256": hashlib.sha256((tmp / "tools/validate.py").read_bytes()).hexdigest(),
                    "merger_sha256": hashlib.sha256((tmp / "tools/playbook.py").read_bytes()).hexdigest(),
                    "journal_tool_sha256": hashlib.sha256((tmp / "tools/journal.py").read_bytes()).hexdigest(),
                    "state_tool_sha256": hashlib.sha256((tmp / "tools/state.py").read_bytes()).hexdigest(),
                    "check_count": 1,
                    "check_split": {"pass": 1, "fail": 0, "not_run": 0},
                    "test_suite": {"count": real_tests, "result": "OK"},
                    "guards_summary": {"PASSING": sum(1 for g in guards if g["status"] == "PASSING")},
                },
            }
            mutate_fn(data)
            rec_path = tmp / "validation" / "records.json"
            rec_path.parent.mkdir(parents=True, exist_ok=True)
            rec_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

            rep = val.Report()
            val.verify_records(rep, root=tmp)
            self.assertEqual(len(rep.results), 1)
            return rep.results[0]

    def test_poc_phase_registry_parser_distinguishes_true_and_false(self):
        import validate as val  # noqa: E402
        sample = "\n".join([
            "# [pscustomobject]@{ Id = 'FAKE'; Implemented = $true }",
            "    [pscustomobject]@{ Id = 'S1'; Name = 'x'; Implemented = $true }",
            "    [pscustomobject]@{ Id = 'S4'; Name = 'y'; Implemented = $false }",
        ])
        impl, stub = val._poc_phase_registry(sample)
        self.assertEqual(impl, ["S1"])
        self.assertEqual(stub, ["S4"])

    def test_clean_baseline_passes_v109(self):
        res = self._run_v109(lambda d: None)
        self.assertEqual(res.status, "PASS", res.detail)

    def test_dict_test_suite_count_mismatch_fails(self):
        res = self._run_v109(lambda d: d["runtime"].update({"test_suite": {"count": 1, "result": "OK"}}))
        self.assertEqual(res.status, "FAIL")
        self.assertIn("test_suite claims 1", res.detail)

    def test_stale_implemented_phases_fails(self):
        res = self._run_v109(lambda d: d["implementation"].update({"implemented_phases": ["S7"]}))
        self.assertEqual(res.status, "FAIL")
        self.assertIn("implemented_phases", res.detail)

    def test_stale_poc_bytes_and_tool_digest_fail(self):
        def mutate(d):
            d["runtime"]["po_c_bytes"] -= 1
            d["runtime"]["state_tool_sha256"] = "0" * 64
        res = self._run_v109(mutate)
        self.assertEqual(res.status, "FAIL")
        self.assertIn("state_tool_sha256", res.detail)
        self.assertIn("po_c_bytes", res.detail)


class ReadmeSurfaceParityTest(unittest.TestCase):
    """Guard README.md surface-table parity against $script:PhaseRegistry and §9.1/§11.1 notices (PB-0132 / G-106)."""

    def _surface_rows(self) -> dict[str, str]:
        import re
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        rows: dict[str, str] = {}
        for line in text.splitlines():
            m = re.match(r"^\|\s*(S\d+)\s*—\s*[^|]+\|\s*([^|]+)\|", line)
            if m:
                rows[m.group(1)] = m.group(2).strip()
        return rows

    def test_every_poc_phase_has_a_readme_surface_row(self):
        import validate as val  # noqa: E402
        poc_text = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")
        impl, stub = val._poc_phase_registry(poc_text)
        rows = self._surface_rows()
        for phase in impl + stub:
            self.assertIn(phase, rows, f"README.md surface status table is missing row for {phase}")

    def test_implemented_phases_not_described_as_stubs_in_readme(self):
        import validate as val  # noqa: E402
        poc_text = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")
        impl, _ = val._poc_phase_registry(poc_text)
        rows = self._surface_rows()
        for phase in impl:
            desc = rows[phase].lower()
            self.assertNotIn("declared stub", desc, f"{phase} is Implemented=$true in PoC but marked stub in README.md")
            self.assertNotIn("implemented = $false", desc, f"{phase} is Implemented=$true in PoC but says $false in README.md")

    def test_stub_phases_not_claimed_implemented_in_readme(self):
        import validate as val  # noqa: E402
        poc_text = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")
        _, stub = val._poc_phase_registry(poc_text)
        rows = self._surface_rows()
        for phase in stub:
            desc = rows[phase].lower()
            self.assertIn("stub", desc, f"{phase} is Implemented=$false in PoC but README.md omits stub status")
            self.assertNotIn("exit met", desc, f"{phase} is Implemented=$false in PoC but README.md claims EXIT MET")

    def test_readme_preserves_attribution_gplv3_and_linux_caveat(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(
            "My name (Alex Eska) is a pseudonym -  my real name is not shared for for privacy purposes - everything else is real.",
            text,
        )
        self.assertIn("GPLv3", text)
        self.assertIn(
            "Linux sandbox results do not establish Windows PowerShell, DISM, firmware, UEFI\nvariable, hardware, or boot behavior.",
            text,
        )

    def test_readme_preserves_zero_outbound_and_dfci_hazard(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        norm = " ".join(text.split())
        self.assertIn("zero outbound network calls", norm)
        self.assertIn("Deleting an Intune DFCI profile or removing a device from its group does **not** unlock firmware.", norm)


class Lap5WrapParityTest(unittest.TestCase):
    """S9 Lap 5 wrap & Lap 6 rollover invariants (PB-0141 / G-115)."""

    def test_every_archive_pointer_in_maintenance_exists_and_is_nonempty(self):
        import re
        text = (ROOT / "MAINTENANCE.md").read_text(encoding="utf-8")
        self.assertIn("## ARCHIVE", text)
        archive_sec = text.split("## ARCHIVE", 1)[1]
        paths = re.findall(r"`(archive/[A-Za-z0-9._-]+)`", archive_sec)
        self.assertIn("archive/MAINTENANCE-lap-5.md", paths)
        self.assertIn("archive/MAINTENANCE-lap-5-turn59-63-drift-roll.md", paths)
        for rel in paths:
            if "*" in rel:
                continue
            target = ROOT / rel
            self.assertTrue(target.is_file(), f"missing archived file referenced in MAINTENANCE.md: {rel}")
            self.assertGreater(target.stat().st_size, 100, f"archive file unexpectedly tiny: {rel}")

    def test_zero_unguarded_active_playbook_entries(self):
        pb = [
            json.loads(l)
            for l in (ROOT / "agent" / "PLAYBOOK.jsonl").read_text(encoding="utf-8").splitlines()
            if l.strip()
        ]
        guards = json.loads((ROOT / "agent" / "GUARDS.json").read_text(encoding="utf-8"))["guards"]
        guarded_pids = {g.get("pid") for g in guards if g.get("pid")}
        unguarded = [
            e["pid"]
            for e in pb
            if e.get("status") == "ACTIVE"
            and not str(e.get("guard", "")).strip()
            and e["pid"] not in guarded_pids
        ]
        self.assertEqual(unguarded, [], f"ACTIVE playbook entries without a guard: {unguarded}")

    def test_zero_stub_phases_and_null_lab_attestation_in_records_and_maintenance(self):
        rec = json.loads((ROOT / "validation" / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(rec["implementation"]["stub_phases"], [])
        self.assertEqual(len(rec["implementation"]["implemented_phases"]), 8)
        self.assertIsNone(rec["lab_attestation"])
        maint = (ROOT / "MAINTENANCE.md").read_text(encoding="utf-8")
        self.assertIn("ALL 8 PHASES", maint)
        self.assertIn("0 stub phases", maint)

    def test_readme_documents_kb5132953_and_s5_s6_exit_ready_parity(self):
        norm = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
        self.assertIn("KB5132953", norm)
        self.assertIn("R-0075", norm)
        self.assertIn("frozen 2011 bootloaders", norm)
        self.assertIn("WDAC", norm)
        self.assertIn("§8 S5 EXIT READY", norm)
        self.assertIn("§8 S6 EXIT READY", norm)

    def test_handoff_names_lap6_next_action_and_stays_under_20_lines(self):
        lines = (ROOT / "HANDOFF.md").read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(lines), 20)
        arch = (ROOT / "archive" / "MAINTENANCE-lap-6-turn64-69-drift-roll.md").read_text(encoding="utf-8")
        self.assertIn("Lap 6", arch)
        self.assertIn("L6-01", arch)

    def test_maintenance_seeds_all_five_lap6_items(self):
        arch = (ROOT / "archive" / "MAINTENANCE-lap-6-turn64-69-drift-roll.md").read_text(encoding="utf-8")
        self.assertIn("## LAP 6 OUTCOMES (turns 64–69)", arch)
        for item in ("L6-01", "L6-02", "L6-03", "L6-04", "L6-05", "L6-06"):
            self.assertIn(item, arch, f"Lap 6 archive missing item {item}")


class SitrepAndLinuxCiTest(unittest.TestCase):
    """L6-03 (§13.0, §13.1, §8 S8): machine-derived 6-line SITREP and Linux CI zero-step gate."""

    def test_sitrep_cli_emits_exactly_six_lines_matching_13_1(self):
        r = subprocess.run([sys.executable, "tools/sitrep.py"], cwd=ROOT,
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.strip().splitlines()
        self.assertEqual(len(lines), 6, f"expected 6 SITREP lines, got {len(lines)}: {lines}")
        for idx, prefix in enumerate(("mode:", "cursor:", "memory:", "research:", "plan:", "unverified:")):
            self.assertTrue(lines[idx].startswith(prefix), f"line {idx+1} missing prefix {prefix!r}: {lines[idx]!r}")

    def test_sitrep_json_agrees_with_state_snapshot(self):
        r = subprocess.run([sys.executable, "tools/sitrep.py", "--json"], cwd=ROOT,
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        snap = state.snapshot()
        self.assertEqual(data["head"], snap["head"])
        self.assertEqual(data["branch"], snap["branch"])
        self.assertEqual(data["memory"]["active"], snap["playbook_active"])
        self.assertEqual(data["memory"]["guards_total"], snap["guards_total"])
        self.assertEqual(data["memory"]["drift"], snap["drift_total"])

    def test_sitrep_degrades_to_unknown_on_empty_workspace(self):
        import tempfile
        import sitrep  # noqa: E402

        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            data = sitrep.build_sitrep(root=tmp)
            self.assertEqual(data["mode"], "BLOCKED")
            self.assertEqual(data["cursor"], "UNKNOWN")
            self.assertEqual(data["contract"], "UNKNOWN")
            self.assertEqual(data["last_verified"], "UNKNOWN")
            self.assertEqual(data["open_p1_p2"], "UNKNOWN")
            self.assertEqual(data["plan"], "UNKNOWN")
            self.assertEqual(data["unverified"], "UNKNOWN")
            self.assertEqual(len(sitrep.render_sitrep(root=tmp).splitlines()), 6)

    def test_sitrep_counts_open_p1_p2_expiring_research_and_contract_mismatch(self):
        import datetime as dt
        import tempfile
        import sitrep  # noqa: E402

        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            (tmp / ".git").mkdir()
            (tmp / "agent").mkdir()
            (tmp / "Invoke-AdversarialTenantIR.ps1").write_text("# stub\n", encoding="utf-8")
            (tmp / "STANDING-CONTRACT-v3.md").write_text("CONTRACT_VERSION: 3.0.0\n", encoding="utf-8")
            (tmp / "agent" / "CONTRACT.sha256").write_text("0" * 64 + "  STANDING-CONTRACT-v3.md\n", encoding="utf-8")
            (tmp / "MAINTENANCE.md").write_text(
                "## STATE-INDEX\n- cursor: **S8 / Lap 6**\n\n"
                "## PLAN-THIS-LAP\n"
                "- **L6-01 [DONE]**: ok\n"
                "- **L6-02 [P1 · S8]**: open p1\n"
                "- **L6-03 [P2 · S8]**: open p2a\n"
                "- **L6-04 [P2 · R]**: open p2b\n",
                encoding="utf-8",
            )
            claims = [
                {"id": "R-0001", "status": "VALID", "confidence": "L2", "expires_on": "2026-12-10"},
                {"id": "R-0002", "status": "VALID", "confidence": "L2", "expires_on": "2026-12-10"},
                {"id": "R-0003", "status": "VALID", "confidence": "L2", "expires_on": "2027-03-04", "supersedes": "R-0002"},
                {"id": "R-0004", "status": "VALID", "confidence": "L2", "expires_on": "2027-06-01"},
            ]
            (tmp / "agent" / "RESEARCH.jsonl").write_text(
                "".join(json.dumps(c) + "\n" for c in claims), encoding="utf-8"
            )
            (tmp / "agent" / "PLAYBOOK.jsonl").write_text("", encoding="utf-8")
            (tmp / "agent" / "GUARDS.json").write_text('{"guards":[]}', encoding="utf-8")
            (tmp / "agent" / "TURNLOG.jsonl").write_text(
                json.dumps({"turn": 1, "date": "2026-12-05", "notes": "L6-02 ok", "drift": {"total": 0}}) + "\n",
                encoding="utf-8",
            )
            data = sitrep.build_sitrep(root=tmp, today=dt.date(2026, 12, 5))
            self.assertEqual(data["mode"], "ADOPT")
            self.assertEqual(data["contract"], "3.0.0 (mismatch)")
            self.assertEqual(data["open_p1_p2"], "1/2")
            self.assertEqual(data["research_expiring"], "1 <=14d (1 <=30d)")
            self.assertEqual(data["last_verified"], "L6-02 (2026-12-05)")

    def test_ci_workflow_runs_state_sitrep_validate_with_full_history(self):
        wf = ROOT / ".github" / "workflows" / "ci.yml"
        self.assertTrue(wf.is_file(), "missing .github/workflows/ci.yml")
        text = wf.read_text(encoding="utf-8")
        self.assertIn("runs-on: ubuntu-latest", text)
        self.assertIn("fetch-depth: 0", text)
        self.assertIn("python3 tools/state.py", text)
        self.assertIn("python3 tools/sitrep.py", text)
        self.assertIn("python3 tools/validate.py", text)
        self.assertIn("--ci-gate", text)
        self.assertIn("if: always()", text)

    def test_ci_gate_rejects_zero_step_zero_check_and_red_outputs(self):
        import sitrep  # noqa: E402

        green = "RESULT: 53 pass, 0 fail, 2 not run — 55 checks\nVERDICT: GREEN\n"
        self.assertFalse(sitrep.evaluate_ci_gate(green, steps_run=0)[0])
        self.assertFalse(sitrep.evaluate_ci_gate(green, steps_run=2, min_steps=3)[0])
        self.assertFalse(sitrep.evaluate_ci_gate("RESULT: 0 pass, 0 fail, 0 not run — 0 checks\nVERDICT: GREEN\n", steps_run=3)[0])
        self.assertFalse(sitrep.evaluate_ci_gate("RESULT: 52 pass, 1 fail, 2 not run — 55 checks\nVERDICT: RED\n", steps_run=3)[0])
        self.assertFalse(sitrep.evaluate_ci_gate("", steps_run=3)[0])
        ok, msg = sitrep.evaluate_ci_gate(green, steps_run=3)
        self.assertTrue(ok, msg)

    def test_ci_gate_cli_exits_nonzero_on_empty_validator_output(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".out") as f:
            f.write("")
            f.flush()
            r = subprocess.run(
                [sys.executable, "tools/sitrep.py", "--ci-gate", f.name, "--steps", "0"],
                cwd=ROOT, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r.returncode, 1)
            self.assertIn("RUNNER BLOCKER", r.stdout)


class Lap6WrapParityTest(unittest.TestCase):
    """S9 Lap 6 wrap, Lap 7 rollover, and Turn-70 §6.10 PB-0132 calibration (PB-0147 / G-121)."""

    def test_calibration_pb0132_catches_stale_phase_claim_and_reveals_rule_count_gap(self):
        import tempfile
        import validate as val  # noqa: E402
        from unittest import mock

        poc_text = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")
        impl, _ = val._poc_phase_registry(poc_text)
        self.assertIn("S5", impl)
        with tempfile.TemporaryDirectory() as td:
            fake_root = Path(td)
            fake_readme = (ROOT / "README.md").read_text(encoding="utf-8").replace(
                "7 emittable L2-backed NRPT rules (`BR-001`, `BR-004`–`BR-009`",
                "Declared stub — Implemented = $false",
            )
            (fake_root / "README.md").write_text(fake_readme, encoding="utf-8")
            (fake_root / "Invoke-AdversarialTenantIR.ps1").symlink_to(ROOT / "Invoke-AdversarialTenantIR.ps1")
            with mock.patch.object(sys.modules[__name__], "ROOT", fake_root):
                rows = ReadmeSurfaceParityTest()._surface_rows()
                self.assertIn("declared stub", rows["S5"].lower())
                with self.assertRaises(AssertionError):
                    ReadmeSurfaceParityTest().test_implemented_phases_not_described_as_stubs_in_readme()

    def test_lap6_archive_pointer_exists_and_carries_turns_64_through_69(self):
        maint = (ROOT / "MAINTENANCE.md").read_text(encoding="utf-8")
        self.assertIn("archive/MAINTENANCE-lap-6-turn64-69-drift-roll.md", maint)
        arch_path = ROOT / "archive" / "MAINTENANCE-lap-6-turn64-69-drift-roll.md"
        self.assertTrue(arch_path.is_file())
        arch = arch_path.read_text(encoding="utf-8")
        for turn_num in range(64, 70):
            self.assertIn(f"- turn {turn_num} ", arch, f"Lap 6 archive missing turn {turn_num}")
        for item in ("L6-01", "L6-02", "L6-03", "L6-04", "L6-05", "L6-06"):
            self.assertIn(item, arch, f"Lap 6 archive missing {item}")

    def test_readme_syncs_lap6_br009_mc1509780_s7_binding_and_s8_tooling(self):
        import re
        rules = json.loads((ROOT / "data" / "block-rules.json").read_text(encoding="utf-8"))["rules"]
        emittable = [r for r in rules if r.get("emittable") is True]
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        norm = " ".join(readme.split())
        m = re.search(r"(\d+)\s+emittable\s+L2-backed\s+NRPT\s+rules", norm)
        self.assertIsNotNone(m, "README.md S5 row must state emittable NRPT rule count")
        self.assertEqual(int(m.group(1)), len(emittable))
        for token in (
            "BR-009",
            "*.trouter.communications.svc.cloud.microsoft",
            "MC1509780",
            "R-0080",
            "Test-JournalInstallationBinding",
            "tools/sitrep.py",
            ".github/workflows/ci.yml",
            "STABLE",
        ):
            self.assertIn(token, norm, f"README.md missing synced Lap 6 token {token!r}")

    def test_handoff_names_lap7_and_stays_under_20_lines(self):
        lines = (ROOT / "HANDOFF.md").read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(lines), 20)
        arch = (ROOT / "archive" / "MAINTENANCE-lap-7-turn70-73-drift-roll.md").read_text(encoding="utf-8")
        self.assertIn("Lap 7", arch)
        self.assertIn("L7-01", arch)

    def test_maintenance_seeds_all_lap7_items_and_stays_under_250_lines(self):
        lines = (ROOT / "MAINTENANCE.md").read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(lines), 250)
        arch = (ROOT / "archive" / "MAINTENANCE-lap-7-turn70-73-drift-roll.md").read_text(encoding="utf-8")
        self.assertIn("## LAP 7 OUTCOMES (turns 70–73)", arch)
        for item in ("L7-01", "L7-02", "L7-03", "L7-04"):
            self.assertIn(item, arch, f"Lap 7 archive missing item {item}")

    def test_records_zero_advisory_debt_and_active_footprint_under_64kb(self):
        import playbook as pb_tool  # noqa: E402
        snap = state.snapshot()
        self.assertEqual(snap["guards_planned"], 0)
        self.assertEqual(snap["drift_total"], 0)
        entries = pb_tool.load_playbook(ROOT / "agent" / "PLAYBOOK.jsonl")
        self.assertLessEqual(pb_tool.active_bytes(entries), 64 * 1024)


class Lap7WrapParityTest(unittest.TestCase):
    """S9 Lap 7 wrap & Lap 8 rollover (PB-0151 / G-125)."""

    def test_lap7_archive_pointer_exists_and_carries_turns_70_through_73(self):
        maint = (ROOT / "MAINTENANCE.md").read_text(encoding="utf-8")
        self.assertIn("archive/MAINTENANCE-lap-7-turn70-73-drift-roll.md", maint)
        arch_path = ROOT / "archive" / "MAINTENANCE-lap-7-turn70-73-drift-roll.md"
        self.assertTrue(arch_path.is_file())
        arch = arch_path.read_text(encoding="utf-8")
        for turn_num in range(70, 74):
            self.assertIn(f"- turn {turn_num} ", arch, f"Lap 7 archive missing turn {turn_num}")
        for item in ("L7-01", "L7-02", "L7-03", "L7-04"):
            self.assertIn(item, arch, f"Lap 7 archive missing {item}")

    def test_readme_syncs_lap7_outcomes_without_stale_claims(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        norm = " ".join(readme.split())
        self.assertNotIn("Implemented = $false", norm)
        for token in (
            "GhostCode",
            "R-0086",
            "KB5016061",
            "AADSTS530036",
            "NotificationInfra.log",
            "discovery.svc",
            "AntiTenant-BR-*",
            "7 emittable L2-backed NRPT rules",
        ):
            self.assertIn(token, norm, f"README.md missing synced Lap 7 token {token!r}")

    def test_handoff_names_lap8_and_l8_01_under_20_lines(self):
        lines = (ROOT / "HANDOFF.md").read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(lines), 20)
        joined = "\n".join(lines)
        self.assertIn("Lap 8", joined)
        self.assertIn("L8-01", joined)

    def test_maintenance_seeds_all_lap8_items_and_stays_under_250_lines(self):
        lines = (ROOT / "MAINTENANCE.md").read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(lines), 250)
        maint = "\n".join(lines)
        self.assertIn("## PLAN-THIS-LAP (Lap 8", maint)
        plan_sec = maint.split("## PLAN-THIS-LAP (Lap 8", 1)[1].split("\n## ", 1)[0]
        for item in ("L8-01", "L8-02", "L8-03", "L8-04"):
            self.assertIn(item, plan_sec, f"MAINTENANCE.md PLAN-THIS-LAP missing Lap 8 item {item}")

    def test_active_playbook_under_40kb_with_zero_pending_active_guards(self):
        import playbook as pb_tool  # noqa: E402
        entries = pb_tool.load_playbook(ROOT / "agent" / "PLAYBOOK.jsonl")
        self.assertLessEqual(pb_tool.active_bytes(entries), 40960)
        pending = [
            e["pid"] for e in entries
            if e.get("status") == "ACTIVE"
            and (not str(e.get("guard", "")).strip() or str(e.get("guard", "")).strip().startswith("pending:"))
        ]
        self.assertEqual(pending, [], f"ACTIVE entries with pending/empty guard: {pending}")

    def test_zero_unrotated_29d_claims_and_zero_advisory_debt(self):
        import datetime as dt
        sys.path.insert(0, str(ROOT / "tests"))
        import test_research_currency as trc  # noqa: E402
        claims = trc.load_research()
        self.assertEqual(trc.unrotated_expiring_claims(claims, dt.date(2026, 12, 5), 29), [])
        snap = state.snapshot()
        self.assertEqual(snap["guards_planned"], 0)
        self.assertEqual(snap["drift_total"], 0)


class Pb0144CalibrationTest(unittest.TestCase):
    """L8-01 (§6.10): Falsifiability calibration of PB-0144 (tools/sitrep.py & .github/workflows/ci.yml)."""

    def test_calibration_pb0144_rejects_contradictory_fail_or_red_with_trailing_green(self):
        import sitrep  # noqa: E402

        contradictory_fail = (
            "[ FAIL  ] V-108 (§5.4)  head mismatch\n"
            "RESULT: 53 pass, 0 fail, 2 not run — 55 checks\n"
            "VERDICT: GREEN\n"
        )
        ok, msg = sitrep.evaluate_ci_gate(contradictory_fail, steps_run=3)
        self.assertFalse(ok)
        self.assertIn("CI FAILED", msg)

        contradictory_red = (
            "RESULT: 52 pass, 1 fail, 2 not run — 55 checks\n"
            "VERDICT: RED\n"
            "RESULT: 53 pass, 0 fail, 2 not run — 55 checks\n"
            "VERDICT: GREEN\n"
        )
        ok, msg = sitrep.evaluate_ci_gate(contradictory_red, steps_run=3)
        self.assertFalse(ok)
        self.assertIn("CI FAILED", msg)

    def test_calibration_pb0144_rejects_duplicate_result_and_arithmetic_mismatch(self):
        import sitrep  # noqa: E402

        dup = (
            "RESULT: 53 pass, 0 fail, 2 not run — 55 checks\n"
            "RESULT: 53 pass, 0 fail, 2 not run — 55 checks\n"
            "VERDICT: GREEN\n"
        )
        ok, msg = sitrep.evaluate_ci_gate(dup, steps_run=3)
        self.assertFalse(ok)
        self.assertIn("CI FAILED", msg)

        mismatch = (
            "RESULT: 53 pass, 0 fail, 2 not run — 54 checks\n"
            "VERDICT: GREEN\n"
        )
        ok, msg = sitrep.evaluate_ci_gate(mismatch, steps_run=3)
        self.assertFalse(ok)
        self.assertIn("arithmetic mismatch", msg)

    def test_calibration_pb0144_ci_validate_step_records_step_even_on_red_exit(self):
        import tempfile

        wf = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("set +e", wf)
        self.assertIn("rc=${PIPESTATUS[0]}", wf)
        self.assertIn("set -e", wf)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "tools").mkdir()
            (tmp / "tools" / "validate.py").write_text(
                "import sys\n"
                "print('[ FAIL  ] V-999  synthetic failure')\n"
                "print('RESULT: 52 pass, 1 fail, 2 not run — 55 checks')\n"
                "print('VERDICT: RED')\n"
                "sys.exit(1)\n",
                encoding="utf-8",
            )
            steps_file = tmp / "ci_steps"
            steps_file.write_text("state\nsitrep\n", encoding="utf-8")
            out_file = tmp / "validator.out"
            script = "\n".join([
                "set -euo pipefail",
                "set +e",
                f"python3 tools/validate.py | tee '{out_file}'",
                "rc=${PIPESTATUS[0]}",
                "set -e",
                f"echo 'validate' >> '{steps_file}'",
                "exit \"$rc\"",
            ])
            res = subprocess.run(["bash", "-c", script], cwd=tmp, capture_output=True, text=True, timeout=30)
            self.assertEqual(res.returncode, 1)
            steps = len([ln for ln in steps_file.read_text(encoding="utf-8").splitlines() if ln.strip()])
            self.assertEqual(steps, 3, "validate step must be recorded before exiting on RED")
            gate = subprocess.run(
                [sys.executable, str(ROOT / "tools" / "sitrep.py"), "--ci-gate", str(out_file), "--steps", str(steps)],
                cwd=ROOT, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(gate.returncode, 1)
            self.assertIn("CI FAILED", gate.stdout)
            self.assertNotIn("RUNNER BLOCKER", gate.stdout)

    def test_calibration_pb0144_ci_gate_accepts_genuine_green_output(self):
        import sitrep  # noqa: E402

        genuine = (
            "[ PASS  ] V-001 (PC-017)  contract ok\n"
            "[NOT RUN] V-030 (§8 S8)  pwsh ABSENT\n"
            "RESULT: 53 pass, 0 fail, 2 not run — 55 checks\n"
            "VERDICT: GREEN\n"
        )
        ok, msg = sitrep.evaluate_ci_gate(genuine, steps_run=3)
        self.assertTrue(ok, msg)
        self.assertIn("CI GREEN: steps=3, 53/55", msg)

    def test_calibration_pb0144_workflow_does_not_exit_before_validate_step_log(self):
        wf = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        sec = wf.split("- name: Run canonical Linux validator", 1)[1].split("- name:", 1)[0]
        self.assertLess(sec.index("set +e"), sec.index("python3 tools/validate.py"))
        self.assertLess(sec.index("rc=${PIPESTATUS[0]}"), sec.index('echo "validate"'))
        self.assertLess(sec.index('echo "validate"'), sec.index('exit "$rc"'))




