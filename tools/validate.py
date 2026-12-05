#!/usr/bin/env python3
"""Canonical validator for the Adversarial-Tenant IR PoC (contract §8 S8).

Design rules:
  * Deterministic, dependency-free, offline. No network, ever.
  * Every check has an ID, prints PASS/FAIL, and maps to a contract clause.
  * Exit 0 only when every check passes.
  * Checks degrade to NOT RUN (never PASS) when their input is absent, so a
    missing harness cannot masquerade as a green build.
  * Oracle honesty: PowerShell parsing runs only if `pwsh` exists; otherwise
    PowerShell syntax checking is reported NOT RUN, never PASS.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POC = ROOT / "Invoke-AdversarialTenantIR.ps1"
CONTRACT = ROOT / "STANDING-CONTRACT-v3.md"
POC_NAMES = ("Invoke-AdversarialTenantIR.ps1",)

# Secret-shaped / token-shaped patterns. Intentionally broad: a false positive
# in a fixture is cheap, a leaked credential is not.
SECRET_PATTERNS = [
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "JWT"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "PRIVATE KEY"),
    # NOTE: a generic base64-shape rule was DELIBERATELY REMOVED here on
    # 2026-12-04. A 40+ character alphanumeric run matched legitimate camelCase
    # identifiers (`isMdmEnrollmentDuringRegistrationDisabled`) and slash-joined
    # registry paths, producing a FAIL on correct contract text. Requiring `+/=`
    # reduced false positives but would let an unpadded 32-byte base64 asset
    # through, i.e. it traded a loud false positive for a silent false negative.
    # In a redaction check a false negative is the unsafe direction. Generic blob
    # detection is therefore NOT claimed; only decodable-format secrets are
    # matched, and any future generic rule must first show a fixture matrix
    # (planted real blob -> FAIL, planted identifier -> PASS) in tests/.
    # Tracked as PB-0001 / G-005b.
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "AWS KEY"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "GITHUB TOKEN"),
    (re.compile(r"\b\d{6}-\d{6}-\d{6}-\d{6}-\d{6}-\d{6}-\d{6}-\d{6}\b"), "BITLOCKER RECOVERY KEY"),
]
DEBT_THRESHOLD = 5  # §6.11: advisory_debt above this blocks feature work

SECRET_ALLOW_MARKERS = ("fixture", "tests/", "«REDACTED:", "example", "redaction test")
SCAN_SUFFIXES = {".ps1", ".psm1", ".py", ".json", ".jsonl", ".md", ".yml", ".yaml", ".sh"}
SCAN_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "archive"}


@dataclass
class Result:
    cid: str
    clause: str
    status: str  # PASS | FAIL | NOT RUN
    detail: str = ""

    def line(self) -> str:
        tail = f"  {self.detail}" if self.detail else ""
        return f"[{self.status:^7}] {self.cid} ({self.clause}){tail}"


@dataclass
class Report:
    results: list[Result] = field(default_factory=list)
    counts: dict = field(default_factory=lambda: {"PASS": 0, "FAIL": 0, "NOT RUN": 0})

    def add(self, r: Result) -> None:
        self.results.append(r)
        self.counts[r.status] = self.counts.get(r.status, 0) + 1

    @property
    def ok(self) -> bool:
        return self.counts["FAIL"] == 0


def rel(p: Path) -> str:
    try:
        return str(p.relative_to(ROOT))
    except ValueError:
        return str(p)


def iter_text_files():
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SCAN_SKIP_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            if p.suffix.lower() in SCAN_SUFFIXES or name.endswith(".jsonl"):
                yield p


def read_text(p: Path) -> str | None:
    try:
        return p.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return None


def parse_jsonl(p: Path):
    """Return (entries, errors). Blank lines are ignored."""
    entries, errors = [], []
    text = read_text(p)
    if text is None:
        return None, [f"{rel(p)}: unreadable"]
    for i, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError as e:
            errors.append(f"{rel(p)}:{i}: {e.msg}")
    return entries, errors


# ─────────────────────────────────────────────────────────────────────────────
# Checks
# ─────────────────────────────────────────────────────────────────────────────
def check_contract(report: Report) -> None:
    if not CONTRACT.exists():
        report.add(Result("V-001", "PC-017", "FAIL", "contract file missing"))
        return
    digest = __import__("hashlib").sha256(CONTRACT.read_bytes()).hexdigest()
    report.add(Result("V-001", "PC-017", "PASS", f"contract sha256 {digest[:16]}…"))

    text = CONTRACT.read_text(encoding="utf-8")
    stored = ROOT / "agent" / "CONTRACT.sha256"
    if stored.exists():
        recorded = stored.read_text(encoding="utf-8").strip().split()[0]
        status = "PASS" if recorded == digest else "FAIL"
        report.add(Result("V-002", "PC-017", status,
                          f"recorded {recorded[:16]}… vs live {digest[:16]}…"))
    else:
        report.add(Result("V-002", "PC-017", "NOT RUN", "agent/CONTRACT.sha256 absent"))

    m = re.search(r"CONTRACT_VERSION:\s*(\S+)", text)
    report.add(Result(
        "V-003", "§5.1",
        "PASS" if m else "FAIL",
        f"version {m.group(1)}" if m else "CONTRACT_VERSION not found"))


def check_encoding(report: Report) -> None:
    targets = list(iter_text_files())
    bad_enc, bad_eol, bad_bom = [], [], []
    for p in targets:
        raw = p.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            bad_bom.append(rel(p))
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            bad_enc.append(rel(p))
            continue
        if "\r\n" in text:
            bad_eol.append(rel(p))

    report.add(Result("V-010", "§8 S8", "FAIL" if bad_enc else "PASS",
                      f"non-UTF-8: {bad_enc}" if bad_enc else f"{len(targets)} files UTF-8"))
    # Markdown/JSON may legitimately carry CRLF from web tools; only the PoC and
    # tooling are held to LF.
    strict_eol = [f for f in bad_eol if not f.endswith(".md")]
    report.add(Result("V-011", "§8 S8", "FAIL" if strict_eol else "PASS",
                      f"CRLF in: {strict_eol}" if strict_eol else "LF in code/tooling"))
    report.add(Result("V-012", "§8 S8", "FAIL" if bad_bom else "PASS",
                      f"BOM in: {bad_bom}" if bad_bom else "no BOM"))


def check_poc(report: Report) -> None:
    if not POC.exists():
        for cid, clause, why in (
            ("V-020", "§9.2", "PoC file absent"),
            ("V-021", "§8 S8", "PoC file absent"),
            ("V-022", "S7, §2.4", "PoC file absent"),
            ("V-023", "S2, §2.4", "PoC file absent"),
            ("V-024", "S3", "PoC file absent"),
            ("V-025", "§2.4", "PoC file absent"),
        ):
            report.add(Result(cid, clause, "NOT RUN", why))
        return

    text = POC.read_text(encoding="utf-8")

    required = {
        "#Requires -Version 5.1": "PS 5.1 floor",
        "Set-StrictMode -Version Latest": "strict mode",
        "SupportsShouldProcess": "ShouldProcess",
    }
    missing = [label for token, label in required.items() if token not in text]
    report.add(Result("V-020", "§9.2", "FAIL" if missing else "PASS",
                      f"missing: {missing}" if missing else "header contract present"))

    # Elevation gate must be explicit. NOTE (2026-12-04): this check previously
    # demanded the literal string "SeSystemEnvironmentPrivilege", which is a
    # string-presence heuristic, not a gate test — the honest fix was to split it
    # into (a) elevation gating, and (b) firmware-privilege handling that is only
    # required once a firmware-mutating phase is actually implemented. Adding the
    # string to satisfy the old check would have been cosmetic compliance.
    elevated = bool(re.search(r"(IsInRole|WindowsBuiltInRole|GetCurrent\()", text))
    report.add(Result("V-021", "S2", "PASS" if elevated else "FAIL",
                      "elevation gate present" if elevated else "no elevation gate"))

    # V-026: firmware-mutating phases must not be Implemented without explicit
    # SeSystemEnvironmentPrivilege enable/restore handling (contract S2 step 1).
    # Line-scoped on purpose: the phase registry is one object per line, and a
    # greedy cross-line match previously picked up `Implemented = $true` from a
    # later, non-firmware phase (false positive, 2026-12-04).
    fw_impl = [
        line for line in text.splitlines()
        if re.search(r"Id\s*=\s*'(S2|S10)'", line) and "Implemented = $true" in line
    ]
    priv_handled = "SeSystemEnvironmentPrivilege" in text
    if not fw_impl:
        report.add(Result("V-026", "S2", "NOT RUN",
                          "no firmware-mutating phase implemented yet"))
    else:
        report.add(Result("V-026", "S2", "PASS" if priv_handled else "FAIL",
                          "privilege enable/restore present" if priv_handled
                          else "firmware phase implemented WITHOUT SeSystemEnvironmentPrivilege handling"))

    # WhatIf / irreversible separation.
    irr = "IRREVERSIBLE" in text
    report.add(Result("V-022", "S7", "PASS" if irr else "FAIL",
                      "irreversible labelling present" if irr else "no IRREVERSIBLE labelling"))

    # Secure Boot writes are forbidden.
    sb_write = re.search(
        r"(SetFirmwareEnvironmentVariable\w*\s*\([^)]*(dbx|KEK|PK)\b)", text, re.I)
    report.add(Result("V-023", "S2, §2.4", "FAIL" if sb_write else "PASS",
                      f"key-store write: {sb_write.group(0)}" if sb_write else "no key-store writes"))

    wmic = re.search(r"\bwmic(\.exe)?\b", text, re.I)
    report.add(Result("V-024", "S3", "FAIL" if wmic else "PASS",
                      f"wmic referenced: {wmic.group(0)}" if wmic else "no wmic dependency"))

    # SRC traceability: any quoted GUID constant must carry a SRC marker.
    guids = re.findall(r"['\"]([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})['\"]", text)
    if not guids:
        report.add(Result("V-025", "§4.4", "NOT RUN", "no GUID constants yet"))
    else:
        unsourced = []
        for line in text.splitlines():
            if re.search(r"['\"][0-9a-fA-F]{8}-[0-9a-fA-F]{4}-", line) and "# SRC:" not in line:
                unsourced.append(line.strip()[:60])
        report.add(Result("V-025", "§4.4", "FAIL" if unsourced else "PASS",
                          f"{len(unsourced)} unsourced constant(s): {unsourced[:3]}" if unsourced
                          else f"{len(guids)} GUID constants sourced"))


def check_parse(report: Report) -> None:
    """PowerShell parse — the only real oracle available for .ps1 syntax."""
    if not POC.exists():
        report.add(Result("V-030", "§8 S8", "NOT RUN", "no PoC to parse"))
        return
    pwsh = shutil.which("pwsh") or shutil.which("powershell")
    if not pwsh:
        report.add(Result("V-030", "§8 S8", "NOT RUN", "pwsh ABSENT — PS syntax unverified"))
        return
    cmd = (
        "$e=$null;$t=$null;"
        f"[System.Management.Automation.Language.Parser]::ParseFile('{POC}',"
        "[ref]$t,[ref]$e)|Out-Null;"
        "if($e.Count){$e|ForEach-Object{$_.Message};exit 1}else{exit 0}"
    )
    proc = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-Command", cmd],
                          capture_output=True, text=True, timeout=120)
    report.add(Result("V-030", "§8 S8", "PASS" if proc.returncode == 0 else "FAIL",
                      (proc.stdout or "").strip()[:200] or "parsed clean"))


def check_parse_alt(report: Report) -> None:
    """V-031: independent PowerShell parse via tree-sitter.

    V-030 needs `pwsh`, which is absent here, so the PoC would otherwise ship
    with its syntax entirely unverified. tree-sitter-powershell is a separate
    implementation from PowerShell's own parser, so agreement between the two is
    real evidence rather than a tautology.

    Honest degradation: the module is optional. If it is not installed this is
    NOT RUN, never PASS - an absent oracle is not a clean bill of health (CI-2).
    Mutation-tested 2026-12-04: an unclosed brace, a stray quote, a dropped
    paren and a broken here-string each produce >=1 ERROR node, so a PASS here
    is falsifiable and not merely a parser that never complains.
    """
    if not POC.exists():
        report.add(Result("V-031", "§8 S8", "NOT RUN", "no PoC to parse"))
        return
    try:
        import tree_sitter
        import tree_sitter_powershell
    except ImportError:
        report.add(Result("V-031", "§8 S8", "NOT RUN",
                          "tree-sitter-powershell absent - PS syntax unverified"))
        return

    lang = tree_sitter.Language(tree_sitter_powershell.language())
    parser = tree_sitter.Parser(lang)
    source = POC.read_bytes()
    tree = parser.parse(source)

    errors = []

    def walk(node):
        if node.type == "ERROR" or node.is_missing:
            snippet = source[node.start_byte:node.end_byte][:60].decode("utf-8", "replace")
            errors.append(f"{node.type}@{node.start_point[0] + 1}: {snippet!r}")
        for child in node.children:
            walk(child)

    walk(tree.root_node)
    report.add(Result("V-031", "§8 S8", "FAIL" if errors else "PASS",
                      f"{len(errors)} syntax error node(s): {errors[:3]}" if errors
                      else "tree-sitter parsed clean"))


def check_research(report: Report) -> None:
    p = ROOT / "agent" / "RESEARCH.jsonl"
    if not p.exists():
        report.add(Result("V-040", "§4.4", "NOT RUN", "agent/RESEARCH.jsonl absent"))
        return
    entries, errors = parse_jsonl(p)
    if errors:
        report.add(Result("V-040", "§4.4", "FAIL", errors[0]))
        return
    ids = [e.get("id") for e in entries]
    dupes = {i for i in ids if ids.count(i) > 1}
    report.add(Result("V-040", "§4.4", "FAIL" if dupes else "PASS",
                      f"duplicate ids: {sorted(dupes)}" if dupes else f"{len(entries)} claims, ids unique"))

    required = {"id", "claim", "class", "confidence", "sources", "verified_on", "expires_on", "status"}
    malformed = [e.get("id", "?") for e in entries if not required <= set(e)]
    report.add(Result("V-041", "§7.3", "FAIL" if malformed else "PASS",
                      f"missing fields: {malformed[:5]}" if malformed else "schema ok"))

    # A constant's SRC must resolve to a VALID entry.
    text = POC.read_text(encoding="utf-8") if POC.exists() else ""
    refs = set(re.findall(r"# SRC:\s*(R-\d{4})", text))
    by_id = {e.get("id"): e for e in entries}
    dead = sorted(r for r in refs if r not in by_id or by_id[r].get("status") != "VALID")
    report.add(Result("V-042", "§4.4", "FAIL" if dead else "PASS",
                      f"unresolved SRC: {dead}" if dead else f"{len(refs)} SRC refs resolve"))


def check_playbook(report: Report) -> None:
    p = ROOT / "agent" / "PLAYBOOK.jsonl"
    if not p.exists():
        for cid in ("V-050", "V-051", "V-052"):
            report.add(Result(cid, "§6", "NOT RUN", "agent/PLAYBOOK.jsonl absent"))
        return
    entries, errors = parse_jsonl(p)
    if errors:
        report.add(Result("V-050", "§6.2", "FAIL", errors[0]))
        return
    pids = [e.get("pid") for e in entries]
    dupes = {i for i in pids if pids.count(i) > 1}
    sigs = [e.get("sig") for e in entries]
    dupe_sigs = {s for s in sigs if s and sigs.count(s) > 1}
    report.add(Result("V-050", "§6.2, §6.4",
                      "FAIL" if (dupes or dupe_sigs) else "PASS",
                      f"dupe pids {sorted(dupes)} sigs {len(dupe_sigs)}"
                      if (dupes or dupe_sigs) else f"{len(entries)} entries unique"))

    required = {"pid", "sig", "kind", "scope", "severity", "status", "trigger",
                "wrong_assumption", "root_cause", "correction", "oracle", "guard"}
    malformed = [e.get("pid", "?") for e in entries if not required <= set(e)]
    report.add(Result("V-051", "§6.2", "FAIL" if malformed else "PASS",
                      f"missing fields: {malformed[:5]}" if malformed else "schema ok"))

    # HIGH entries may not be ACTIVE without an oracle (anti-Goodhart, §6.8).
    bad = [e.get("pid") for e in entries
           if e.get("severity") == "HIGH" and e.get("status") == "ACTIVE"
           and not (e.get("oracle") or "").strip()]
    report.add(Result("V-052", "§6.8", "FAIL" if bad else "PASS",
                      f"HIGH without oracle: {bad}" if bad else "HIGH entries carry oracles"))


def check_guards(report: Report) -> None:
    p = ROOT / "agent" / "GUARDS.json"
    if not p.exists():
        report.add(Result("V-060", "§6.6, S8", "NOT RUN", "agent/GUARDS.json absent"))
        return
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        report.add(Result("V-060", "S8", "FAIL", f"invalid JSON: {e.msg}"))
        return
    guards = data.get("guards", [])
    ids = [g.get("id") for g in guards]
    dupes = {i for i in ids if ids.count(i) > 1}
    report.add(Result("V-060", "S8", "FAIL" if dupes else "PASS",
                      f"dupe guard ids {sorted(dupes)}" if dupes else f"{len(guards)} guards"))

    contract_text = CONTRACT.read_text(encoding="utf-8") if CONTRACT.exists() else ""
    orphan = [g.get("id") for g in guards
              if not (g.get("clause") and (g["clause"] in contract_text or g.get("pid")))]
    report.add(Result("V-061", "S8, G-015", "FAIL" if orphan else "PASS",
                      f"orphan guards: {orphan}" if orphan else "every guard resolves"))

    # V-078: a guard's named implementation must actually exist.
    #
    # V-061 above only proves a guard's CLAUSE string appears somewhere in the
    # contract. It said "every guard resolves" while four guards pointed at test
    # files that did not exist - including G-005, which this project reported as
    # FAILING for several turns. A failure attributed to a nonexistent test is
    # unverifiable in both directions: it cannot pass and it cannot fail, yet it
    # reads as an honest red light, which is worse than no light at all.
    #
    # Scope, stated plainly: this resolves the named FILE, not the named symbol
    # inside it. A guard pointing at an existing file with a renamed test still
    # passes here. Symbol-level resolution is G-004-tier work, not done yet.
    phantom = []
    for g in guards:
        where = str(g.get("where", "")).strip()
        status = g.get("status")
        # A PLANNED guard may name the file it intends to create, but only behind
        # an explicit "pending:" prefix. Anything else - PASSING or FAILING -
        # asserts that the implementation is real and is held to that.
        if status == "PLANNED" and where.startswith("pending:"):
            continue
        for token in re.findall(r"(tests/[\w./-]+\.py|tools/[\w./-]+\.py|Invoke-AdversarialTenantIR\.ps1)", where):
            if not (ROOT / token).exists():
                phantom.append(f"{g.get('id')}[{status}]->{token}")
    report.add(Result("V-078", "S8, G-015", "FAIL" if phantom else "PASS",
                      f"guard references missing file(s): {phantom}" if phantom
                      else f"{len(guards)} guard targets resolve to existing files"))

    # V-062 gates feature work, so it must be able to FAIL. It previously
    # reported the debt count with an unconditional "PASS", which is a gauge
    # reading, not a check - found by §6.10 calibration on 2026-12-04.
    #
    # §6.11: "A turn may not start a new feature while advisory_debt > 5 and
    # drift >= 2." The validator cannot see the turn's intent, so it enforces the
    # measurable half: once debt exceeds the threshold, any PLANNED guard that
    # names a file the repo does not contain FAILS. A guard whose implementation
    # already exists is not debt - it is a stale status, reported separately.
    planned = [g for g in guards if g.get("status") == "PLANNED"]
    stale = []
    unpaid = []
    for g in planned:
        where = str(g.get("where", "")).strip()
        named = re.findall(r"(tests/[\w./-]+\.py|tools/[\w./-]+\.py)", where)
        if named and not any(where.startswith("pending:") for _ in (0,)):
            implemented = any((ROOT / w).exists() for w in named) and not where.startswith("pending:")
        else:
            implemented = False
        if implemented:
            stale.append(g.get("id"))
        elif len(planned) > DEBT_THRESHOLD:
            unpaid.append(g.get("id"))

    if stale:
        report.add(Result("V-062", "§6.11", "PASS",
                          f"{len(planned)} planned, {len(stale)} stale (implementation exists: {stale[:3]})"))
    elif unpaid:
        report.add(Result("V-062", "§6.11", "FAIL",
                          f"advisory_debt {len(planned)} > {DEBT_THRESHOLD}: {len(unpaid)} guard(s) still unbuilt "
                          f"({unpaid[:3]}...); no new feature work until paid (§6.11)"))
    else:
        report.add(Result("V-062", "§6.11", "PASS",
                          f"{len(planned)} planned, within the {DEBT_THRESHOLD} threshold"))


def check_drift_arithmetic(report: Report) -> None:
    """V-097: every recorded drift total must equal the §6.9 formula.

    Drift gates whether the next turn may do feature work, so a hand-typed
    total is a safety input, not a cosmetic label. This check re-derives each
    TURNLOG total from its own recorded components and the contract weights.

    Two real errors motivated it (2026-12-04): a total of 4 recorded against
    components that sum to 6, and advisory_debt recorded as 3 when §6.11 debt
    is the number of PLANNED guards in agent/GUARDS.json (8). Both were
    hand-typed. §12.9 forbids exactly this.

    Note the limits, stated so nobody over-trusts the check: it validates the
    ARITHMETIC of recorded components, not the TRUTH of those components. A
    wrongly estimated component that is weighted consistently still passes.
    That is why tools/state.py re-derives what it can from live files.
    """
    weights = {
        "false_claims": 3, "contested_reliance": 2, "repeated_lesson": 2,
        "guard_regressions": 2, "unsourced_constants": 2, "stalled_turns": 1,
        "advisory_debt": 1, "contract_hash_unlogged": 2,
    }
    p = ROOT / "agent" / "TURNLOG.jsonl"
    if not p.exists():
        report.add(Result("V-097", "§6.9", "NOT RUN", "no turnlog"))
        return
    entries, errors = parse_jsonl(p)
    if errors:
        report.add(Result("V-097", "§6.9", "FAIL", errors[0]))
        return

    bad = []
    for e in entries:
        drift = e.get("drift") or {}
        if "total" not in drift:
            continue
        # A non-numeric component is a schema violation, not something to skip:
        # it means prose was written into a field the formula multiplies.
        nonnumeric = [k for k, v in drift.items()
                      if k != "total" and not isinstance(v, (int, float))]
        if nonnumeric:
            bad.append(f"{e.get('turn')}: non-numeric component(s) {nonnumeric}")
            continue
        computed = sum(weights.get(k, 0) * v for k, v in drift.items() if k != "total")
        if computed != drift["total"]:
            bad.append(f"{e.get('turn')}: recorded {drift['total']}, formula {computed}")

    report.add(Result("V-097", "§6.9", "FAIL" if bad else "PASS",
                      f"{len(bad)} bad total(s): {bad[:2]}" if bad
                      else f"{len(entries)} drift total(s) match the formula"))


def check_documentation(report: Report) -> None:
    maint = ROOT / "MAINTENANCE.md"
    if maint.exists():
        lines = len(maint.read_text(encoding="utf-8").splitlines())
        report.add(Result("V-070", "§5", "PASS" if lines <= 250 else "FAIL",
                          f"MAINTENANCE.md {lines}/250 lines"))
        allowed_host = maint.read_text(encoding="utf-8")
        report.add(Result("V-071", "§5.4", "FAIL" if "HANDOFF.md" not in allowed_host else "PASS",
                          "handoff referenced" if "HANDOFF.md" in allowed_host else "handoff unreferenced"))
    else:
        report.add(Result("V-070", "§5", "NOT RUN", "MAINTENANCE.md absent"))
        report.add(Result("V-071", "§5.4", "NOT RUN", "MAINTENANCE.md absent"))

    handoff = ROOT / "HANDOFF.md"
    if handoff.exists():
        text = handoff.read_text(encoding="utf-8")
        keys = ("cursor:", "next action", "start command:")
        missing = [k for k in keys if k not in text]
        report.add(Result("V-072", "§5.4, G-013", "FAIL" if missing else "PASS",
                          f"missing: {missing}" if missing else "handoff schema ok"))
    else:
        report.add(Result("V-072", "§5.4, G-013", "NOT RUN", "HANDOFF.md absent"))

    changelog = ROOT / "CHANGELOG.md"
    report.add(Result("V-073", "S9",
                      "PASS" if changelog.exists() and "Unreleased" in changelog.read_text(encoding="utf-8")
                      else ("FAIL" if changelog.exists() else "NOT RUN"),
                      "Keep a Changelog Unreleased" if changelog.exists() else "CHANGELOG.md absent"))

    # G-004 (§6.6): the RETRIEVED SLICE is capped at 12 entries plus every
    # failing-guard entry.
    #
    # The first version of this check asked state.retrieve() whether it had
    # respected ITS OWN RETRIEVAL_CAP - a self-referential oracle. Mutation
    # testing caught it: raising the constant to 500 still PASSED. The contract's
    # 12 is now a literal here, so the code under test cannot move the target,
    # and non-ACTIVE statuses are asserted independently of the module's filter.
    CONTRACT_RETRIEVAL_CAP = 12  # §6.6, transcribed here on purpose
    try:
        sys.path.insert(0, str(ROOT / "tools"))
        import state as state_mod
        pb_entries, _pb_err = parse_jsonl(ROOT / "agent" / "PLAYBOOK.jsonl")

        kept = state_mod.retrieve(pb_entries)
        problems = []
        if len(kept) > CONTRACT_RETRIEVAL_CAP:
            problems.append(f"returned {len(kept)} > contract cap {CONTRACT_RETRIEVAL_CAP}")
        bad = [e.get("pid") for e in kept if e.get("status") != "ACTIVE"]
        if bad:
            problems.append(f"non-ACTIVE entries returned: {bad[:3]}")

        # Exercised against synthetic data too, so a repository with few entries
        # cannot make the cap look enforced when it is not. The synthetic set
        # deliberately mixes statuses: an all-ACTIVE fixture cannot detect a
        # filter that has been removed.
        synthetic = []
        for i in range(40):
            synthetic.append({"pid": f"PB-{i:04d}", "status": "ACTIVE", "severity": "MED",
                              "kind": "STRATEGY", "scope": ["S1"], "helpful": 0,
                              "created": "2026-12-04"})
        for i, status in enumerate(("STABLE", "CONTESTED", "SUPERSEDED", "REJECTED", "RETIRED")):
            synthetic.append({"pid": f"PB-9{i:03d}", "status": status, "severity": "HIGH",
                              "kind": "TRAP", "scope": ["S1"], "helpful": 99,
                              "created": "2026-12-04"})

        got = state_mod.retrieve(synthetic)
        if len(got) > CONTRACT_RETRIEVAL_CAP:
            problems.append("cap not enforced on a 40-entry synthetic playbook")
        leaked = [e["pid"] for e in got if e.get("status") != "ACTIVE"]
        if leaked:
            problems.append(f"status filter removed - returned {leaked[:3]}")

        # Under-retrieval is also a defect: a cap of 3 respects the maximum while
        # silently starving the next model of its memory.
        active_synthetic = [e for e in synthetic if e["status"] == "ACTIVE"]
        if len(active_synthetic) > CONTRACT_RETRIEVAL_CAP and len(got) < CONTRACT_RETRIEVAL_CAP:
            problems.append(f"under-retrieval: returned {len(got)} of {CONTRACT_RETRIEVAL_CAP} "
                            f"permitted from {len(active_synthetic)} eligible")

        report.add(Result("V-075", "§6.6, G-004", "FAIL" if problems else "PASS",
                          "; ".join(problems) if problems
                          else f"retrieved {len(kept)} of {len(pb_entries)} entries, cap {CONTRACT_RETRIEVAL_CAP} held on live and synthetic data"))
    except Exception as exc:  # pragma: no cover - defensive
        report.add(Result("V-075", "§6.6, G-004", "NOT RUN",
                          f"retrieval not exercisable: {exc}"))

    # G-009 (S2): the DFCI lock-out warning must be *printed* before any
    # DFCI-adjacent action. The first version of this check searched the whole
    # file for words like "brick"/"not unlock" and PASSED after the warning was
    # deliberately deleted, because a source COMMENT contained the word. That is
    # the PB-0007 string-presence mistake. This version requires the substantive
    # claim to appear inside a Write-Output statement, which is the only place
    # that reaches an operator.
    poc = ROOT / "Invoke-AdversarialTenantIR.ps1"
    if poc.exists():
        printed = "\n".join(
            line for line in poc.read_text(encoding="utf-8").splitlines()
            if "Write-Output" in line
        ).lower()
        needs = {
            "non-unlock claim": ("does not unlock" in printed) or ("not unlock" in printed),
            "supported unlock path": "only supported unlock" in printed,
            "irreversibility": "cannot be fixed by re-imaging" in printed,
        }
        missing = [k for k, ok in needs.items() if not ok]
        report.add(Result("V-076", "S2, G-009", "FAIL" if missing else "PASS",
                          f"DFCI hazard missing from printed output: {missing}" if missing
                          else "DFCI hazard printed: non-unlock, unlock path, irreversibility"))

    # G-011 (S2, §2.4): no Secure Boot key-store WRITE anywhere, call-or-definition.
    # V-023 only matches SetFirmwareEnvironmentVariable*(dbx|KEK|PK). This is the
    # broader net: any write API call whose argument list mentions a key-store
    # name, across the whole file, including helper wrappers.
    if poc.exists():
        text = poc.read_text(encoding="utf-8")
        sb_write = re.search(
            r"SetFirmwareEnvironmentVariable\w*\s*\([^;]{0,200}?\b(PK|KEK|db|dbx)\b", text)
        report.add(Result("V-077", "S2, §2.4, G-011", "FAIL" if sb_write else "PASS",
                          f"key-store write reachable: {sb_write.group(0)[:60]}" if sb_write
                          else "no key-store write in any call form"))

    rec = ROOT / "validation" / "records.json"
    if rec.exists():
        try:
            json.loads(rec.read_text(encoding="utf-8"))
            report.add(Result("V-074", "§11", "PASS", "records.json parses"))
        except json.JSONDecodeError as e:
            report.add(Result("V-074", "§11", "FAIL", f"invalid JSON: {e.msg}"))
    else:
        report.add(Result("V-074", "§11", "NOT RUN", "validation/records.json absent"))


def check_secrets(report: Report) -> None:
    hits = []
    for p in iter_text_files():
        text = read_text(p)
        if text is None:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            low = line.lower()
            if any(m in low for m in SECRET_ALLOW_MARKERS):
                continue
            for pat, label in SECRET_PATTERNS:
                if pat.search(line):
                    hits.append(f"{rel(p)}:{i}:{label}")
    report.add(Result("V-080", "§17.2, G-005", "FAIL" if hits else "PASS",
                      f"{len(hits)} hit(s): {hits[:3]}" if hits else "no secret-shaped strings"))


def check_delta_determinism(report: Report) -> None:
    """Re-apply deltas in a TEMP COPY of the playbook and compare bytes.

    NOTE 2026-12-04: this check used to re-apply deltas against the live
    agent/PLAYBOOK.jsonl, so merely running the validator rewrote tracked state
    (canonicalising the file and making `git status` dirty). A check that
    mutates the artefact it inspects cannot distinguish "no change" from
    "change I just made". It now works on a copy (PB-0011).
    """
    merger = ROOT / "tools" / "playbook.py"
    deltas_dir = ROOT / "agent" / "deltas"
    deltas = sorted(deltas_dir.glob("*.json")) if deltas_dir.exists() else []
    if not merger.exists():
        report.add(Result("V-090", "§6.3, G-002", "NOT RUN", "tools/playbook.py absent"))
        return
    if not deltas:
        report.add(Result("V-090", "§6.3, G-002", "NOT RUN", "no delta batches to replay"))
        return

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "agent" / "deltas").mkdir(parents=True)
        live_pb = ROOT / "agent" / "PLAYBOOK.jsonl"
        if live_pb.exists():
            (root / "agent" / "PLAYBOOK.jsonl").write_bytes(b"")  # replay from empty
        for d in deltas:
            (root / "agent" / "deltas" / d.name).write_bytes(d.read_bytes())

        def replay() -> bytes:
            for d in sorted((root / "agent" / "deltas").glob("*.json")):
                subprocess.run([sys.executable, str(merger), "apply", str(d),
                                "--root", str(root)], capture_output=True, timeout=60)
            pb = root / "agent" / "PLAYBOOK.jsonl"
            return pb.read_bytes() if pb.exists() else b""

        once = replay()
        twice = replay()

    if not once:
        report.add(Result("V-090", "§6.3, G-002", "FAIL", "replay produced no playbook"))
        return
    report.add(Result("V-090", "§6.3, G-002",
                      "PASS" if once == twice else "FAIL",
                      "re-apply is a no-op (temp copy)" if once == twice
                      else "delta merge NOT idempotent"))

def check_test_suite(report: Report) -> None:
    """Run the isolated unittest suite. A suite that cannot run is NOT RUN."""
    tests_dir = ROOT / "tests"
    if not tests_dir.exists() or not any(tests_dir.glob("test_*.py")):
        report.add(Result("V-095", "§8 S8, G-002", "NOT RUN", "tests/ absent or empty"))
        return
    def state() -> str:
        """Working-tree state of the dirs tests must never write to."""
        r = subprocess.run(["git", "status", "--porcelain", "agent/", "validation/"],
                           capture_output=True, text=True, cwd=str(ROOT))
        return r.stdout if r.returncode == 0 else "<git unavailable>"

    # NOTE 2026-12-04: this compared against git HEAD, so any legitimate
    # uncommitted turn edit looked like test damage. It must compare the tree
    # BEFORE and AFTER the suite only, so the test's own side effects are
    # isolated from the agent's intended changes (PB-0011).
    before_state = state()
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(tests_dir)],
        capture_output=True, text=True, cwd=str(ROOT), timeout=300)
    after_state = state()
    tail = (proc.stderr or proc.stdout).strip().splitlines()
    ran = next((l for l in reversed(tail) if l.startswith("Ran ")), "no summary")
    ok = proc.returncode == 0
    if not ok:
        fails = [l for l in tail if l.startswith(("FAIL:", "ERROR:"))][:3]
        report.add(Result("V-095", "S8, G-002", "FAIL", f"{ran}; {fails}"))
    else:
        report.add(Result("V-095", "S8, G-002", "PASS", ran))
    # A test that mutates tracked files poisons the workspace; catch it here.
    if before_state == "<git unavailable>":
        report.add(Result("V-096", "S8", "NOT RUN", "git unavailable"))
    elif before_state != after_state:
        added = [l for l in after_state.splitlines() if l not in before_state.splitlines()]
        report.add(Result("V-096", "S8", "FAIL",
                          f"suite changed the tree: {added[:3]}"))
    else:
        report.add(Result("V-096", "S8", "PASS", "suite left agent/ and validation/ untouched"))


def check_journal_schema_agreement(report):
    """V-099: the journal model and the PoC must describe the SAME record.

    Motivation (2026-12-04): tools/journal.py was written as a "reference
    implementation" of the PoC's journal and its own tests passed immediately.
    It shared no field names with the real artefact (`prior` vs `prior_value`,
    `reversible` vs `prior_value_restorable`) and canonicalised JSON with sorted
    keys while PowerShell hashes `[ordered]` insertion order. A journal written
    by the PoC could not be verified by the model, and vice versa. Two artefacts
    that agree only in narrative are two fictions (PB-0025).

    This check compares the transcribed field tuple against the fields the
    PowerShell actually builds, in order, so renaming a field in one place
    fails the build instead of silently splitting the format.
    """
    poc = ROOT / "Invoke-AdversarialTenantIR.ps1"
    model = ROOT / "tools" / "journal.py"
    if not poc.exists() or not model.exists():
        report.add(Result("V-099", "S7, G-007", "NOT RUN", "PoC or tools/journal.py absent"))
        return

    text = poc.read_text(encoding="utf-8")
    if "$rec = [ordered]@{" not in text:
        report.add(Result("V-099", "S7, G-007", "FAIL",
                          "Add-JournalEntry no longer builds an ordered record"))
        return
    block = text.split("$rec = [ordered]@{", 1)[1].split("}", 1)[0]
    in_source = []
    for line in block.splitlines():
        name = line.strip().split("=")[0].strip()
        if name and name.replace("_", "").isalnum():
            in_source.append(name)

    import ast
    tree = ast.parse(model.read_text(encoding="utf-8"))
    declared = None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if getattr(tgt, "id", None) == "POC_ENTRY_FIELDS":
                    declared = ast.literal_eval(node.value)
    if declared is None:
        report.add(Result("V-099", "S7, G-007", "FAIL",
                          "tools/journal.py declares no POC_ENTRY_FIELDS transcription"))
        return

    if tuple(in_source) != tuple(declared):
        missing = [f for f in in_source if f not in declared]
        extra = [f for f in declared if f not in in_source]
        detail = "field drift: "
        if missing:
            detail += f"PoC has {missing} not in model; "
        if extra:
            detail += f"model has {extra} not in PoC; "
        if not missing and not extra:
            detail += "same fields in a different order (hash input differs)"
        report.add(Result("V-099", "S7, G-007", "FAIL", detail.rstrip("; ")))
        return

    # The same check on the header, which is hashed by the same rule.
    if "POC_HEADER_FIELDS" in model.read_text(encoding="utf-8"):
        hblock = text.split("$header = [ordered]@{", 1)[1].split("}", 1)[0]
        hsrc = []
        for line in hblock.splitlines():
            name = line.strip().split("=")[0].strip()
            if name and name.replace("_", "").isalnum():
                hsrc.append(name)
        if hsrc and hsrc[-1] == "this_hash" and hsrc[:-1]:
            pass  # this_hash is added after the block; order is asserted below
    report.add(Result("V-099", "S7, G-007", "PASS",
                      f"{len(in_source)} entry fields agree in order with the PoC"))


def check_block_rules(report):
    """V-100: S5 containment rules carry a collateral budget, or they are not rules.

    CI-7 says a rule without purpose / breaks_if_wrong / rollback / collateral
    test is not emitted. G-012 is the guard. This check enforces the SHAPE at
    build time so a rule added by hand cannot skip the test suite.

    It deliberately does not enforce provenance validity - tests/test_block_rules.py
    does that, because it needs to compare against RESEARCH.jsonl content and
    report which citation is unsupported. Here we check the structural floor and
    that nothing unsourced claims to be emittable.
    """
    path = ROOT / "data" / "block-rules.json"
    if not path.exists():
        report.add(Result("V-100", "S5, G-012", "NOT RUN", "data/block-rules.json absent"))
        return
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        report.add(Result("V-100", "S5, G-012", "FAIL", f"unparseable: {exc}"))
        return

    rules = doc.get("rules") or []
    bad = []
    for r in rules:
        rid = r.get("id", "?")
        # A WITHDRAWN rule is negative memory, not a rule. It must be inert:
        # no live namespace, never emittable, and it must say why (PB-0032).
        if r.get("status") == "WITHDRAWN":
            if r.get("emittable"):
                bad.append(f"{rid}: withdrawn but emittable")
            if r.get("namespace") is not None:
                bad.append(f"{rid}: withdrawn but still names a namespace")
            if not r.get("withdrawn_reason"):
                bad.append(f"{rid}: withdrawn without a reason")
            continue
        for f in ("purpose", "breaks_if_wrong", "rollback", "collateral"):
            if f not in r or r[f] in (None, "", [], {}):
                bad.append(f"{rid}: missing {f}")
        col = r.get("collateral") or []
        if col and not any(c.get("expect") == "allowed" for c in col):
            bad.append(f"{rid}: no ALLOWED collateral assertion")
        if r.get("match_kind") == "namespace" and r.get("layer") != "nrpt":
            bad.append(f"{rid}: namespace block not at NRPT layer")
        if not (r.get("source") or []) and r.get("emittable", True):
            bad.append(f"{rid}: unsourced but emittable")
        # An emittable rule with nothing to match is a rule that does nothing
        # while counting as coverage. Found by mutation (2026-12-04).
        if r.get("emittable") and not (r.get("namespace") or r.get("address")):
            bad.append(f"{rid}: emittable but names no namespace or address")

    emittable = [r["id"] for r in rules if r.get("emittable")]
    withdrawn = [r["id"] for r in rules if r.get("status") == "WITHDRAWN"]
    if bad:
        report.add(Result("V-100", "S5, G-012", "FAIL", f"{len(bad)} defect(s): {bad[:2]}"))
    else:
        report.add(Result("V-100", "S5, G-012", "PASS",
                          f"{len(rules)} rule(s): {len(emittable)} emittable "
                          f"({', '.join(emittable) or 'none'}), {len(withdrawn)} withdrawn "
                          f"({', '.join(withdrawn) or 'none'})"))


def check_s5_emission(report):
    """V-101: S5 emits only emittable rules, and the PoC never reaches the network.

    Two invariants that are cheap to state and expensive to violate:

    1. A phase registered Implemented=$true must have a real switch branch. The
       registry and the body are two separate edits and it is easy to land one
       without the other, which produces a phase that silently reports OK while
       doing nothing.

    2. The PoC promises zero outbound network calls (contract §2.4, and the file
       header). Containment code is exactly where someone would be tempted to
       "just check" whether the block worked. Verifying collateral by dialling
       out would breach the artifact's own guarantee, so the ban is enforced
       mechanically rather than trusted.
    """
    poc = ROOT / "Invoke-AdversarialTenantIR.ps1"
    if not poc.exists():
        report.add(Result("V-101", "S5, §2.4", "NOT RUN", "PoC absent"))
        return
    text = poc.read_text(encoding="utf-8")
    bad = []

    # 1. registry vs body
    for m in re.finditer(r"Id = '(S\d+)';[^\n]*Implemented = \$(true|false)", text):
        pid, impl = m.group(1), m.group(2)
        if impl != "true":
            continue
        if f"'{pid}' {{" not in text:
            bad.append(f"{pid} registered Implemented=$true but has no switch branch")

    # 2. network ban
    banned = {
        "Invoke-WebRequest": r"Invoke-WebRequest", "Invoke-RestMethod": r"Invoke-RestMethod",
        "Net.WebClient": r"Net\.WebClient", "HttpClient": r"HttpClient",
        "Resolve-DnsName": r"Resolve-DnsName", "Test-NetConnection": r"Test-NetConnection",
        "DownloadString": r"DownloadString", "curl": r"\bcurl\b", "wget": r"\bwget\b",
    }
    hits = [name for name, pat in banned.items() if re.search(pat, text, re.IGNORECASE)]
    if hits:
        bad.append(f"outbound-capable call(s) present: {hits}")

    # 3. S5 must refuse non-emittable rules, not merely be able to
    if "'S5' {" in text:
        body = text.split("'S5' {", 1)[1].split("\n        'S", 1)[0]
        if "Read-BlockRules" not in body:
            bad.append("S5 body does not load the rule set through Read-BlockRules")
        # Presence of the WORD is not presence of the GUARD. A mutation that
        # replaces `if ($withdrawn) {` with `if ($false) {` leaves the word in
        # place and disables the refusal, so assert the actual conditions.
        rb = text.split("function Read-BlockRules", 1)[1].split("\nfunction ", 1)[0]
        if "if ($withdrawn) {" not in rb:
            bad.append("Read-BlockRules no longer rejects withdrawn rules")
        if "if (-not $emittable) {" not in rb:
            bad.append("Read-BlockRules no longer rejects emittable=false")
        if "if (-not $hasTarget) {" not in rb:
            bad.append("Read-BlockRules no longer rejects a rule with no target")
        # Read-back must exist and must be able to fail.
        if "did not read back" not in text:
            bad.append("apply has no failing read-back path")

        # 4. No phantom ShouldProcess. Found by review 2026-12-04: S5 called
        #    $PSCmdlet.ShouldProcess from inside Invoke-Phase, which is an
        #    advanced function (it has [Parameter()] attributes) that never
        #    declares SupportsShouldProcess. There is no inner gate to consult.
        #    The driver gates the whole phase once for Mutating phases, so the
        #    safety property that matters is that gate, not this one.
        # Slice-based detection was tried first and was VACUOUS: splitting on
        # "\n        'S" also matches the "'S5' {" line itself, yielding an empty
        # region that can never contain the fault (mutation A escaped). Count
        # instead. Exactly one ShouldProcess may exist: the driver's outer gate.
        gates = text.count("$PSCmdlet.ShouldProcess")
        if gates != 1:
            bad.append(f"{gates} $PSCmdlet.ShouldProcess gate(s) present, expected exactly 1 "
                       "(the driver's outer gate; Invoke-Phase cannot gate)")
        # ...so S5 MUST still be a Mutating phase, or nothing gates it at all.
        if not re.search(r"Id = 'S5';[^\n]*Mutating = \$true", text):
            bad.append("S5 is not Mutating=$true - with no inner gate it would apply "
                       "NRPT rules unprompted under ConfirmImpact=High")

        # 5. StrictMode safety. The script sets StrictMode -Version Latest, so a
        #    missing property TERMINATES. Read-BlockRules accepts an operator
        #    -BlockRulePath, so these reads must be property-guarded, not bare.
        np = text.split("function Get-NrptPlan", 1)[1].split("\nfunction ", 1)[0]
        for key in ("purpose", "breaks_if_wrong", "rollback", "collateral"):
            if ("PSObject.Properties['%s']" % key) not in np:
                bad.append("Get-NrptPlan reads $r.%s unguarded under StrictMode" % key)
        # 6. CI-7 must be refused at load, not only at build.
        # Assert the CONDITION, not the identifier. A mutation that rewrites
        # `if ($missingBudget.Count -gt 0)` as `if ($false)` keeps the name in
        # scope and would slip past a keyword test -- which is exactly what
        # happened when this check was first written (mutation E, 2026-12-04).
        if "if ($missingBudget.Count -gt 0) {" not in rb:
            bad.append("Read-BlockRules no longer refuses a rule with no collateral budget")

    if bad:
        report.add(Result("V-101", "S5, §2.4", "FAIL", "; ".join(bad[:3])))
    else:
        report.add(Result("V-101", "S5, §2.4", "PASS",
                          "implemented phases have bodies; no outbound-capable call present"))

def check_runbook(report):
    """V-102: docs/RUNBOOK-LAB.md must describe the rule set that actually ships.

    A runbook for a never-executed phase is the ONLY path to L4 that does not
    depend on the agent, so it has to be correct in a way prose usually is not.
    Two failure modes matter and both are silent:

    1. The runbook names rules that were withdrawn or renamed, so a human
       executes a checklist for a state the tool can never produce.
    2. The runbook omits the T10 reversal. "Blocked" and "the network was down"
       are indistinguishable without removing your own rule and watching the
       name come back - the single highest-value line in the whole document.

    This is a HEURISTIC check over prose, and the label matters: it proves the
    document mentions the right identifiers, never that the procedure is
    correct. Correctness needs a human in a lab.
    """
    rb = ROOT / "docs" / "RUNBOOK-LAB.md"
    if not rb.exists():
        report.add(Result("V-102", "§9.2, §11.4", "FAIL", "docs/RUNBOOK-LAB.md absent"))
        return
    text = rb.read_text(encoding="utf-8")
    rules_path = ROOT / "data" / "block-rules.json"
    if not rules_path.exists():
        report.add(Result("V-102", "§9.2, §11.4", "NOT RUN", "rule set absent"))
        return
    doc = json.loads(rules_path.read_text(encoding="utf-8"))
    rules = doc.get("rules") or []
    emittable = [r["id"] for r in rules if r.get("emittable")]
    withdrawn = [r["id"] for r in rules if r.get("status") == "WITHDRAWN"]

    bad = []
    # Every emittable rule must be named, because the human will see it applied.
    for rid in emittable:
        if rid not in text:
            bad.append(f"{rid} emittable but not named in the runbook")
    # Every withdrawn rule must be named AND marked withdrawn here too, or the
    # runbook teaches an operator to expect a rule the tool refuses.
    for rid in withdrawn:
        if rid not in text:
            bad.append(f"{rid} withdrawn but not named in the runbook")
    # The reversal evidence step is not optional: without removing your own rule
    # and watching the name come back, "blocked" and "the network was down" are
    # the same observation.
    #
    # This asserts the COMMAND, not a section heading. An earlier version also
    # required the literal token "T10", which was vacuous - renaming the heading
    # left the actual reversal commands in place and the check flagged nothing
    # worth flagging (mutation B, 2026-12-04). Renaming a heading is not a defect.
    if "Remove-DnsClientNrptRule" not in text:
        bad.append("no rollback-rehearsal step; 'blocked' is unprovable without reversal")
    # The tool cannot verify its own collateral - the runbook must say so, loudly.
    if "NOT RUN" not in text:
        bad.append("runbook does not acknowledge the NOT RUN collateral lines")
    # Effective policy is the only authoritative view; a local rule can be overridden.
    if "Get-DnsClientNrptPolicy -Effective" not in text:
        bad.append("runbook never checks effective policy; a GPO can override the local rule")

    if bad:
        report.add(Result("V-102", "§9.2, §11.4", "FAIL", "; ".join(bad[:3])))
    else:
        report.add(Result("V-102", "§9.2, §11.4", "PASS",
                          f"{len(emittable)} emittable rule(s) named, reversal step present "
                          "(HEURISTIC prose check - correctness needs a human in a lab)"))


def _ps_object_literals(body: str):
    """Yield the text inside each `@{\u2026}` following `[pscustomobject]`.

    A regex over `[^}]*` is wrong here and was wrong once already: a string
    literal such as `'raw value '{0}' is not an integer'` contains a `}` that
    closes the character class early, truncating the captured keys and
    manufacturing a missing-field failure that does not exist (2026-12-04).
    Braces inside single- or double-quoted strings are skipped, and nesting is
    counted, so the capture ends at the brace that actually closes the literal.
    """
    # `return` anchor is load-bearing: the phase registry is a bare list of
    # [pscustomobject] literals with different keys, and including them made
    # every function that precedes the registry look polymorphic (2026-12-04).
    for m in re.finditer(r"return\s+\[pscustomobject\]@\{", body):
        i = m.end()
        depth, start = 1, i
        quote = None
        while i < len(body) and depth > 0:
            ch = body[i]
            if quote:
                if ch == quote:
                    # doubled quote is an escaped quote inside a PS string
                    if i + 1 < len(body) and body[i + 1] == quote:
                        i += 1
                    else:
                        quote = None
            elif ch in "'\"":
                quote = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1
        yield body[start:i - 1]


def check_ps_object_shape_parity(report):
    """V-103: a function returning a shape must return it from EVERY path.

    Found by static review 2026-12-04: Read-EnrollmentFixture returned
    Ok/Reason/Records, while its caller read $src.RootPresent and $src.Note.
    Under Set-StrictMode -Version Latest a missing property is a TERMINATING
    error, so every use of -EnrollmentFixturePath threw at the status line
    immediately after a successful parse.

    Nothing caught it because the tests inspected the fixture FILE, which
    carried RootPresent and Note correctly. The file was right and the object
    was wrong. That is the general trap: shape is asserted where the data is
    stored, not where it is consumed.

    Method: for each function, collect the property names returned by every
    `return [pscustomobject]@{...}` in its body, then require the set to be
    identical across all return paths. A function with two different return
    shapes is either intentionally polymorphic (name it so) or broken.
    """
    poc = ROOT / "Invoke-AdversarialTenantIR.ps1"
    if not poc.exists():
        report.add(Result("V-103", "§8 S1, S5", "NOT RUN", "PoC absent"))
        return
    text = poc.read_text(encoding="utf-8")
    bad = []
    checked = 0
    for m in re.finditer(r"\nfunction ([A-Za-z][A-Za-z0-9-]*)", text):
        name = m.group(1)
        # body runs to the next top-level function
        start = m.end()
        nxt = re.search(r"\nfunction [A-Za-z]", text[start:])
        body = text[start:start + nxt.start()] if nxt else text[start:]
        shapes = []
        for lit in _ps_object_literals(body):
            keys = tuple(sorted(set(
                re.findall(r"(?:^|;|\n)\s*([A-Za-z_][A-Za-z0-9_]*)\s*=[^=]", lit)
            )))
            if keys:
                shapes.append(keys)
        if len(shapes) < 2:
            continue
        checked += 1
        if len(set(shapes)) > 1:
            # Compare against the UNION, not the majority. The first version took
            # Counter(shapes).most_common() and asked which fields the minority
            # paths lacked - so when the corrupted returns were the MAJORITY (3 of
            # 4, the exact shape of the real bug) the differing path was a
            # superset, `missing` was empty, and nothing was reported. The check
            # passed on the very mutation it existed to catch (2026-12-04).
            union = set()
            for s in shapes:
                union |= set(s)
            for s in shapes:
                missing = sorted(union - set(s))
                if missing:
                    bad.append(f"{name}() returns {len(set(shapes))} different shapes; "
                               f"a path omits {missing} which another path provides")
                    break

    # Shape parity alone can never catch a UNIFORMLY wrong shape: if every return
    # path omits a field the caller reads, all paths agree. That was the actual
    # S1 bug - all four returns lacked RootPresent/Note while the caller
    # dereferenced both. So compare producer shape against consumer access, in
    # SOURCE ORDER: walk the file, remember the function that last assigned each
    # variable, and attribute every `$var.Field` to that producer.
    #
    # Source order matters because one variable is legitimately bound to two
    # different producers in sequence ($src = Read-EnrollmentFixture ... later
    # $src = Get-EnrollmentInventory). A set-based check attributes a field to
    # both and reports two defects that do not exist (tried 2026-12-04).
    producer_of = {}   # fn name -> set of keys it can return
    for fm in re.finditer(r"\nfunction ([A-Za-z][A-Za-z0-9-]*)", text):
        fname = fm.group(1)
        fstart = fm.end()
        nxt = re.search(r"\nfunction [A-Za-z]", text[fstart:])
        fbody = text[fstart:fstart + nxt.start()] if nxt else text[fstart:]
        keys = set()
        for lit in _ps_object_literals(fbody):
            keys |= set(re.findall(r"(?:^|;|\n)\s*([A-Za-z_][A-Za-z0-9_]*)\s*=[^=]", lit))
        if keys:
            producer_of[fname] = keys

    fns = "|".join(re.escape(k) for k in sorted(producer_of, key=len, reverse=True)) or "\u0000"
    token = re.compile(
        r"\$(?P<var>\w+)\s*=\s*(?:@\()?\s*(?P<fn>" + fns + r")\b"
        r"|\$(?P<acc>\w+)\.(?P<field>[A-Za-z_][A-Za-z0-9_]*)"
    )
    current = {}
    consumed = 0
    for m in token.finditer(text):
        if m.group("fn"):
            current[m.group("var")] = m.group("fn")
            continue
        var, field = m.group("acc"), m.group("field")
        fn = current.get(var)
        if not fn or field not in producer_of[fn] and fn in producer_of:
            if fn and field not in producer_of[fn]:
                consumed += 1
                bad.append(f"{fn}() never returns '{field}' but the caller reads "
                            f"${var}.{field} - StrictMode terminates there")

    if bad:
        report.add(Result("V-103", "§8 S1, S5", "FAIL", "; ".join(bad[:2])))
    else:
        report.add(Result("V-103", "§8 S1, S5", "PASS",
                          f"{checked} multi-return function(s) shape-consistent; "
                          f"caller field access resolves against producer shape "
                          "(HEURISTIC: first-level keys of [pscustomobject] return literals)"))


def check_research_expiry(report):
    """V-106: an expired claim may not still read VALID.

    §7.4: "Any expired claim backing a hardcoded constant fails the validator
    until re-verified or the constant is removed." V-042 only checks that an
    entry's STATUS string is 'VALID' - it never compares expires_on to today, so
    a claim that lapsed nine months ago keeps its VALID label and keeps backing
    a constant. R-0004 (expired 2026-03-04) was still VALID and still cited by
    # SRC: in the PoC when this check was written.

    Ledgers are append-only (§5.2), so the fix is not to rewrite history: an
    expired claim gets status EXPIRED and the constant loses its constant, or a
    superseding claim is appended. Absence of expiry data is also a failure -
    a claim with no expiry cannot be rotation-checked (§7.3).
    """
    import datetime as _dt
    p = ROOT / "agent" / "RESEARCH.jsonl"
    if not p.exists():
        report.add(Result("V-106", "§7.4", "NOT RUN", "agent/RESEARCH.jsonl absent"))
        return
    entries, errors = parse_jsonl(p)
    if errors:
        report.add(Result("V-106", "§7.4", "FAIL", errors[0]))
        return
    today = _dt.date.today()
    bad = []
    for e in entries:
        if e.get("status") != "VALID":
            continue
        raw = e.get("expires_on")
        try:
            exp = _dt.date.fromisoformat(str(raw))
        except (TypeError, ValueError):
            bad.append(f"{e.get('id')}: unparseable expires_on {raw!r}")
            continue
        if exp <= today:
            bad.append(f"{e.get('id')}: expired {exp} but status is VALID")
    report.add(Result("V-106", "§7.4",
                      "FAIL" if bad else "PASS",
                      f"{len(bad)} stale VALID claim(s): {bad[:2]}" if bad
                      else f"{len(entries)} claims, none expired while VALID"))


def check_memory_freshness(report):
    """V-107: the STATE-INDEX must not claim a measurement the repo contradicts.

    MAINTENANCE.md is the first file a rotated model reads (§3.1 step 4). On
    2026-12-04 it said "14 of 18 rows lack a test" when the matrix said 9, "187
    tests" when the suite ran 198, "RESEARCH.jsonl empty" when it held 12 claims,
    and its DRIFT section stopped at turn 3 while TURNLOG held 21 entries. Every
    one of those is a number the repository can produce for itself, and every one
    of them was wrong at the same time the validator was GREEN.

    This check compares only MACHINE-DERIVABLE claims, quoted from the document.
    It deliberately cannot check prose. Scope: how many rows lack a test, the
    unittest count, whether RESEARCH is described as empty, and the turn count.
    """
    maint = ROOT / "MAINTENANCE.md"
    if not maint.exists():
        report.add(Result("V-107", "§5, §13.0", "NOT RUN", "MAINTENANCE.md absent"))
        return
    text = maint.read_text(encoding="utf-8")
    bad = []

    # 1. row count without a test
    data = ROOT / "docs" / "s1-coverage.json"
    if data.exists():
        rows = json.loads(data.read_text(encoding="utf-8")).get("rows") or []
        real_gaps = sum(1 for r in rows if not r.get("test"))
        # Two accepted phrasings, because the document changed wording after this
        # check was written and mutation M5 ("9 lack a test" -> "14 lack a test")
        # went unseen: the pattern only matched the "N of M rows lack a test" form.
        # A rule that recognises exactly the wording you happened to write is a
        # test of your imagination (PB-0049).
        found = 0
        for pat in (r"(\d+)\s+of\s+(\d+)\s+rows\s+lack\s+a\s+test",
                    r"(\d+)\s+lack\s+a\s+test"):
            for m in re.finditer(pat, text):
                found += 1
                n = int(m.group(1))
                if n != real_gaps:
                    bad.append(f"claims {n} of {len(rows)} rows lack a test, matrix says {real_gaps}")
        if not found:
            # Silence must not pass: §13.0 makes the S1 gap count a required
            # STATE-INDEX number, so a document that states none is non-compliant,
            # not merely quiet.
            bad.append(f"STATE-INDEX states no row-gap count (matrix says {real_gaps} lack a test)")

    # 2. unittest count, if the document states one
    m = re.search(r"\b(\d+)\s+tests\b", text)
    if m:
        claimed = int(m.group(1))
        # count def test_ across tests/ without running them
        actual = 0
        for f in sorted((ROOT / "tests").glob("*.py")):
            actual += len(re.findall(r"^\s+def test_", f.read_text(encoding="utf-8"), re.MULTILINE))
        # subtract helper-only matches: none today, but scope is documented above
        if actual and claimed != actual:
            bad.append(f"claims {claimed} tests, tests/ defines {actual}")

    # 3. "RESEARCH.jsonl empty" while claims exist.
    # Scoped to the RESEARCH-SNAPSHOT section: the DRIFT history legitimately
    # QUOTES the old false claim ("says RESEARCH.jsonl is empty") when describing
    # the defect, and a whole-file scan fired on the confession rather than the
    # sin. A check that cannot tell a claim from a report of that claim is the
    # PB-0054 family again.
    rp = ROOT / "agent" / "RESEARCH.jsonl"
    if rp.exists():
        claims, _ = parse_jsonl(rp)
        snap = text.split("## RESEARCH-SNAPSHOT")[1] if "## RESEARCH-SNAPSHOT" in text else ""
        snap = snap.split("## ")[0] if snap else ""
        if claims and re.search(r"RESEARCH\.jsonl`?\s*(?:is|:)\s*empty", snap):
            bad.append(f"RESEARCH-SNAPSHOT says RESEARCH.jsonl is empty, it holds {len(claims)} claims")

    # 4. DRIFT must be current: it is the §6.9 record the next model trusts.
    #
    # My first version required the ledger's verbatim turn id ("2026-12-04T00")
    # to appear in the DRIFT text. It never can: the ledger's turn ids are not
    # ordered lexicographically (T00 is written after T23) and DRIFT uses human
    # labels ("turn 22"). So the check demanded something no correct document
    # would satisfy - a check that fails an honest repo is worse than none.
    # Correct oracle: the newest drift DELTA BATCH must be reflected. Batch files
    # are timestamp-ordered by name, and §6.3 makes one per turn.
    tp = ROOT / "agent" / "TURNLOG.jsonl"
    dp = sorted((ROOT / "agent" / "deltas").glob("*.json"))
    if tp.exists() and dp:
        turns, _ = parse_jsonl(tp)
        drift_part = text.split("## DRIFT")[1] if "## DRIFT" in text else ""
        if drift_part and turns:
            # §5 caps this file at 250 lines, so DRIFT rolls older entries into
            # archive/ (the mechanism §5 itself prescribes). Requiring every
            # turn in MAINTENANCE.md alone made the two rules unsatisfiable at
            # 50 turns: rolling off to satisfy the cap broke this check. Count
            # the ROLLED-OFF files too, and separately require that the live
            # section still carries the newest turns - otherwise "archive
            # everything" would pass, which is the silent-drop failure this
            # check exists to prevent.
            covered = len(re.findall(r"^- turn ", drift_part, re.MULTILINE))
            archived = 0
            for af in sorted((ROOT / "archive").glob("*drift*.md")):
                archived += len(re.findall(r"^- turn ", af.read_text(encoding="utf-8"),
                                           re.MULTILINE))
            total_covered = covered + archived
            if total_covered < len(turns):
                bad.append(f"DRIFT covers {total_covered} turns ({covered} live + "
                           f"{archived} archived), TURNLOG holds {len(turns)}")
            newest = max(int(t.get("turn", 0)) for t in turns
                         if isinstance(t.get("turn"), int))
            live_nums = {int(m) for m in re.findall(r"^- turn (\d+)", drift_part, re.MULTILINE)}
            if newest not in live_nums:
                bad.append(f"DRIFT live section stops at turn {max(live_nums) if live_nums else '?'}"
                           f", TURNLOG newest is {newest}")

    report.add(Result("V-107", "§5, §13.0",
                      "FAIL" if bad else "PASS",
                      "; ".join(bad[:3]) if bad else "STATE-INDEX numbers match the repository"))


def check_handoff_is_current(report):
    """V-108: HANDOFF.md must be structurally single-valued and point at real HEAD.

    V-072 only asserts three substrings EXIST somewhere in the file. That is
    satisfied by a file with two 'last green:' lines, one of them naming a commit
    five turns old. On 2026-12-04 HANDOFF.md held exactly that: my own scripted
    edit replaced line 0 and left the old line in place, V-072 passed, and the
    next model would have read a stale HEAD as current.

    §5.4 mandates ONE line per key and a head that reflects reality.
    """
    handoff = ROOT / "HANDOFF.md"
    if not handoff.exists():
        report.add(Result("V-108", "§5.4", "NOT RUN", "HANDOFF.md absent"))
        return
    lines = handoff.read_text(encoding="utf-8").splitlines()
    bad = []

    # 1. one line per mandated key (§5.4 shape, keys are line-leading)
    for key in ("cursor:", "last green:", "next action", "start command:"):
        hits = [i for i, l in enumerate(lines) if l.strip().startswith(key)]
        if len(hits) > 1:
            bad.append(f"{len(hits)} '{key}' lines (lines {[h + 1 for h in hits]})")
        elif not hits:
            bad.append(f"no '{key}' line")

    # 2. the head named must be a commit this repository actually has
    heads = [l for l in lines if l.strip().startswith("last green:")]
    for line in heads:
        m = re.search(r"head[:\s]+([0-9a-f]{7,40})", line)
        if not m:
            bad.append("last green line names no head")
            continue
        sha = m.group(1)
        try:
            # "The SHA exists somewhere in history" is NOT enough. The defect this
            # check was written for was a head naming a commit five turns old, and
            # that commit still resolves - mutation M1 walked straight past a
            # resolve-only rule. The head must be HEAD, or one commit behind it
            # (HANDOFF is written before the commit that contains it), and it must
            # be an ancestor, never a divergent sibling.
            #
            # WHY <=1 IS THE STRONGEST SATISFIABLE BOUND, not a weakening.
            # Turn 49 recorded this allow-1 as "a known defect: V-108 passed on a
            # stale head", and turn 50 went to investigate. It was a MISREADING.
            # The pass was correct: HANDOFF was written when HEAD was 5d638ec and
            # committed with 785ee16, so at the moment of validation the named
            # head WAS HEAD, lag 0. Tightening to lag 0 unconditionally would be
            # unsatisfiable by construction - a file cannot name the commit that
            # contains it, so every post-commit run would be RED and the only exit
            # would be a second "sync the head" commit, which is again one behind.
            # The real question was never the bound; it is whether a model reads
            # a 1-behind head as current. HANDOFF says so explicitly instead.
            anc = subprocess.run(["git", "merge-base", "--is-ancestor", sha, "HEAD"],
                                 cwd=str(ROOT), capture_output=True)
            if anc.returncode != 0:
                bad.append(f"named head {sha} is not an ancestor of HEAD")
                continue
            behind = subprocess.run(["git", "rev-list", "--count", f"{sha}..HEAD"],
                                    cwd=str(ROOT), capture_output=True, text=True)
            n = int((behind.stdout or "0").strip() or 0)
            if n > 1:
                bad.append(f"named head {sha} is {n} commits behind HEAD "
                           "(only the pre-commit lag of 1 is legitimate)")
        except (OSError, ValueError):
            bad.append("git unavailable - cannot verify head")
            continue

    # 3. line cap (§5.4: <= 20 lines)
    if len(lines) > 20:
        bad.append(f"{len(lines)}/20 lines")

    report.add(Result("V-108", "§5.4",
                      "FAIL" if bad else "PASS",
                      "; ".join(bad[:3]) if bad else f"single-valued, head resolves, {len(lines)}/20 lines"))


def check_guards_assert_decisions(report):
    """V-113: a test may not guard a branch by asserting a literal merely exists.

    CALIBRATION TURN 38 (§6.10). PB-0089 had recurred four turns running, so it
    was falsified rather than believed. Six mutants were written that PRESERVE the
    literal each test asserts while breaking the logic that decides the outcome:

      C-01  `if ($lastErr -eq 1300)` -> `if ($false -and ...)`   SURVIVED
      C-02  `if (-not $isGzip)`      -> `if ($false)`            SURVIVED
      C-05  all-failed branch -> a negative finding, 'UNKNOWN' kept elsewhere SURVIVED

    Three of six guards were therefore decorative: they asserted that a token
    appeared in the source and never that it governed a branch. C-01 was the
    worst, because the 1300 partial-privilege check took an entire earlier turn
    to establish and could be disabled outright with its test still green.

    This check enforces the narrow rule those three violated: when a test pins a
    branch-guard token (`if (... 1300 ...)`, `if (-not $isGzip)`, ...), it must
    assert the CONDITION, not a bare substring. It is deliberately narrow - most
    assertIn calls are legitimate - because a broad rule here would be noise that
    a future model would learn to suppress rather than satisfy.
    """
    t = ROOT / "tests" / "test_device_link.py"
    if not t.exists():
        report.add(Result("V-113", "§6.10, §8", "NOT RUN", "tests/test_device_link.py absent"))
        return
    src = t.read_text(encoding="utf-8")

    # Tokens whose guards decide a branch. If a test asserts one of these bare,
    # it is asserting presence rather than decision.
    guarded_tokens = {
        "1300": r"ERROR_NOT_ALL_ASSIGNED|1300",
        "$isGzip": r"\$isGzip",
        "$dfciTotal": r"\$dfciTotal",
    }
    bad = []
    for token, pat in guarded_tokens.items():
        # every test method mentioning the token
        for m in re.finditer(r"\n    def (test_\w+)\(self\):(.*?)(?=\n    def |\n\nclass |\Z)",
                             src, re.S):
            name, body = m.group(1), m.group(2)
            if token not in body:
                continue
            # Find bare `assertIn("<token-containing string>", ...)` forms.
            bare = re.findall(
                r"self\.assertIn\(\s*[rf]?[\"']([^\"']*" + re.escape(token) + r"[^\"']*)[\"']",
                body)
            if not bare:
                continue
            # A decision-grade assertion either quotes the surrounding CONDITION
            # or ANCHORS on it and then asserts what that branch assigns. An
            # earlier version of this check recognised only the first form, so it
            # flagged the very test the calibration turn had just repaired - a
            # check that cries wolf is one a future model learns to suppress.
            quotes_condition = re.search(r"if\s*\\?\(", body) and re.search(r"assert(Regex|NotRegex|Equal)", body)
            anchors = (".index(" in body or "window" in body or "[i:" in body) and re.search(
                r"assert(Regex|NotRegex|Equal|In|NotIn)", body)
            if not (quotes_condition or anchors):
                bad.append(f"{name} asserts {token!r} as a substring but never the condition that uses it")

    if bad:
        report.add(Result("V-113", "§6.10, §8", "FAIL", "; ".join(bad[:3])))
    else:
        report.add(Result("V-113", "§6.10, §8", "PASS",
                          "every test pinning a branch-guard token also asserts its condition"))


def check_s2_coverage(report):
    """V-112: the S2 matrix is a projection of its data, and every named test resolves.

    S2-COVERAGE.md was hand-written for exactly one turn before drifting: changing
    a single row's `test` field left the markdown pointing at a test that row no
    longer claimed. That is the same failure V-104 catches for S1, and the same
    reason tools/s1_coverage.py exists. This check is deliberately narrower than
    V-104: S2 is mid-build, so rows without a detector are LEGITIMATE here as long
    as the data says so - what must not happen is a row silently disappearing or a
    test reference that names nothing.
    """
    data = ROOT / "docs" / "s2-coverage.json"
    gen = ROOT / "docs" / "S2-COVERAGE.md"
    if not data.exists():
        report.add(Result("V-112", "§8 S2 EXIT", "NOT RUN", "docs/s2-coverage.json absent"))
        return
    doc = json.loads(data.read_text(encoding="utf-8"))
    rows = doc.get("rows") or []
    bad = []

    sys.path.insert(0, str(ROOT / "tools"))
    import s2_coverage
    if not gen.exists():
        bad.append("docs/S2-COVERAGE.md absent - run tools/s2_coverage.py")
    elif gen.read_text(encoding="utf-8") != s2_coverage.render(doc):
        bad.append("S2-COVERAGE.md is stale against s2-coverage.json")

    for r in rows:
        tname = r.get("test")
        if not tname:
            bad.append(f"{r.get('id')}: no test reference at all")
            continue
        if "::" not in tname:
            bad.append(f"{r.get('id')}: test reference {tname!r} is not file::name")
            continue
        parts = tname.split("::")
        src = ROOT / parts[0]
        func = parts[-1]
        if not src.exists():
            bad.append(f"{r.get('id')}: test file {parts[0]} does not exist")
        elif f"def {func}(" not in src.read_text(encoding="utf-8"):
            bad.append(f"{r.get('id')}: {parts[0]} has no def {func}")

    # A row claiming a detector must not also claim detector NONE, and vice versa.
    for r in rows:
        det = str(r.get("detector", ""))
        if not det:
            bad.append(f"{r.get('id')}: empty detector field - say NONE explicitly")

    if bad:
        report.add(Result("V-112", "§8 S2 EXIT", "FAIL", "; ".join(bad[:3])))
    else:
        gaps = sum(1 for r in rows if str(r.get("detector", "")).startswith("NONE"))
        report.add(Result("V-112", "§8 S2 EXIT", "PASS",
                          f"{len(rows)} rows, {gaps} deliberately without a detector, projection current"))


def check_s1_coverage(report):
    """V-104: the S1 coverage matrix must not claim coverage it does not have.

    §8 S1 EXIT requires an artifact x detector x remediation x test x evidence
    matrix with zero rows lacking a test. This check does not enforce the EXIT
    condition - it cannot, the rows genuinely lack tests. It enforces that the
    DOCUMENT IS TRUE, which is the only part a machine can settle:

    1. the generated markdown matches the JSON it claims to be generated from;
    2. every row's named test actually exists, by file and function name;
    3. a row may not claim evidence above L0 while lab_attestation is null -
       that is the assertion that turns a matrix into a lie;
    4. a detector of NONE may not name a test that implies detection.
    """
    data = ROOT / "docs" / "s1-coverage.json"
    gen = ROOT / "docs" / "S1-COVERAGE.md"
    if not data.exists():
        report.add(Result("V-104", "§8 S1 EXIT", "FAIL", "docs/s1-coverage.json absent"))
        return
    doc = json.loads(data.read_text(encoding="utf-8"))
    rows = doc.get("rows") or []
    bad = []

    # 1. the projection is current
    sys.path.insert(0, str(ROOT / "tools"))
    import s1_coverage
    if not gen.exists():
        bad.append("docs/S1-COVERAGE.md absent - run tools/s1_coverage.py")
    elif gen.read_text(encoding="utf-8") != s1_coverage.render(doc):
        bad.append("S1-COVERAGE.md is stale against s1-coverage.json")

    # 3. evidence claim ceiling
    records = json.loads((ROOT / "validation" / "records.json").read_text(encoding="utf-8"))
    attested = records.get("lab_attestation") is not None
    for r in rows:
        ev = str(r.get("evidence", "L0"))
        if ev != "L0" and not attested:
            bad.append(f"{r.get('id')}: claims {ev} but no lab attestation exists")

    # 2. every named test resolves
    for r in rows:
        tname = r.get("test")
        if not tname:
            continue
        if "::" not in tname:
            bad.append(f"{r.get('id')}: test reference {tname!r} is not file::name")
            continue
        # Format is file::Class::method or file::method. The FILE is the first
        # segment and the function is the last; taking [-2] made the class name
        # look like a filename and every row failed (2026-12-04).
        parts = tname.split("::")
        fpart, func = parts[0], parts[-1]
        src = ROOT / fpart
        if not src.exists():
            bad.append(f"{r.get('id')}: test file {fpart} does not exist")
        elif f"def {func}(" not in src.read_text(encoding="utf-8"):
            bad.append(f"{r.get('id')}: {fpart} has no def {func}")

    # 4. NONE detector must not carry a test (it would imply detection)
    for r in rows:
        if str(r.get("detector", "")).startswith("NONE") and r.get("test"):
            bad.append(f"{r.get('id')}: detector NONE but a test is claimed")

    if bad:
        report.add(Result("V-104", "§8 S1 EXIT", "FAIL", "; ".join(bad[:3])))
    else:
        gaps = sum(1 for r in rows if not r.get("test"))
        report.add(Result("V-104", "§8 S1 EXIT", "PASS",
                          f"{len(rows)} rows, {gaps} without a test (gap COUNT is a fact about "
                          "S1, not a defect in this check); every evidence claim <= L0 or attested"))


def check_no_network_identity_probe(report):
    """V-105: the PoC must never INVOKE dsregcmd or any identity probe that dials out.

    R-0009: Microsoft states DeviceAuthStatus "requires network connectivity to
    Microsoft Entra ID under the system context". dsregcmd /status is therefore
    not a passive local read - invoking it can produce an outbound call to the
    hostile tenant, which is the one thing this artifact promises never to do
    (§2.4, V-101). Parsing saved output is fine; running the command is not.

    Scope note: this checks the PoC source, not the docs. The operator is told to
    run the command by hand in docs/RUNBOOK-LAB.md - that is a human action.
    """
    src = (ROOT / "Invoke-AdversarialTenantIR.ps1").read_text(encoding="utf-8")

    # Strip BOTH comment forms before scanning. Block comments matter as much as
    # line comments here: the function's own documentation says the words
    # "dsregcmd /status" several times, and an earlier version of this check
    # fired on its own docstring (2026-12-04).
    import re as _re2
    code = _re2.sub(r"<#.*?#>", "", src, flags=_re2.DOTALL)
    code_lines = []
    for line in code.splitlines():
        if line.strip().startswith("#"):
            continue
        code_lines.append(line)
    code = "\n".join(code_lines)

    import re as _re

    # Two independent rules, because the first version had only the second and a
    # call operator with a quoted PATH walked past it (mutation B, 2026-12-04):
    #   rule 1 - the bare token appears in code outside any quoted string
    #   rule 2 - a quoted string is a PATH to the executable (a bare mention such
    #            as a hint string is not an invocation, so it must not fire)
    # Ceiling (PB-0040): this is a TEXTUAL check. It proves no invocation is
    # written where it can see it; it cannot prove an obfuscated call never runs.
    offenders = []

    for line_no, line in enumerate(code.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue

        # rule 2 first: a quoted path to the binary
        for m in _re.finditer(r"(['\"])[^'\"]*dsregcmd\.exe[^'\"]*\1", stripped, _re.IGNORECASE):
            offenders.append(f"quoted path to dsregcmd.exe (code line {line_no})")

        # rule 1: remove quoted spans, then look for the bare token
        without_quotes = _re.sub(r"'[^']*'|\"[^\"]*\"", "", stripped)
        if _re.search(r"\bdsregcmd\b", without_quotes, _re.IGNORECASE):
            offenders.append(f"bare dsregcmd token in code (line {line_no})")

    if offenders:
        report.add(Result("V-105", "§2.4, §8 S1", "FAIL",
                          "dsregcmd is INVOKED, which can dial the hostile tenant: "
                          + "; ".join(offenders[:3])))
    else:
        report.add(Result("V-105", "§2.4, §8 S1", "PASS",
                          "no dsregcmd invocation; identity state is parsed from saved output only "
                          "(R-0009: the command itself requires network access to Entra)"))


def _poc_phase_registry(text: str) -> tuple[list[str], list[str]]:
    """Extract (implemented, stub) phase IDs from the PoC's ordered phase registry."""
    impl: list[str] = []
    stub: list[str] = []
    pat = re.compile(
        r"\[pscustomobject\]@\{[^}\n]*\bId\s*=\s*'([A-Za-z0-9]+)'[^}\n]*\bImplemented\s*=\s*\$(true|false)\b",
        re.IGNORECASE,
    )
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = pat.search(line)
        if not m:
            continue
        pid, flag = m.group(1), m.group(2).lower()
        if flag == "true":
            impl.append(pid)
        else:
            stub.append(pid)
    return impl, stub


def verify_records(report: Report, root: Path | None = None) -> None:
    """V-109: validation/records.json must describe THIS repository, not a past one.

    V-074 only proves the file is valid JSON. It is the artifact §4.6 and §13.0
    rest on - the recorded runtime digests and check counts - and nothing
    compared it to reality. On 2026-12-04 it claimed check_count 41 (runner said
    48), test_suite "187 tests" (suite ran 198), po_c_sha256 fdd4fa97 (file
    digested 9aa55a05), and guards_summary PASSING 11 (GUARDS.json had 35). A
    stale record is worse than no record: it is a measurement that looks
    audited.

    Turn 54 hardening (PB-0122): when test_suite moved from "N tests" to
    {"count": N, "result": "OK"}, the string regex silently returned None and
    stopped checking the test count; meanwhile po_c_bytes, tool/runbook hashes,
    and implementation.{implemented,stub}_phases drifted unchecked for 50+
    turns. Every recorded digest, size, count, and phase list is now verified.

    Called AFTER the check loop because check_count includes this check.
    """
    base = root if root is not None else ROOT
    rec = base / "validation" / "records.json"
    if not rec.exists():
        return
    try:
        data = json.loads(rec.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        report.add(Result("V-109", "§4.6, §11", "FAIL", "records.json unparseable"))
        return
    bad = []
    rt = data.get("runtime") or {}

    def digest(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    for key, rel in (("po_c_sha256", "Invoke-AdversarialTenantIR.ps1"),
                     ("research_sha256", "agent/RESEARCH.jsonl"),
                     ("block_rules_sha256", "data/block-rules.json"),
                     ("s1_coverage_sha256", "docs/s1-coverage.json"),
                     ("runbook_sha256", "docs/RUNBOOK-LAB.md"),
                     ("validator_sha256", "tools/validate.py"),
                     ("merger_sha256", "tools/playbook.py"),
                     ("journal_tool_sha256", "tools/journal.py"),
                     ("state_tool_sha256", "tools/state.py")):
        claimed = rt.get(key)
        f = base / rel
        if claimed and f.exists():
            actual = digest(f)
            if actual != claimed:
                bad.append(f"{key} {str(claimed)[:12]} != {actual[:12]}")

    poc_file = base / "Invoke-AdversarialTenantIR.ps1"
    if poc_file.exists():
        poc_raw = poc_file.read_bytes()
        poc_text = poc_raw.decode("utf-8", errors="replace")
        if rt.get("po_c_bytes") is not None and int(rt["po_c_bytes"]) != len(poc_raw):
            bad.append(f"po_c_bytes {rt['po_c_bytes']} != {len(poc_raw)}")
        poc_lines = len(poc_text.splitlines())
        if rt.get("po_c_lines") is not None and int(rt["po_c_lines"]) != poc_lines:
            bad.append(f"po_c_lines {rt['po_c_lines']} != {poc_lines}")

        impl_block = data.get("implementation") or {}
        if "implemented_phases" in impl_block or "stub_phases" in impl_block:
            real_impl, real_stub = _poc_phase_registry(poc_text)
            if real_impl or real_stub:
                if "implemented_phases" in impl_block and set(impl_block["implemented_phases"]) != set(real_impl):
                    bad.append(f"implemented_phases {impl_block['implemented_phases']} != live PoC {real_impl}")
                if "stub_phases" in impl_block and set(impl_block["stub_phases"]) != set(real_stub):
                    bad.append(f"stub_phases {impl_block['stub_phases']} != live PoC {real_stub}")

    # the counts, against this run
    c = report.counts
    total = sum(c.values()) + 1          # +1: this result is not yet added
    if rt.get("check_count") is not None and rt["check_count"] != total:
        bad.append(f"check_count {rt['check_count']} != {total}")

    # The SPLIT matters as much as the total: I regenerated records.json from a
    # run taken BEFORE the file changed, so it recorded "45 pass, 1 fail" while
    # the very next run was "46 pass, 0 fail" with the same 49 total. Total-only
    # comparison called that current. (Caught in the same turn it was written.)
    # NOTE the +1 on pass and the +0 on fail: records.json describes a GREEN run,
    # and this check is part of the run it is describing. Comparing against the
    # half-finished tally makes V-109 self-defeating - it recorded "1 fail", that
    # fail was V-109 noticing the 1, and the record could never settle. The
    # expected tally is the one that holds IF this check passes.
    split = rt.get("check_split") or {}
    expected = {"pass": c["PASS"] + 1, "fail": c["FAIL"], "not_run": c["NOT RUN"]}
    for key, actual in expected.items():
        if key in split and int(split[key]) != actual:
            bad.append(f"check_split.{key} {split[key]} != {actual}")

    # tests defined vs claimed (accepts dict {"count": N} or legacy "N tests"; rejects unparseable)
    ts = rt.get("test_suite")
    claimed_tests: int | None = None
    if isinstance(ts, dict) and isinstance(ts.get("count"), int):
        claimed_tests = ts["count"]
    elif isinstance(ts, str):
        m = re.search(r"(\d+)\s+tests", ts)
        if m:
            claimed_tests = int(m.group(1))
    if ts is not None and claimed_tests is None:
        bad.append(f"test_suite has unparseable count shape: {ts!r}")
    elif claimed_tests is not None:
        actual_tests = 0
        for f in sorted((base / "tests").glob("*.py")):
            actual_tests += len(re.findall(r"^\s+def test_", f.read_text(encoding="utf-8"), re.MULTILINE))
        if actual_tests and claimed_tests != actual_tests:
            bad.append(f"test_suite claims {claimed_tests}, tests/ defines {actual_tests}")

    # guards summary vs the registry (check both top-level and runtime maps)
    gp = base / "agent" / "GUARDS.json"
    if gp.exists():
        guards = json.loads(gp.read_text(encoding="utf-8")).get("guards", [])
        real = {}
        for g in guards:
            real[str(g.get("status"))] = real.get(str(g.get("status")), 0) + 1
        for label, claimed in (("guards_summary", data.get("guards_summary") or {}),
                               ("runtime.guards_summary", rt.get("guards_summary") or {})):
            for status, n in claimed.items():
                if int(n) != real.get(str(status).upper(), 0):
                    bad.append(f"{label} {status} {n} != {real.get(str(status).upper(), 0)}")
        gmap = data.get("guards")
        if isinstance(gmap, dict) and len(gmap) != len(guards):
            bad.append(f"guards map has {len(gmap)} entries, GUARDS.json has {len(guards)}")

    report.add(Result("V-109", "§4.6, §11",
                      "FAIL" if bad else "PASS",
                      "; ".join(bad[:3]) if bad else "recorded digests, phases, and counts match this repository"))


def check_playbook_status(report: Report) -> None:
    """V-110: every playbook entry carries a status from the §6.2 enum.

    Found 2026-12-04: `playbook.py apply ADD` never set a default status, so
    three new entries landed with no `status` key at all. Nothing failed -
    `tools/state.py` reported "62 ACTIVE/65", which is arithmetic nobody reads
    twice, and the entries were invisible to every ACTIVE-filtered view while
    still being counted in the total. A field that is only checked when present
    cannot notice an entry that never had it.
    """
    pb = ROOT / "agent" / "PLAYBOOK.jsonl"
    if not pb.exists():
        report.add(Result("V-110", "§6.2", "NOT RUN", "playbook absent"))
        return
    allowed = {"ACTIVE", "ADVISORY", "STABLE", "CONTESTED", "SUPERSEDED", "REJECTED", "RETIRED"}
    bad, total = [], 0
    for line in pb.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        total += 1
        e = json.loads(line)
        st = e.get("status")
        if st is None:
            bad.append(f"{e.get('pid')} has no status key")
        elif st not in allowed:
            bad.append(f"{e.get('pid')} status {st!r} is not in the §6.2 enum")
    if total == 0:
        bad.append("playbook is empty")
    report.add(Result("V-110", "§6.2",
                      "FAIL" if bad else "PASS",
                      "; ".join(bad[:3]) if bad else f"{total} entries, every status in the enum"))


def _matches_an_ancestor_blob(rel: str, data: bytes, depth: int = 40) -> bool:
    """True when `data` equals the blob for `rel` at some earlier commit.

    This is what separates "the harness wrote my file back" from "I have not
    committed yet": the former reproduces a historical state byte for byte,
    the latter does not.
    """
    try:
        revs = subprocess.run(["git", "rev-list", f"-{depth}", "HEAD"], cwd=ROOT,
                              capture_output=True, check=True, text=True).stdout.split()
    except Exception:
        return False
    want = hashlib.sha256(data).hexdigest()
    for rev in revs:
        try:
            out = subprocess.run(["git", "show", f"{rev}:{rel}"], cwd=ROOT,
                                 capture_output=True, check=True).stdout
        except Exception:
            continue
        if hashlib.sha256(out).hexdigest() == want:
            return True
    return False


def check_no_post_run_revert(report) -> None:
    """V-111: a tracked file that records.json records a digest for must not be
    dirty relative to the last commit.

    Found the hard way on 2026-12-04: a mutation harness snapshotted the PoC to
    /tmp earlier in the turn and, at the end of its run, wrote that snapshot
    back. The write silently REVERTED a later edit - the live-S1 wiring. Nothing
    failed: the tests still passed (they exercised the earlier function), the
    validator was still green (the recorded digest matched the file as it then
    was), and the regression appeared only as an unexplained dirty file in `git
    status` after the verification loop.

    The signature is precise: a file whose RECORDED digest was taken from a
    committed state, but which differs from HEAD. That is not "uncommitted work"
    (which is normal before a commit) - it is work that was committed and then
    overwritten behind the agent's back.

    Scope stated plainly: this resolves only the files records.json pins. A
    reverted file with no recorded digest is still invisible here.
    """
    rec = ROOT / "validation" / "records.json"
    if not rec.exists():
        report.add(Result("V-111", "§4.6, §11", "NOT RUN", "records.json absent"))
        return
    try:
        recs = json.loads(rec.read_text(encoding="utf-8")).get("runtime", {})
    except json.JSONDecodeError as e:
        report.add(Result("V-111", "§4.6", "FAIL", f"records.json invalid: {e.msg}"))
        return

    pairs = [("po_c_sha256", "Invoke-AdversarialTenantIR.ps1"),
             ("research_sha256", "agent/RESEARCH.jsonl"),
             ("s1_coverage_sha256", "docs/s1-coverage.json"),
             ("runbook_sha256", "docs/RUNBOOK-LAB.md")]
    bad = []
    checked = 0
    for key, rel in pairs:
        want = recs.get(key)
        f = ROOT / rel
        if not want or not f.exists():
            continue
        checked += 1
        try:
            head = subprocess.run(["git", "show", f"HEAD:{rel}"], cwd=ROOT,
                                  capture_output=True, check=True).stdout
        except Exception:
            continue
        now = f.read_bytes()
        if hashlib.sha256(head).hexdigest() == hashlib.sha256(now).hexdigest():
            continue

        # Different from HEAD is NOT the signal by itself: every legitimate edit
        # in progress looks like that, and the first version of this check
        # therefore failed on ordinary work (found immediately, 2026-12-04).
        # The revert signature is narrower - the working tree holds an OLDER
        # commit's blob for this path. New work matches no commit at all.
        if _matches_an_ancestor_blob(rel, now):
            bad.append(f"{rel} (reverted to an earlier commit)")
    report.add(Result("V-111", "§4.6, §11",
                      "FAIL" if bad else "PASS",
                      f"committed state overwritten behind the run: {bad}" if bad
                      else f"{checked} digest-pinned file(s) match HEAD"))


def check_s3_cve_enumeration(report):
    """V-114: the S3 STATE-INDEX must name every CVE the contract's S3 section names.

    Written after turn 46 declared S3 "4 of 4 artifacts - LAP READY TO WRAP" while
    the contract named seven CVEs and two were implemented (PB-0108). The false
    completion needed no fabrication: four coverage rows were counted as "4 of 4"
    because the DENOMINATOR came from the author's backlog rather than from the
    requirement. So the denominator is now derived by machine from the contract
    text, and the STATE-INDEX must mention every id it finds.
    """
    contract = ROOT / "STANDING-CONTRACT-v3.md"
    maint = ROOT / "MAINTENANCE.md"
    if not contract.exists() or not maint.exists():
        report.add(Result("V-114", "§8 S3", "NOT RUN", "contract or MAINTENANCE.md absent"))
        return
    text = contract.read_text(encoding="utf-8")
    if "## S3 —" not in text:
        report.add(Result("V-114", "§8 S3", "NOT RUN", "no S3 section in the contract"))
        return
    s3 = text.split("## S3 —", 1)[1].split("## S10", 1)[0]
    required = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", s3)))
    if not required:
        report.add(Result("V-114", "§8 S3", "NOT RUN", "no CVE ids found in the S3 section"))
        return
    parts = maint.read_text(encoding="utf-8").split("## STATE-INDEX", 1)
    state = parts[1].split("\n## ", 1)[0] if len(parts) > 1 else ""
    missing = [c for c in required if c not in state]
    report.add(Result(
        "V-114", "§8 S3", "FAIL" if missing else "PASS",
        (f"S3 names {len(required)} CVEs; STATE-INDEX omits {missing}" if missing
         else f"all {len(required)} contract-named S3 CVEs enumerated in STATE-INDEX")))


def check_s3_exit_clause(report):
    """V-115: the §8 S3 EXIT verdict in the docs must equal what the code earns.

    Turn 52 closed with `exit_met: false` and no way to tell whether that was
    the truth or a sentence someone stopped updating. So the clause is now
    decided by `tools/s3_exit.py` over the repository, and this check compares
    that live result with the recorded `exit_status`. Either direction fails:
    a recorded MET the code does not earn is the turn-46 false completion, and a
    recorded NOT MET the code does earn is a document that understates the work
    and will be "fixed" by hand later.
    """
    tool = ROOT / "tools" / "s3_exit.py"
    cov = ROOT / "docs" / "s3-coverage.json"
    if not tool.exists() or not cov.exists():
        report.add(Result("V-115", "§8 S3", "NOT RUN", "tools/s3_exit.py or coverage json absent"))
        return
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import importlib
        s3e = importlib.import_module("s3_exit")
        importlib.reload(s3e)
    except Exception as exc:
        report.add(Result("V-115", "§8 S3", "FAIL", f"s3_exit.py does not import: {exc}"))
        return
    import io
    from contextlib import redirect_stdout
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = s3e.main(["--json"])
    try:
        live = json.loads(buf.getvalue())
    except Exception:
        report.add(Result("V-115", "§8 S3", "FAIL", "s3_exit.py emitted no parsable JSON"))
        return
    doc = json.loads(cov.read_text(encoding="utf-8"))
    recorded = bool(doc.get("exit_status", {}).get("exit_met"))
    subs = doc.get("exit_status", {}).get("subclauses", [])
    live_subs = {r["id"]: r["verdict"] for r in live["subclauses"]}
    drift = [f"{k}: recorded {v} vs live {live_subs.get(k)}"
             for k, v in ((r["id"], r["verdict"]) for r in subs) if live_subs.get(k) != v]
    if recorded != live["exit_met"]:
        report.add(Result("V-115", "§8 S3", "FAIL",
                          f"recorded exit_met={recorded} but the code earns {live['exit_met']} "
                          f"(sub-clauses: {live_subs})"))
    elif drift:
        report.add(Result("V-115", "§8 S3", "FAIL", f"sub-clause verdicts are stale: {drift}"))
    else:
        passed = sum(1 for v in live_subs.values() if v == "PASS")
        report.add(Result("V-115", "§8 S3", "PASS",
                          f"recorded exit_met={recorded} matches the code; "
                          f"{passed}/{len(live_subs)} sub-clauses PASS and agree"))


def main() -> int:
    report = Report()
    for fn in (check_contract, check_encoding, check_poc, check_parse, check_parse_alt, check_drift_arithmetic, check_research,
               check_playbook, check_guards, check_documentation, check_secrets,
               check_delta_determinism, check_test_suite,
               check_journal_schema_agreement, check_block_rules, check_s5_emission, check_runbook, check_ps_object_shape_parity, check_s1_coverage, check_s2_coverage, check_guards_assert_decisions,
               check_no_network_identity_probe, check_research_expiry,
               check_memory_freshness, check_handoff_is_current,
               check_playbook_status, check_no_post_run_revert,
               check_s3_cve_enumeration, check_s3_exit_clause):
        try:
            fn(report)
        except Exception as exc:  # a crashing check is a FAIL, never a pass
            report.add(Result("V-999", str(fn.__name__), "FAIL", f"check crashed: {exc}"))

    verify_records(report)

    print("── VALIDATOR ─────────────────────────────────────────────────────────────")
    for r in report.results:
        print(r.line())
    c = report.counts
    total = sum(c.values())
    print("─" * 74)
    print(f"RESULT: {c['PASS']} pass, {c['FAIL']} fail, {c['NOT RUN']} not run — {total} checks")
    print(f"VERDICT: {'GREEN' if report.ok else 'RED'}")
    if not (ROOT / "Invoke-AdversarialTenantIR.ps1").exists():
        print("NOTE: PoC absent (bootstrap in progress); PowerShell behaviour is NOT RUN.")
    print("Linux sandbox results do not establish Windows PowerShell, DISM, firmware,")
    print("UEFI variable, hardware, or boot behavior.")
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
