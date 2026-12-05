#!/usr/bin/env python3
"""Reference implementation of the PoC's mutation journal, in pure Python.

Why a second implementation exists
----------------------------------
S7 requires three properties that cannot be tested on Linux by running the
PowerShell: `-WhatIf` mutates nothing (G-006), rollback is symmetrically
byte-identical (G-007), and the hash chain detects edits (S7). The .ps1 cannot
execute here, so those properties were untested for the entire life of the
project and were being reported as PLANNED guards.

This module is not the production artefact - it is the **specification made
executable**, and a defect found here is a defect in the design that the .ps1
inherits. It mirrors New-Journal / Add-JournalEntry / Test-JournalChain and adds
exactly one thing they lack:

    PRIOR-VALUE CAPTURE.

What this module found
----------------------
The PoC's `Write-MutationPlan` prints, for every reversible phase:

    "rollback : reverse-apply from journal (symmetry unproven until G-007 passes)"

But `Add-JournalEntry` stores `value_sha256` - the hash of the NEW value - and no
prior value at all. A hash cannot be inverted. Therefore **reverse-apply is
impossible for any operation that deletes or overwrites state**, and the printed
promise is false for every such phase. Recording hashes is correct for SECRETS
(§17.2: hashes, never raw key material); it is simply not sufficient for
rollback, and the two requirements were conflated.

The design consequence encoded here: an operation is reversible only if it
captured enough to undo itself. Everything else must be declared IRREVERSIBLE
*before* it runs, not discovered afterwards.
"""
from __future__ import annotations

import hashlib
import json
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

ZERO_HASH = "0" * 64
SCHEMA = 1

# The field set of an entry as Invoke-AdversarialTenantIR.ps1 actually writes it,
# in the order Add-JournalEntry builds the [ordered] hashtable. This is a
# TRANSCRIPTION, not a design: if the PoC gains or renames a field, V-099 fails
# and this tuple must be updated in the same commit. Keeping the reference model
# and the real artefact field-compatible is what makes cross-verification
# possible at all (PB-0025: a model that is merely self-consistent is a second
# fiction, and this module was exactly that before V-099 existed).
POC_ENTRY_FIELDS = (
    "seq", "utc", "phase", "action", "target", "irreversible",
    "value_sha256", "value_length",
    "prior_value", "prior_value_kind", "prior_value_restorable",
    "sig_status", "error_code", "note", "prev_hash", "this_hash",
)
POC_HEADER_FIELDS = (
    "tool", "tool_version", "contract", "mode", "tenant_id", "machine",
    "started_utc", "seq", "prev_hash", "schema", "this_hash",
)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical(obj: dict) -> str:
    """Compact JSON, KEY-SORTED - the bytes this module hashes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_ps(rec: dict) -> str:
    """Compact JSON in INSERTION ORDER - the bytes PowerShell hashes.

    `ConvertTo-Json -Compress` over a `[ordered]` hashtable emits properties in
    the order they were built, so recomputation must preserve file order. Using
    the sorted canonicaliser here would reject every genuine PoC journal.
    """
    return json.dumps(OrderedDict(rec), separators=(",", ":"), ensure_ascii=False)


class IrreversibleOperation(RuntimeError):
    """Raised when a caller tries to undo something that was never reversible."""


@dataclass
class Mutation:
    """One intended change to a target.

    `prior` must be captured BEFORE the mutation is applied. If it is None the
    operation is irreversible and must be declared as such up front.
    """
    target: str
    action: str                 # 'delete' | 'overwrite' | 'create'
    new_value: str | None = None
    prior: str | None = None
    secret: bool = False        # if True, only hashes are retained (§17.2)

    @property
    def reversible(self) -> bool:
        if self.action == "create":
            return True         # undo is delete; nothing needs restoring
        return self.prior is not None

    def journal_fields(self) -> dict:
        """Only what may be persisted. Secrets keep hashes, never values."""
        if self.secret:
            prior_repr = None if self.prior is None else {"sha256": sha256_text(self.prior),
                                                          "length": len(self.prior)}
            new_repr = None if self.new_value is None else {"sha256": sha256_text(self.new_value),
                                                            "length": len(self.new_value)}
        else:
            prior_repr = self.prior
            new_repr = self.new_value
        return {
            "target": self.target,
            "action": self.action,
            "secret": self.secret,
            "prior": prior_repr,
            "new_value": new_repr,
            "reversible": self.reversible,
        }


@dataclass
class Journal:
    path: Path
    lines: list[dict] = field(default_factory=list)
    last_hash: str = ZERO_HASH
    seq: int = 0

    # ---------------------------------------------------------------- create --
    @classmethod
    def create(cls, directory: Path, mode: str, tenant_id: str | None = None,
               machine: str = "sandbox") -> "Journal":
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        j = cls(path=directory / f"journal-{stamp}.jsonl")
        header = {
            "tool": "Invoke-AdversarialTenantIR",
            "tool_version": "0.1.0-skeleton",
            "contract": "3.0.0",
            "mode": mode,
            "tenant_id": tenant_id,
            "machine": machine,
            "started_utc": datetime.now(timezone.utc).isoformat(),
            "seq": 0,
            "prev_hash": ZERO_HASH,
            "schema": SCHEMA,
        }
        header["this_hash"] = sha256_text(canonical(header))
        j.lines = [header]
        j.last_hash = header["this_hash"]
        j.flush()
        return j

    def flush(self) -> None:
        self.path.write_text(
            "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n"
                    for r in self.lines),
            encoding="utf-8")

    # ----------------------------------------------------------------- write --
    def add(self, phase: str, mutation: Mutation, note: str = "") -> dict:
        self.seq += 1
        rec = {
            "seq": self.seq,
            "utc": datetime.now(timezone.utc).isoformat(),
            "phase": phase,
            "note": note,
            "prev_hash": self.last_hash,
        }
        rec.update(mutation.journal_fields())
        rec["this_hash"] = sha256_text(canonical({k: v for k, v in rec.items()
                                                  if k != "this_hash"}))
        self.lines.append(rec)
        self.last_hash = rec["this_hash"]
        self.flush()
        return rec

    # ---------------------------------------------------------------- verify --
    @classmethod
    def verify(cls, path: Path) -> tuple[bool, str, int]:
        """Recompute the chain. Returns (valid, reason, entries)."""
        path = Path(path)
        if not path.exists():
            return False, "journal not found", 0
        raw = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not raw:
            return False, "journal empty", 0
        expected_prev = ZERO_HASH
        for i, line in enumerate(raw, 1):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                return False, f"line {i} is not JSON", i - 1
            if obj.get("prev_hash") != expected_prev:
                return False, f"chain break at line {i}", i - 1
            body = {k: v for k, v in obj.items() if k != "this_hash"}
            if sha256_text(canonical(body)) != obj.get("this_hash"):
                return False, f"hash mismatch at line {i}", i - 1
            expected_prev = obj["this_hash"]
        return True, "chain intact", len(raw)


# ------------------------------------------------------------------ apply ---

class Fixture:
    """A disposable key/value store standing in for the registry or NVRAM."""

    def __init__(self, values: dict[str, str] | None = None):
        self.values: dict[str, str] = dict(values or {})

    def digest(self) -> str:
        return sha256_text(canonical(self.values))

    def snapshot(self) -> dict[str, str]:
        return dict(self.values)


def apply_mutations(fixture: Fixture, journal: Journal, phase: str,
                    mutations: list[Mutation]) -> list[dict]:
    """Apply for real, journaling each step with its captured prior value."""
    written = []
    for m in mutations:
        if m.action in ("delete", "overwrite") and m.target not in fixture.values:
            raise KeyError(f"{m.target} absent; refusing to journal a fiction")
        written.append(journal.add(phase, m))
        if m.action == "delete":
            del fixture.values[m.target]
        else:
            fixture.values[m.target] = m.new_value if m.new_value is not None else ""
    return written


def reverse_journal(fixture: Fixture, journal: Journal) -> tuple[list[str], list[str]]:
    """Undo entries newest-first. Returns (reversed, refused).

    A refused entry is not a failure of this function - it is the honest report
    that the journal never captured enough to undo that step. Callers must
    surface it, never swallow it.
    """
    reversed_ok, refused = [], []
    for rec in reversed(journal.lines[1:]):
        target = rec["target"]
        if not rec.get("reversible"):
            refused.append(target)
            continue
        if rec["action"] == "create":
            fixture.values.pop(target, None)
        else:
            if rec.get("secret"):
                refused.append(target)   # hash retained, value not restorable
                continue
            fixture.values[target] = rec["prior"]
        reversed_ok.append(target)
    return reversed_ok, refused


# ------------------------------------------------------------------ whatif ---

def plan_readonly(fixture: Fixture, mutations: list[Mutation]) -> dict:
    """-WhatIf equivalent: describe intent, touch nothing, prove it.

    Returns the planned set plus the fixture digest before and after, so a
    caller can assert G-006 mechanically instead of trusting a comment.
    """
    before = fixture.digest()
    plan = {
        "reversible": [m.target for m in mutations if m.reversible],
        "irreversible": [m.target for m in mutations if not m.reversible],
        "would_apply": len(mutations),
    }
    plan["digest_before"] = before
    plan["digest_after"] = fixture.digest()
    plan["mutated"] = plan["digest_before"] != plan["digest_after"]
    return plan


# ------------------------------------------------- real-schema interop (V-099) --

def load_poc_journal(path: Path) -> tuple[list[dict], bool, str]:
    """Read a journal WRITTEN BY the PowerShell, verifying it the way it does.

    Returns (records, chain_ok, reason). The header is records[0]; entries follow.
    Verification reproduces Test-JournalChain: insertion-order JSON, prev_hash
    linkage from all-zeros, and this_hash recomputed over every field except
    itself.
    """
    path = Path(path)
    raw = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not raw:
        return [], False, "journal empty"
    records = []
    for line in raw:
        records.append(json.loads(line, object_pairs_hook=OrderedDict))
    expected = ZERO_HASH
    for i, rec in enumerate(records, 1):
        if rec.get("prev_hash") != expected:
            return records, False, f"chain break at line {i}"
        body = OrderedDict((k, v) for k, v in rec.items() if k != "this_hash")
        if sha256_text(canonical_ps(body)) != rec.get("this_hash"):
            return records, False, f"hash mismatch at line {i}"
        expected = rec["this_hash"]
    return records, True, "chain intact"


def plan_reversal(records: list[dict]) -> dict:
    """Decide, from PoC-schema records, what can be undone. Newest first.

    This is the function Invoke-JournalReverse is required to agree with. It
    refuses rather than guesses: an entry whose prior_value_restorable is false,
    or whose prior_value is absent, is reported by name and never applied.
    """
    reversible, refused, unsupported = [], [], []
    for rec in reversed(records[1:]):            # skip header
        target = rec.get("target")
        action = rec.get("action")
        if action not in ("delete", "overwrite", "create"):
            unsupported.append({"target": target, "action": action,
                                "why": "not a state mutation; nothing to reverse"})
            continue
        # Irreversibility is declared, not inferred: a phase that changes
        # hardware identity may HAVE a restorable prior value and still must not
        # be reversed automatically.
        if rec.get("irreversible") is True:
            refused.append({"target": target, "action": action,
                            "kind": rec.get("prior_value_kind") or "none",
                            "why": "journaled as IRREVERSIBLE - this tool cannot undo it"})
            continue
        if not rec.get("prior_value_restorable"):
            kind = rec.get("prior_value_kind") or "none"
            why = (f"prior value not restorable ({kind}) - a hash cannot be inverted"
                   if "hash" in kind or "sha256" in kind
                   else f"prior value not restorable ({kind})")
            refused.append({"target": target, "action": action, "kind": kind, "why": why})
            continue
        reversible.append({"target": target, "action": action,
                           "prior_value": rec.get("prior_value")})
    return {"reversible": reversible, "refused": refused, "unsupported": unsupported}


# ------------------------------------------- installation binding (§8 S7) ---

def verify_installation_binding(
    header: dict | None,
    expected_machine: str | None,
    expected_tenant_id: str | None = None,
    expected_tool: str = "Invoke-AdversarialTenantIR",
    expected_tool_version: str | None = "0.1.0-skeleton",
) -> tuple[bool, str, list[str]]:
    """Verify journal header installation binding (fail-closed, §8 S7).

    Mirrors Test-JournalInstallationBinding in Invoke-AdversarialTenantIR.ps1:
    machine, tool, tool_version, and tenant_id (when either side specifies a
    tenant) must match case-insensitively. Returns (bound, reason, mismatches).
    """
    mismatches: list[str] = []
    if not isinstance(header, dict):
        return False, "header-missing", ["header-missing"]

    def _norm(val: object) -> str:
        return "" if val is None else str(val).strip()

    j_machine = _norm(header.get("machine"))
    e_machine = _norm(expected_machine)
    if not j_machine or not e_machine or j_machine.lower() != e_machine.lower():
        mismatches.append("machine-mismatch")

    j_tool = _norm(header.get("tool"))
    e_tool = _norm(expected_tool)
    if not j_tool or not e_tool or j_tool.lower() != e_tool.lower():
        mismatches.append("tool-mismatch")

    if expected_tool_version is not None:
        j_ver = _norm(header.get("tool_version"))
        e_ver = _norm(expected_tool_version)
        if not j_ver or not e_ver or j_ver.lower() != e_ver.lower():
            mismatches.append("tool-version-mismatch")

    j_tenant = _norm(header.get("tenant_id"))
    e_tenant = _norm(expected_tenant_id)
    if j_tenant or e_tenant:
        if not j_tenant or not e_tenant or j_tenant.lower() != e_tenant.lower():
            mismatches.append("tenant-mismatch")

    if mismatches:
        return False, ", ".join(mismatches), mismatches
    return True, "installation binding verified", []


def reverse_journal_bound(
    fixture: Fixture,
    journal: Journal,
    expected_machine: str,
    expected_tenant_id: str | None = None,
    expected_tool: str = "Invoke-AdversarialTenantIR",
    expected_tool_version: str | None = "0.1.0-skeleton",
) -> tuple[bool, str, list[str], list[str]]:
    """Fail-closed rollback: verify chain AND installation binding before reversing.

    Returns (ok, reason, reversed_targets, refused_targets). On chain failure or
    foreign installation binding, mutates NOTHING and returns refused=['*'].
    """
    chain_ok, chain_reason, _ = Journal.verify(journal.path)
    if not chain_ok:
        return False, f"chain-invalid: {chain_reason}", [], ["*"]

    header = journal.lines[0] if journal.lines else None
    bound, bind_reason, _ = verify_installation_binding(
        header,
        expected_machine=expected_machine,
        expected_tenant_id=expected_tenant_id,
        expected_tool=expected_tool,
        expected_tool_version=expected_tool_version,
    )
    if not bound:
        return False, f"binding-refused: {bind_reason}", [], ["*"]

    reversed_ok, refused = reverse_journal(fixture, journal)
    return True, "reversed", reversed_ok, refused

