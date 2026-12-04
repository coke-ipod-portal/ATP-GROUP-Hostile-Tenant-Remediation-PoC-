# Lap 1 history (archived 2026-12-04, §5 archive rule)
# Moved out of MAINTENANCE.md when it exceeded 250 lines.
# Current state lives in MAINTENANCE.md; this is narrative, not cursor.

## 2026-12-04 — S1-A1 landed; V-031 added

`S1` is now `Implemented = $true` but only as far as **detection**. The audit
branch enumerates enrollment records and prints them; it cannot remove, export,
or classify anything, and `tests/test_enrollment_fixture.py` fails if a mutation
verb appears in that branch.

Verification status, stated precisely:

| Question | Answer | Basis |
| --- | --- | --- |
| Does the PoC parse as PowerShell? | yes | V-031, tree-sitter-powershell, mutation-tested |
| Does the S1 detector run on Windows? | **unknown** | never executed; no Windows host |
| Are the registry values listed in the type table correct? | observed, not documented | R-0002; the enum is unpublished |
| Is value 14 understood? | **no** | R-0003; label says `UNRESOLVED` on purpose |

Do not upgrade the "unknown" row without an actual Windows run. A passing V-031
means the file is syntactically valid PowerShell; it says nothing about whether
`Get-ItemProperty` returns what the code expects, whether the sibling-scope paths
are right on a given build, or whether `Get-ScheduledTask` correlation matches.

To reproduce V-031 (it is `NOT RUN` without the parser):

    python3 -m venv /tmp/tsvenv
    /tmp/tsvenv/bin/pip install tree-sitter tree-sitter-powershell
    /tmp/tsvenv/bin/python tools/validate.py

The parser is deliberately **not** a repo dependency: the validator must stay
runnable on a bare Python 3 install, and an absent oracle must report `NOT RUN`
rather than be faked.

## 2026-12-04 — STABILIZATION turn (drift 11 → 10)

Triggered by §6.9, not by choice. Two defects in my own bookkeeping:

1. **The drift total was hand-typed and wrong twice.** Turn T04 recorded `4`
   where its own components sum to `6`, and `advisory_debt: 3` where §6.11
   defines debt as the PLANNED-guard count (was `8`). True total was `11`. The
   stabilization decision held either way, which is exactly why it survived.
2. **`tools/state.py` now owns the formula.** Weights are transcribed once, the
   working is printed (`3*false_claims(1) + 1*advisory_debt(7)`), and `V-097`
   re-derives every TURNLOG total. Mutation-tested three ways.

Debt paid: `G-009` (DFCI hazard must be *printed*) and `G-011` (no key-store
write in any call form) are now PASSING. The PoC had referenced DFCI three times
without ever carrying the non-unlock warning §8 S2 requires — a real gap, not a
missing string.

Two checks were written and one was deliberately thrown away:

| Check | Outcome |
| --- | --- |
| `V-076` DFCI hazard | first version PASSED after the warning was deleted, because a comment contained "bricked". Rescoped to printed output only. |
| `V-077` key-store write | PASS, and FAILs when a `SetFirmwareEnvironmentVariableW('db',…)` call is planted. |
| `V-075` retrieval cap | **reverted to NOT RUN.** It counted ACTIVE entries (15, cap 400) instead of the retrieved slice (cap 12). Shrinking real memory to satisfy it would have been the bug. |

`drift: 10` is still ≥ 4, so **the next turn is also stabilization**. That is the
mechanism working: debt is now the dominant term, so the loop refuses to build
new surfaces until the guards are paid.

## 2026-12-04 — STABILIZATION 2: phantom guards

`V-061` printed **"every guard resolves"** for several turns. It checked only
that each guard's *clause string* appeared in the contract. Four guards named
implementation files that had never been written:

| Guard | Claimed | Reality |
| --- | --- | --- |
| `G-005` | `FAILING` — secret matrix | `tests/test_redaction.py` did not exist |
| `G-006` | `PLANNED` | `tests/test_whatif.py` did not exist |
| `G-007` | `PLANNED` | `tests/test_rollback.py` did not exist |
| `G-012` | `PLANNED` | `tests/test_block_rules.py` did not exist |

`G-005` is the damaging one. It was reported **FAILING** in turn reports — an
honest-looking red light — against a file that was never created. That failure
could neither turn green nor be diagnosed, and it made the other 23 guard
statuses look more trustworthy than they were.

Corrections, all measured rather than asserted:

- `V-078` added: a `PASSING`/`FAILING` guard must name a file that exists. Only
  `PLANNED` guards may name future files, behind an explicit `pending:` prefix.
  Mutation-tested four ways (PASSING→ghost, FAILING→ghost, PLANNED without
  prefix, PLANNED with prefix).
- `G-005` set to **PASSING**: `V-080` is green and always was. The status was
  wrong, not the scanner.
- `G-005b` created for the genuinely unbuilt part and **built**: 18-test
  two-sided matrix. It fails if a rule is removed *and* if the deleted generic
  base64 rule returns — the gate the original code comment promised and nobody
  had implemented.

Debt **7 → 6**; guards passing **16 → 20**.

Scope limit, stated so nobody over-reads it: `V-078` resolves the named **file**,
not the named **symbol** inside it. A guard pointing at an existing file with a
renamed test still passes. That is unbuilt work, not a claim.

## 2026-12-04 — STABILIZATION 3: drift was measured wrong twice

Two defects, both in the instrument rather than the work.

**1. Drift could never reach zero.** `state.py` copied the *entire* previous
turn's drift dict forward. So `false_claims: 1` from one turn charged 3 points in
every later turn. `§16.3` defines completion as "drift 0" — that condition was
unreachable by construction.

`§6.9` never says whether a component is a per-turn **rate** or a cumulative
**balance**. Resolved explicitly:

| Class | Components | Behaviour |
| --- | --- | --- |
| `PER_TURN` | false_claims, contested_reliance, repeated_lesson, guard_regressions, stalled_turns, contract_hash_unlogged | reset each turn; an error must not tax turns that did not make it |
| `CUMULATIVE` | advisory_debt, unsourced_constants | carried forward; retired by work, not time |

Drift recomputed: **9 → 6**. Mutation-tested: reinstating the inheritance,
leaving a component unclassified, and overlapping the two classes all FAIL.

**2. A gate that could not close.** `§6.10` calibration (turn 6) listed every
`Result()` call with no `FAIL` path. `V-062` reported learning debt as an
unconditional `PASS` — but `§6.11` says *a turn may not start a new feature while
advisory_debt > 5*. A prohibition was being displayed as a green tick. It now
FAILS above the threshold; it went red immediately, which is correct.

**Debt paid: G-004.** `§6.6` retrieval was prose only. `state.retrieve()` now
implements the four-tier ranking, the cap of 12, and status exclusion, and
`V-075` checks it instead of saying `NOT RUN`.

The first `V-075` was self-referential — it asked `state.retrieve()` whether it
had respected `RETRIEVAL_CAP`, a constant in the same file. Mutation testing
showed raising the cap to 500 still PASSED. Fixed: the contract's 12 is a literal
in the checker, and synthetic data probes both over-cap and under-cap plus mixed
statuses. Four mutations now caught.

Debt **6 → 5**; guards passing **20 → 21**; 72 tests.

## 2026-12-04 — STABILIZATION 4: the rollback promise was false

Building `G-007`'s oracle found a design defect, not a missing test.

`Write-MutationPlan` printed, for every reversible phase:

```
rollback : reverse-apply from journal
```

`Add-JournalEntry` stored `value_sha256` — the hash of the value it **wrote** —
and no prior value at all. **A hash cannot be inverted.** Rollback was therefore
impossible for any delete or overwrite, i.e. for most of what a remediation
phase does. The promise had been printed since the skeleton was written and was
never true.

Two contract requirements had been conflated:

| Requirement | Says | Consequence |
| --- | --- | --- |
| §17.2 / CI-3 | record hashes, never raw key material | correct, and it is why only a hash was stored |
| S7 / G-007 | snapshot enough to reverse | needs the *prior value*, or an explicit `IRREVERSIBLE` label |

Satisfying the first silently violated the second. Fixed in the PoC: the journal
now carries `prior_value`, `prior_value_kind`, `prior_value_restorable`, and the
plan text no longer promises a rollback body that does not exist. A secret stays
hash-only — which makes it **irreversible by construction**, so it must be
declared as such rather than silently unrestorable.

**Also found:** hash-chain verification does **not** detect truncation of its own
tail. Remove the last entry and every remaining link still verifies. A chain
proves no edits and no reordering; it never proves completeness. `PB-0026`.

| Guard | Status | Why |
| --- | --- | --- |
| `G-006` `-WhatIf` inert | **PASSING** | `plan_readonly` + 6 tests; a mutating plan fails |
| `G-007` rollback symmetry | **still PLANNED** | reference model round-trips; the PoC has no reversal body, and secrets are unrestorable by design |

Marking `G-007` green on the strength of `tools/journal.py` would be exactly the
over-claim `PB-0025` documents. Debt **5 → 4**; drift **4** — still at threshold.


## Rolled out of MAINTENANCE.md at turn 38 (PLAN-THIS-LAP history, turns 32-35)
Kept verbatim. These entries were the plan narrative for S2 build-out; the
standing decisions they produced are summarised in MAINTENANCE.md and recorded
in full in agent/TURNLOG.jsonl (turns 32-35) and the playbook.

0a3. **Turn 35 made turn 34's read reach the operator (S2-02B).** Turn 34 built the
   forensic reader, called it, stored the result — and nothing consumed it. The
   report printed a bare verdict and the journal kept writing a hardcoded
   `sig_status='NOT-PARSED'`, which turn 34 had turned into a FALSE statement; a
   test was asserting that literal. The S2 phase now renders length, slice
   SHA-256, encoding verdict, alg, segment count, documented claim NAMES and an
   unexpected-claim COUNT behind an explicit UNVERIFIED-EVIDENCE banner, and
   journals the reader's real status. A present-but-not-read state now exists, so
   a coverage gap can never render as clean absence. Two entries: PB-0090 (a
   capability is not delivered until it reaches an output, and a test asserts the
   join) and PB-0091 (redaction guards must assert the absence of the dangerous
   MECHANISM — property indexing, dynamic member access — not the presence of
   permitted names). Both were found by mutation, and PB-0091 is the second
   sighting of PB-0089's root cause in two turns.
0a2. **Turn 34 added the pre-removal forensic read (S2-02).** `Read-DeviceLinkAssociationToken`
   reads `DeviceLinkJwtCompressed` and reports presence, byte length, the SHA-256 of
   the SLICED value, an encoding verdict, the RS256 alg, the segment count, which
   DOCUMENTED claim NAMES are present, and how many are unrecognised - as a COUNT.
   It never returns the token, the decompressed text, or any claim value, and
   `SigStatus` is `NOT-VALIDATED` with a reason attached, because no issuer key ships
   and the tool makes no network calls. Two things were learned rather than assumed:
   the firmware API returns a BYTE LENGTH against a fixed 8192-byte buffer, so the
   slice is load-bearing (hashing the buffer digests padding and gzip ignores
   trailing bytes, so the defect would have been silent); and R-0035 shows an
   independent implementation tries plain UTF-8 and Deflate as well as gzip, so
   those cases get their own verdicts (`PLAINTEXT-UNSUPPORTED`,
   `DEFLATE-UNSUPPORTED`) instead of collapsing into "not gzip" - which would have
   reported a readable association as unreadable. Both decode paths are NOT
   implemented; recording them as unsupported is the honest state.
0a. **Turn 33 repaired the S2 detector's P/Invoke surface.** The firmware read was
   declared with `IntPtr pBuffer` but called with a `byte[]`, so every probe would
   have thrown and the detector could never have reported ASSOCIATED - honest and
   useless. Two privilege paths also wrote through value-type struct fields
   (silently discarded, so AdjustTokenPrivileges got Luid=0 and returned TRUE).
   R-0034 is L1/OBSERVED-BY-INSPECTION: no pwsh here, so this is reasoned from
   signature vs call site and becomes L3 only on hardware. FirmwareMarshallingTest
   guards it (4/4 mutants).
0. **S2 has begun (turn 32).** `Get-DeviceLinkState` is read-only by design and
   probes the SIX-name union of three disagreeing published lists (R-0031); it
   reports absence as NO-KNOWN-VARIABLE-PRESENT, never "clean". Three S2 rows are
   deliberately NONE: DFCI (irreversible, highest consequence), the Autopilot
   marker namespace (R-0033 is L1 and two sources disagree on the name), and JWT
   claim extraction (unvalidated claims are UNVERIFIED evidence). Next on S2: the
   pre-removal forensic read with an explicit sig_status, then the gated removal
   path - both need DFCI/Device Link research before code.
1. **S1-04 + S1-07 are CLOSED (turn 31).** Writing the missing tests found two
   real defects in S1-04, not the one the coverage row predicted: a literal copy of
   the task path beside the sourced constant, and `-ErrorAction SilentlyContinue`
   inside the `try`, which made the `catch` unreachable so a failed enumeration
   reported "no task installed" (R-0030). S1-07 is PARTIAL by design - the
   RefreshInterval URI and 4-hour default are documented (R-0029), the on-device
   EFFECTIVE interval is not, so the applied cadence is reported UNKNOWN.
   Next: S1-06/Turn-32 work. S1-17 for context: `Get-RogueDeviceArtifactSurface` matches first-party
   tool DEFAULT FILENAMES rather than the contract's file extensions, because
   .pem/.key/.json/.pfx are shared with ordinary admin files (R-0027/R-0028); it
   never opens the files (they ARE credential stores) and its negative result is
   scoped to the roots actually searched, because both tools write relative to
   their working directory. Every S1 row now has a detector.
2. **S1 exit criterion MET** (turn 31: zero rows without a test).


## Rolled out of MAINTENANCE.md at turn 41 (PLAN-THIS-LAP history, turns 36-37)
Kept verbatim. Standing decisions they produced are in MAINTENANCE.md and the full
narrative is in agent/TURNLOG.jsonl.

0a5. **Turn 37 implemented S10 read-only and found two contract errors (R-0037).**
   The contract's S10 block treats the servicing values as interchangeable;
   Microsoft designates `UEFICA2023Status` alone as the status signal and says of
   `WindowsUEFICA2023Capable` "do not use this key when getting status" - and its
   value 1 means the certificate IS present, so branching on it reports a
   partially-rotated device as untouched. Second, `UEFICA2023Status` is a REG_SZ
   with THREE values and **no failure member**: on failure it stays `InProgress`
   with a non-zero `UEFICA2023Error`, so a detector looking for "Failed" never
   matches and calls a blocked device "in progress". Both pinned by 12 mutants.
   `Implemented` flipped to `$true`; G-016 (phase coverage) closed. **Mutation
   found four survivors on the first pass** - my worst ratio - all the same shape:
   a test asserting the string I expected near the change instead of the field
   that decides the outcome. That is PB-0089 a fourth time, so it is now the
   audit target for the next calibration turn (§6.10) rather than a new entry.
0a4. **Turn 36 built the DFCI presence probe (S2-04) and closed G-009.** The
   contract's DFCI block lists seven names and five GUIDs as separate flat lists,
   which invites the worst available mistake: reading all seven names against ONE
   namespace. That returns `ERROR_ENVVAR_NOT_FOUND` on a fully DFCI-managed device,
   so the probe reports a confident, permanent false absence. R-0036 binds each
   name to its own GUID and 13 tests pin the exact mapping. `_SPP`/`_IPCVN` are
   probed but labelled SPP storage, never counted as a DFCI control. The settings
   XML is deliberately not parsed. A single IBV report that erasing these variables
   by firmware reflash causes UNENROLMENT is printed as a warning, not asserted.
   Remaining S2 row: S2-03 (Autopilot OOBE marker) stays NONE - R-0033 is L1 and
   its two sources disagree on the variable name.
