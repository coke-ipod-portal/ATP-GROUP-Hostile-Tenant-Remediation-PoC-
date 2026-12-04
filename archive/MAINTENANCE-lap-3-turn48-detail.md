# Turn 48 stabilization — full narrative (rolled at turn 49 when
# MAINTENANCE.md passed 250 lines, §5). The durable record is
# agent/TURNLOG.jsonl turn 48 and CHANGELOG.md.

## TURN 48 — STABILIZATION (discharged)

- **why it was a stabilization turn.** Turn 47 closed at **drift 4**
  (`false_claims 3x1` + `advisory_debt 1x1`), which §6.9 says forces the next
  turn to stabilize. `tools/state.py` printed **drift 1 -> normal work** at the
  start of turn 48, because the per-turn components reset. Both numbers were
  right about different questions; the ledger wins, so stabilization was owed.
  The mismatch is recorded, not dropped: turn 47's row keeps `total: 4`.
- **the fix (this turn's highest-value change).** The MANDATE is now state
  separate from the SCORE. `state.py` emits `prior_turn_drift`,
  `stabilization_mandated` and `stabilization_reason`; `sitrep()` prints
  `STABILIZATION (turn N closed at drift X)` on the first turn after any
  drift>=4 turn, even when that turn's own score is 0. A per-turn score cannot
  enforce a carry-over obligation. Guarded by G-082 (7 tests, 11/11 mutants).
- **advisory debt paid.** G-013 was `PLANNED` while **V-072 had implemented it
  all along** — a paid guard misfiled as debt, inflating `advisory_debt` by 1.
  Now PASSING and cross-referenced to V-108. **Guards 86, all PASSING, 0
  planned** (was 82 with 1 planned).
- **three phantom `pending:` guards closed.** PB-0002 (named no guard, said
  `--`), PB-0004 (`pending:G-005`, which is PASSING), PB-0108 (V-114 shipped
  last turn). Re-linked to the guards that actually exist. The two remaining
  pendings — PB-0006/GUARD-0016 and PB-0074/GUARD-0049 — are genuinely
  unbuilt and stay honestly declared.
- **expiring claims re-verified against primaries (not merely re-dated).**
  R-0007 endpoint confirmed verbatim → 2026-12-18. R-0037 (KB5068202 re-read):
  the three-status enum is **unchanged**, but its change log shows
  `UEFICA2023ErrorEvent`/`BucketHash`/`ConfidenceLevel` added 2026-02-20 and
  `AvailableUpdatesPolicy` 2026-03-20, the latter explicitly *"For reference
  only – do not update this key through the registry"*. R-0026 re-read: the
  undocumented `PackageLocations` registry half is **still single-sourced at
  L1** and still not implemented, but Microsoft's own "How provisioning works"
  page corroborates the *impact* premise — image-embedded packages apply
  *"regardless of whether the package is signed and trusted"*. → 2027-01-18.
- **acted on R-0037 in code.** `ROTATED` now says it is a **device-local**
  success signal that does not assert the certificate set is current; the S10
  render prints `AvailableUpdates` as reference-only (never a verdict) and
  hedges that ROTATED does not prove the **latest dbx** — point at S3.
  Guarded by G-083 (5 tests, 7/7 mutants).
- **state at close**: validator 52/0/2 GREEN (54 checks) · **500 tests** ·
  guards 86/86 · playbook 110 (109 ACTIVE) · research 50 (49 VALID) · turnlog
  50 · S3 coverage 5 rows · mutation **127/127 across 12 harnesses** ·
  drift **0**. No `pwsh`: V-030 still NOT RUN.
- **next**: resume S3 at CVE-2022-21894 (needs an ESP writer scan) or the ASUS
  DriverHub pair — but those two are **L1-sourced**, so retrieving a primary
  advisory comes *first*.

