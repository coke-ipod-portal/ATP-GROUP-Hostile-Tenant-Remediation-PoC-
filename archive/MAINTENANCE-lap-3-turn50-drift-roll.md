# MAINTENANCE lap-3 roll — turns 34-49 detail

Rolled out of `MAINTENANCE.md` at turn 50, when that file reached 249/250.
Nothing here is superseded: `python3 tools/state.py drift` remains the source
of truth for drift, `agent/RESEARCH.jsonl` for claims.

## TURN 48 — STABILIZATION (discharged)

- summary: turn 47 closed at drift 4 so §6.9 forced this turn. Full narrative
  in `archive/MAINTENANCE-lap-3-turn48-detail.md`. Three durable outcomes:
  (1) the §6.9 MANDATE is now state separate from the per-turn SCORE
  (`stabilization_mandated`, G-082), because a score that resets each turn
  reported "normal work" on a turn the contract mandated for stabilization;
  (2) advisory debt paid - G-013 was PLANNED while V-072 already implemented it;
  (3) three phantom `pending:` playbook guards re-linked to guards that exist.
  R-0007/R-0037 re-verified to 2026-12-18, R-0026 to 2027-01-18 (still L1).


## DRIFT lines, turns 34-47

- turn 34 (2026-12-04T00s190, ADOPT): **drift 2** — advisory_debt 2
- turn 35 (2026-12-04T00s200, ADOPT): **drift 2** — advisory_debt 2
- turn 36 (2026-12-04T00s210, ADOPT): **drift 2** — advisory_debt 2
- turn 36b (2026-12-04T00s211, ADOPT): **drift 2** — advisory_debt 2 (correction record;
  +1 false_claim self-logged for the G-009 claim, scored in the next stabilization)
- turn 37 (2026-12-04T00s220, ADOPT): **drift 2** — advisory_debt 2
- turn 38 (2026-12-04T00s230, CALIBRATION): **drift 1** — advisory_debt 1 (down from 2;
  V-113 added and the open P1/P2 split narrowed to 1/3)
- turn 39 (2026-12-04T00s240, ADOPT): **drift 1** — advisory_debt 1
- turn 40 (2026-12-04T00s250, ADOPT): **drift 1** — advisory_debt 1
- turn 41 (2026-12-04T00s260, ADOPT): **drift 1** — advisory_debt 1
- turn 41b (2026-12-04T00s261, ADOPT): **drift 1** — advisory_debt 1 (stale mutation
  harness diagnosed as PATTERN BROKEN, not a guard regression; PB-0101)
- turn 42 (2026-12-04T00s262, ADOPT): **drift 1** — advisory_debt 1 (S2 WRAP: clause 4
  of five had no detector, closed with S2-05; mutation 5/10 then 10/10; PB-0102)
- turn 43 (2026-12-04T00s263, ADOPT): **drift 1** — advisory_debt 1 (S3-01 WPBT;
  cursor advanced; mutation 10/10 FIRST PASS; R-0041/R-0042; PB-0103; G-076)
- turn 44 (2026-12-04T00s264, ADOPT): **drift 1** — advisory_debt 1 (S3-02 PXE
  exposure; mutation 11/11 FIRST PASS; R-0043/R-0044; PB-0104; G-077)
- turn 44b (2026-12-04T00s265, ADOPT): **drift 1** — advisory_debt 1 (ledger +
  docs sync for the same turn; no code change)
- turn 46 (2026-12-04T00s267, ADOPT): **drift 1** — advisory_debt 1 (S3-04
  life-cycle table; mutation 12/14 then 14/14 after 3 tests that closed a guard
  which computed and discarded, and a hardcoded exploitation value; R-0047/R-0048;
  PB-0106; G-079)
- turn 45 (2026-12-04T00s266, ADOPT): **drift 1** — advisory_debt 1 (S3-03
  Hydroph0bia; mutation 12/15 then 15/15 after 3 branch-direction tests exposed real
  gaps; R-0045/R-0046; PB-0105; G-078)
- turn 47 (2026-12-04T530000, ADOPT): **drift 4** — false_claims 1 · advisory_debt 1
  (corrected turn 46's false completion; V-114 caught 4 dropped CVEs on first run;
  S3-05 dbx revocation content; mutation 12/15 then 15/15; R-0049/R-0050;
  PB-0107/PB-0108; G-080/G-081). **This is the turn that mandated turn 48.**
