# MAINTENANCE lap-3 — TURN 49 detail (S3-06 ASUS DriverHub)

Rolled out of `MAINTENANCE.md` at turn 51, when that file reached 250/250.


- **L1 -> L2, and the promotion changed the design.** NVD (source ASUS) states
  the range as **"Affected before 1.0.6.0"**, so exposure is a VERSION
  COMPARISON, not a vendor claim. Shipped `Compare-DriverHubVersion` (pure,
  numeric per segment; `UNPARSEABLE` for absent input, never 0.0.0.0) and
  `Get-DriverHubExposureState` (FIXED / VULNERABLE / VERSION-UNKNOWN /
  NOT-LOCATED / UNREADABLE; worst-case rank `LESS > UNPARSEABLE > EQUAL >
  GREATER`). Read-only; the RPC port is a constant and is NEVER probed.
- **two claims deliberately NOT carried into code.** No CVSS is stored: the
  circulated scores disagree (3462: 8.4 vs 7.5; 3463: 9.4 vs 9.6) and NVD rates
  neither (§4.3 blocks a disputed number, PB-0111). ASUS's "limited to
  motherboards" text is relayed by NVD but disputed by the discloser, so there
  is **no chassis filter** in the detector.
- **`NOT-LOCATED` is a coverage statement, not a clean bill** - ASUS publishes
  no install path and DriverHub arrives via WPBT, so a relocated install is
  invisible.
- **mutation 18/18 after two rounds.** Round one: 12/14. A comparator that read
  only the FIRST segment survived - it gets 1.0.10.0 vs 1.0.6.0 wrong. Fixed
  with the repo's own precedent (a Python reference implementation in the tests,
  as for the EFI parser), then 4/4 reference mutants died (PB-0112). One
  remaining survivor proved EQUIVALENT (trailing-zero loop is redundant given
  positional padding; 0 differences in 200,000 random pairs) and that is now
  pinned by a test rather than quietly deleted (PB-0113).
- **next**: CVE-2022-21894 (BlackLotus ESP persistence - needs an ESP writer
  scan), or the WDAC WPBT blocking policy, the one S3 countermeasure unshipped.

