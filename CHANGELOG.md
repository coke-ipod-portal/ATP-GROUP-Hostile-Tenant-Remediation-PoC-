# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project does not yet follow semantic versioning; the PoC version is pinned in
`validation/records.json` and the governing contract version in
`agent/CONTRACT.sha256`.

## [Unreleased]

### Added
- `tools/validate.py` — canonical Linux validator, 25 checks, PASS/FAIL/NOT RUN,
  contract-clause mapping, honest oracle tiering (no `pwsh` → parse is NOT RUN).
- Learning substrate scaffolding: `agent/PLAYBOOK.jsonl` (6 entries),
  `agent/deltas/20261204T000000.json`, `agent/GUARDS.json` (15 guards),
  `agent/CONTRACT.sha256`, `agent/RESEARCH.jsonl`, `agent/TURNLOG.jsonl`.
- `validation/records.json` schema with all Windows/VM/UEFI domains `NOT RUN`.

- `tools/playbook.py` — deterministic, idempotent delta merger (ADD/BUMP/CONTEST/
  SUPERSEDE/RETIRE) with refusals for HIGH-unguarded retire, oracle/SRC removal,
  duplicate sig, unknown pid, and partial-batch atomicity. 12 entries rebuilt by
  replaying 3 deltas; the playbook was hand-seeded in earlier turns in violation
  of §5.5 and is now derived from its deltas.
- `tests/test_playbook.py` — 18 unittest tests (pytest is absent in the sandbox).

### Changed
- Generic base64-shape secret detection removed after it produced a false
  positive on camelCase identifiers; see PB-0001. Blob detection is not claimed.

### Fixed
- Silent-success write bug in the merger: `A if cond else B != C` parsed as
  `A if cond else (B != C)`, so an empty playbook was never written while the
  merger still reported success (PB-0010).
- `V-090` re-applied deltas against the live playbook, rewriting tracked state as
  a side effect of validation (PB-0011). Now replays in a temp copy.
- `V-096` compared the tree to git HEAD, so legitimate uncommitted edits looked
  like test damage. Now compares before/after the suite (PB-0011).
- The real-repo test rewrote `agent/PLAYBOOK.jsonl`; it now copies to a temp root.

`[Unreleased]` stays open: no S1 detector exists yet.
