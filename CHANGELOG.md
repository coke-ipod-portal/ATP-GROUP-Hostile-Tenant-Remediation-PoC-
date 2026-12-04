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

### Changed
- Generic base64-shape secret detection removed after it produced a false
  positive on camelCase identifiers; see PB-0001. Blob detection is not claimed.

### Fixed
- Nothing yet. `[Unreleased]` stays open until S1 has an implemented detector.
