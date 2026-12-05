cursor: R-Cycle / Lap 5 (L5-01 S5 EXIT READY turn 60; L5-02/L5-03 S6 EXIT READY turns 61-62 — 0 stubs; S1/S3/S10/S4/S9 EXIT MET; S2 EXIT READY)
last green: python3 tools/validate.py (55 checks, 53/0/2 GREEN) && python3 -m unittest discover -s tests (721 OK) | head: 426917a (pre-commit lag of 1 after this turn commits)
next action (single): L5-04 (Lap 5 R-Cycle) — re-verify R-0007 and R-0037 before their 2026-12-18 expiry (plus 30d cohort & §7.4 firmware/UEFI + Secure Boot servicing watchlist) and append fresh L2 claims to agent/RESEARCH.jsonl with currency tests.
start command: python3 tools/state.py && python3 tools/validate.py
trap: Never put static JWT-shaped strings inside tests/ (trips V-080 / RealRepoCleanTest — construct dynamically via base64.urlsafe_b64encode, PB-0137); keep validation/records.json mechanically regenerated (V-109) with docs/s1-coverage.json sha256.
do not: Hand-edit PLAYBOOK.jsonl; claim Windows runtime pass from Linux sandbox (L0 only); exceed 5 web searches/fetches per turn (§7.2); skip §7.4 watchlist rotation.
open blocker: Q-4 (NGC container path) and L5-05 physical lab attestation (human-only).
