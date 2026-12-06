# DRIFT roll — Lap 8, turns 80–84

Rolled out of `MAINTENANCE.md` on turn 85 to respect the §5 250-line cap.
These entries were the live DRIFT section; `tools/validate.py` V-107 counts
`archive/*drift*.md` entries as covered, so rolling preserves coverage.

- turn 84 (2026-12-05, RESEARCH-ONLY / S5): **drift 0** — GitHub connector unsupported; authenticated `gh` CLI opened PR #4 against `main`. Commit `140deeb` was pushed on the managed branch. Canonical validator before commit: 53 pass, 0 fail, 2 NOT RUN; 819 tests. GitHub checks were in progress when queried. No lab or Windows/VM/hardware/firmware/reboot/WinRE tests ran; all Review-52 findings remain open.
- turn 83 (2026-12-05, RESEARCH-ONLY / S5): **drift 0** — connector `unsupported`, so no source/test implementation. The predicted Linux validator recheck exited 0: 53 pass, 0 fail, 2 NOT RUN, 819 tests. No Windows, VM, hardware, firmware, reboot, or lab tests ran; all Review-52 findings remain open.
- turn 82 (2026-12-05, RESEARCH-ONLY / S5): **drift 0** — user deferred lab testing; the plan, maintenance note, and handoff now keep lab/VM/hardware/firmware/reboot domains `NOT RUN`. Connector `unsupported`, so no source/test work. Linux validator stayed GREEN (53/0/2, 819 tests).
- turn 81 (2026-12-05, RESEARCH-ONLY / S5): **drift 0** — connector `unsupported`; static triage recorded for #1/#4/#42 only. Initial validator was RED (51/2/2) because stale HANDOFF `head: d3b183b` was not an ancestor of shallow HEAD `6c2d70b` (V-108; V-109 split mismatch followed); updating the handoff to observed HEAD restored GREEN 53/0/2 with 819 tests. No source/test/records changes made this turn; pre-existing dirty diffs were preserved. Windows PowerShell NOT RUN.
- turn 80 (2026-12-05, RESEARCH-ONLY / S5): **drift 0** — prediction matched; connector `unsupported`, so the turn added only the 52-row open/unverified acceptance plan and navigation/state notes. Post-edit validator 53/0/2 GREEN, 819 tests (1 Windows-only skip), plan structure 52/52, PoC digest unchanged. No source/test changes, remote check, commit, or push.
