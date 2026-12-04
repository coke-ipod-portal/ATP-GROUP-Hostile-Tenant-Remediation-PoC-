# MAINTENANCE lap-3 — TURN 52 detail (S3-09 WinRE)

Rolled out of `MAINTENANCE.md` at turn 52 to keep the file under its §5 cap.


- **the naive check answers backwards.** "Is `Winre.wim` in
  `C:\Windows\System32\Recovery`?" is the obvious question and it is inverted:
  `reagentc /enable` **MOVES** the image onto the recovery partition, so on a
  healthy device the file is ABSENT from its documented default location and its
  PRESENCE means the move never completed (R-0058). A detector written on the
  instinct reports every healthy machine as damaged and every stalled one as fine.
- **three facts kept apart**: REGISTRATION (`reagentc /info`, English labels only -
  a localized output that does not parse is **UNKNOWN, never Disabled**),
  PARTITION IDENTITY (GPT type `de94bba4-…`; an unreadable type is UNKNOWN, not
  INVALID), IMAGE PRESENCE (inverted, above). Five states; only
  `HEALTHY-ON-PARTITION` is OK.
- **ReAgent.xml is history, not state** (R-0059): `Read-ReAgentXmlState` reports
  every field as a HISTORICAL claim and sets `ClaimsAreCurrent = $false` on every
  path, because the file records the last used location and survives a disable.
- **`reagentc /disable` is the tempting cleanup and it is the destructive one.**
  No mutating reagentc verb, no diskpart, no partition/GPT edit exists in the
  file - pinned by an ALLOWED-SET test (`& reagentc` must be `/info`), not by a
  denylist.
- **PB-0119, fourth sighting of the same family.** That ban first fired on the
  function header naming the verbs it refuses, then on the operator guidance
  naming `reagentc /setreimage` as the repair. Strip comments AND literals, then
  anchor on invocation shape.
- **mutation 16/19 -> 19/19.** Three survivors were real and shared one shape:
  an `else` that swallows a probe failure and reports the comfortable value
  (PB-0079's family). One of my fixes failed on correct code first - bounding a
  branch at the next `else {` cut a block containing a nested inline `$(if …)`
  in half (PB-0114 again).
- **the artifact count is now 0 and the S3 EXIT is still not met.** Those are
  different sentences, and `exit_status` now carries `artifacts_complete`,
  `exit_met` and the blockers as DATA so the renderer cannot imply otherwise.
- **next**: S3 WRAP - the §8 S3 EXIT audit read against the clause, then S9 doc
  sync and the lap rollover.

