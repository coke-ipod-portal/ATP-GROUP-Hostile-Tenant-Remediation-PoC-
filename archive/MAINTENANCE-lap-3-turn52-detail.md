# TURN 52 detail (S3-09 WinRE) - rolled at turn 53

## TURN 52 — S3-09 WinRE: the last artifact, and its check runs backwards

- **the naive check answers backwards**: `reagentc /enable` MOVES `Winre.wim` onto
  the partition, so on a healthy device the file is ABSENT from its default
  location and PRESENCE means the move stalled (R-0058). Three facts kept apart
  (registration / partition identity / image presence); localized `reagentc`
  output is UNKNOWN, never Disabled; `ReAgent.xml` is history, not state
  (R-0059). `reagentc /disable` is the tempting cleanup and the destructive one,
  pinned by an ALLOWED-SET test. Mutation 16/19 -> 19/19. **Artifact count 0;
  §8 S3 EXIT NOT met** - and `exit_status` now carries those as separate DATA.

