cursor: S7/Lap 2 | contract: 3.0.0 (match) | branch: arena/c9505a96-atp-group-hostile-tenant-remed
last green: python3 tools/validate.py && python3 -m unittest discover -s tests (run them - never trust a count written here; PB-0009)
next action (single): STABILIZATION IS OVER (drift 3). S7's exit criterion is now met - journal chain verified, rollback symmetry proven in the model AND the PoC has a reversal body, irreversible ops labelled and refused by name. Move to S8: pay G-012 by writing tests/test_block_rules.py plus the S5 block-rule data file, asserting every rule carries purpose/breaks_if_wrong/rollback/collateral_test.
start command: python3 tools/state.py && /tmp/tsvenv/bin/python tools/validate.py; python3 -m unittest discover -s tests
metrics: python3 tools/state.py drift  -- never hand-type a number (PB-0016, V-097). Per-turn components are NOT inherited (PB-0021).
PS syntax: V-031 via tree-sitter-powershell. Without it V-031 is NOT RUN, never PASS. V-030 needs real pwsh.
trap: two artefacts agreeing in PROSE is not agreement (PB-0025/PB-0027). If you add a field to the PoC journal you MUST update POC_ENTRY_FIELDS in tools/journal.py in the same commit or V-099 goes RED.
trap: PowerShell hashes [ordered] INSERTION order, not sorted keys. canonical_ps() preserves order; canonical() sorts. Using the wrong one rejects every real journal.
trap: reversal must refuse loudly - never report a partial restore as complete. Two printed blocks (CI-6), every refusal by name with a reason.
trap: a hash cannot be inverted. A SECRET is irreversible by construction (PB-0024).
do not: mutate agent/ or validation/ from a check or test (V-096); add a firmware phase without SeSystemEnvironmentPrivilege handling (V-026); leave a refused delta in agent/deltas/ (PB-0015)
open blocker: no Windows host. S1-A1's registry reads have NEVER executed. Invoke-JournalReverse parses and is structure-tested, but has never run under PowerShell - the store-level reversal writes do not exist yet and Rollback mode says so.
