cursor: S8/Lap 2 | contract: 3.0.0 (match) | branch: arena/c9505a96-atp-group-hostile-tenant-remed
last green: python3 tools/validate.py && python3 -m unittest discover -s tests (run them - never trust a count written here; PB-0009)
next action (single): SOURCE THE ENDPOINT LIST. data/block-rules.json holds 3 structurally complete rules with emittable=false because no research entry supports any hostname. Run an R-Cycle (watchlist class: containment denylist currency), file R-0005+ with URL + retrieval date + quote for each hostname, then set source=[R-000n] and emittable=true on the rules that are supported. Do NOT flip emittable=true without a supporting claim - V-100 and test_block_rules both refuse it.
start command: python3 tools/state.py && /tmp/tsvenv/bin/python tools/validate.py; python3 -m unittest discover -s tests
metrics: python3 tools/state.py drift  -- never hand-type a number (PB-0016, V-097). Per-turn components are NOT inherited (PB-0021).
PS syntax: V-031 via tree-sitter-powershell. Without it V-031 is NOT RUN, never PASS. V-030 needs real pwsh.
trap: a provenance check that only confirms the cited id EXISTS is a false green (PB-0030). Compare the target token against the cited claim text. R-0001..R-0004 are enrollment-typing claims and support NO endpoint hostname.
trap: a collateral test that asserts only BLOCKED proves the rule fires, not that it left anything working. Every rule needs >=1 expect=allowed (PB-0031).
trap: namespace blocks must sit at the NRPT layer; an IP-layer namespace block resolves to shared addresses and takes out unrelated services.
do not: mutate agent/ or validation/ from a check or test (V-096); leave a refused delta in agent/deltas/ (PB-0015); emit a rule marked emittable=false
open blocker: no Windows host, so no rule here has ever been applied to a live NRPT or firewall. S1-A1 registry reads have also never executed.
