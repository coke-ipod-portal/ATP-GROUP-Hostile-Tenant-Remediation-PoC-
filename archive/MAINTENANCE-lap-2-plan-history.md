# Lap-2 PLAN history - completed entries rolled at turn 43

Moved verbatim out of `MAINTENANCE.md` when it reached the 250-line cap (§5).
Newest first, as they appeared.

0a10. **Turn 42 was the S2 WRAP, and it found a clause with no code behind it.**
   The instruction was to audit the five §8 S2 EXIT clauses against evidence
   rather than assume detector coverage exhausted them. Four were met. Clause 4,
   "read-only Secure Boot audit", was not: `PK/KEK/db/dbx` occurred three times in
   the PoC and every hit was a COMMENT saying they are never written. The nearest
   real detector read `HKLM\...\SecureBoot\Servicing` - the OS's account of key
   rotation - which a hostile tenant does not control the truth of (R-0040).
   Now `Get-SecureBootKeyStoreState` reads all four variables across the TWO
   namespaces they actually live in, hashes exactly the bytes returned, and takes
   no write path. `dbx` absent is rendered as LEGITIMATE, and revocation currency
   is pinned to UNKNOWN because no revocation list ships and no network call is
   made. Mutation 5/10 on first pass - K-06..K-09 all asserted that a string
   EXISTED rather than that a live branch decided, the same defect class as turns
   38-41 - repaired to 10/10 with no PoC edits. PB-0102 records the class.
   **NEXT TURN: advance the cursor S2 -> S3** (WPBT forensics, firmware CVEs, OEM
   persistence, WinRE). Do not start S3 in this turn; the wrap had to land first.
0a9. **Turn 41 built S2-03 and had to correct the contract to do it.** S2-03 was the
   last S2 row with no detector, held at NONE since turn 32 because R-0033 was L1.
   Research settled it the other way: the contract's line
   "Autopilot_Marker (FORCED_NETWORK_FLAG)" conflates TWO different variables.
   FORCED_NETWORK_FLAG is the TenantLockdown CSP's RequireNetworkInOOBE carrier -
   Dell documents it as OEM-readable, "part of the operating system and not part of
   the managed BIOS" - so a four-byte value with byte[0]=1 forces a network
   connection at OOBE and survives a re-image. AUTOPILOT_MARKER is separate, and a
   Microsoft-hosted answer says it "cannot be used to identify whether a device is
   enrolled in Autopilot". **A set flag therefore proves OOBE will demand a network,
   which on a hostile-tenant device is exactly what blocks offline recovery - and it
   proves nothing about enrollment.** The old test banned the GUID outright; it was
   replaced, not deleted, by a narrower and stronger rule: the flag may be probed,
   the enrollment marker may never decide enrollment. 10/10 mutants after repair;
   first pass 7/10, and O-09 (UNKNOWN rendered as clear because the disclaimer text
   merely EXISTED in the branch) was the one that mattered.
0a8. **Turn 40 finished what turn 39 started, and found that it had shipped half a
   feature.** The enumeration computed EnumerationStatus and
   UnknownNamespaceVariables and wired them to nothing: the S2 branch never
   mentioned either name. That is PB-0090 - a capability is not delivered until it
   reaches an output - recurring two turns after the same defect was fixed for the
   forensic read. The branch now renders all three outcomes as three DIFFERENT
   things, prints unlisted namespace variables as a HIGH finding (names only) and
   prints an explicit COVERAGE GAP rather than letting a six-name probe read as a
   complete search. **Mutation 5/8 first pass; the survivor I predicted was real** -
   moving the trailing `else` to `if ($true) {` made "enumeration complete" render
   unconditionally while every ordering assertion passed. Position is not control
   flow: the claim must be nested in the else BODY. Two more survivors were journal
   keys present but not populated. 8/8 after repair.
0a7. **Turn 39 built the namespace-enumeration attempt the contract mandates and
   the code did not have.** §8 S2 step 2 requires it: six known names can never
   prove a variable absent, so without enumeration the detector's honest-looking
   NO-KNOWN-VARIABLE-PRESENT is an assertion it has not earned. The documented
   API cannot do it - it takes a name AND a GUID - so this uses the undocumented
   ntdll export, whose class-2 record puts Name at +24, not the +20 a note here
   assumed; parsing with +20 reads Attributes as the name and produces garbage
   with no error. Three outcomes (AVAILABLE/UNAVAILABLE/FAILED), because a
   two-valued version reports an enumeration that never ran as an empty
   namespace, which is PB-0079 again. 10/10 mutants. **The first run was 7/10 and
   all three survivors were in the predicate and branch logic - PB-0096's lesson
   failing in code written the turn after that guard landed.** Both directions
   were silent: dropping the namespace clause made all of NVRAM a finding,
   flipping -notcontains made the filter never fire.
