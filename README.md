# ATP-GROUP-Hostile-Tenant-Remediation-PoC-
Defensive PowerShell 5.1 IR PoC for adversarial Entra/Intune/Autopilot tenant eviction — UEFI variable forensics, identity &amp; PRT clearing, network containment. Audit-mode default. Zero outbound calls. Research use only

My name (Alex Eska) is a pseudonym -  my real name is not shared for for privacy purposes - everything else is real.

---

## Operations

This repository is driven by a **standing contract**: a single prompt that is
pasted verbatim into every Arena Agent Mode turn.

- **Contract:** [`STANDING-CONTRACT-v3.md`](STANDING-CONTRACT-v3.md) — v3.0.0
  (2026-12-04). This is the prompt to paste. It replaces v2.
- **Durable state (created on first run):** `MAINTENANCE.md`, `HANDOFF.md`,
  `agent/*`, `validation/records.json`.
- **Next turn's starting point:** `HANDOFF.md` — a 20-line briefing written for a
  model that has never seen the conversation.

Paste the contract, keep the GitHub connector on, and the agent locates itself,
takes exactly one verified step, and leaves the repository resumable. Nothing else
needs to be pasted.

### Honest boundaries

Local code cannot unenroll the device server-side, delete Entra/Intune records,
revoke tokens, or unlock DFCI. Those are documented companion actions
(`docs/COMPANION-ACTIONS.md`), summarized in §17.3 of the contract. The PoC claims
*containment* and *local remnant removal* at the evidence level actually attained —
never cloud remediation.

Containment is defense in depth, not a sandbox: a determined local administrator
can undo DNS and firewall policy. The contract requires the residual-risk register
to say so.

### What a negative Device Link result actually means

The firmware API is a name-plus-GUID lookup. It cannot answer "which variables
exist in this namespace", so **any** fixed list of names — Microsoft's four, the
community's three, field tooling's five, or this tool's union of six — can only
ever fail to *find* a variable, never prove one absent (R-0031, R-0038).

The detector therefore also *attempts* full-namespace enumeration through the
undocumented ntdll export `NtEnumerateSystemEnvironmentValuesEx`. This is worth
being precise about, because the result changes what the report may claim:

- `AVAILABLE` — the list was read. A variable in the Device Link namespace that
  no published list names is reported as a HIGH finding, and association is
  reported present even if all six known names are absent. Only here is "not in
  the list" meaningful.
- `UNAVAILABLE` — this build does not expose the export, or refused the call.
  Coverage is **partial and stated as such**. The absence verdict remains
  `NO-KNOWN-VARIABLE-PRESENT`, which is deliberately not the same as "clean".
- `FAILED` — the call errored or returned an untrustworthy buffer. Also unknown,
  with the reason carried into the report.

Two consequences for anyone reading a report from this tool. First, on a build
where enumeration is unavailable, a negative result is evidence about six names
and nothing more; the honest alternative at that point is an offline EFI-shell
review, which requires a reboot and physical access. Second, the enumeration
path is **undocumented**: it is not covered by any Microsoft support contract and
can change or disappear between builds. It is used because it reads, never
writes, and because the alternative is asserting a negative this tool cannot
know — but it is `L0` like everything else here until it is run on hardware.

### Validation reality

The sandbox is Linux. Windows PowerShell, DISM, WMI, UEFI variable access, VM,
hardware, and boot behavior are all `NOT RUN` until a human attests to a run.
Linux sandbox results do not establish Windows PowerShell, DISM, firmware, UEFI
variable, hardware, or boot behavior.

### Legal

Defensive research PoC for lawful-owner investigation and remediation. GPLv3 — see
[`LICENSE`](LICENSE). Never execute remediation against a machine you do not own or
are not authorized to remediate.
