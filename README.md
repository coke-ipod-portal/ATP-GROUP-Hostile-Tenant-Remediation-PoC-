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

### What v3 changes over v2 (why the prompt is different)

| Area | v2 | v3 |
|---|---|---|
| Learning memory | 60 prose lessons, rewritten in place | Itemized playbook entries merged by deterministic deltas; immune to context collapse; `rrr` gate stops a confident-but-wrong explanation from being reused |
| Reflection input | Free-form self-diagnosis | Machine-extracted `FAILURE-SIGNALS` block (`tools/signals.py`) |
| Model rotation | Assumed continuity | `HANDOFF.md` bridge + `CONTRACT.sha256` freshness check |
| Evidence honesty | "record evidence levels" | No-fiction clause, oracle tiers (PARSER/UNIT/HEURISTIC), derived-not-recalled SITREP |
| Secure Boot | audit only | plus S10 trust-chain currency (2011 CAs expired Jun–Oct 2026) |
| Firmware CVEs | stated as fact | advisory→merge→release→vendor→KEK lifecycle kept separate and dated |
| DFCI | warning | explicit lock-out hazard: deleting the profile does *not* unlock firmware |
| MDM channels | classic enrollment | plus MMP-C / Declared Configuration / IME as first-class persistence |
| Containment | four layers | NRPT-first for broad blocks, explicit DoH/DoT/DoQ policy, "never Require" rule, shared-IP collateral |
| Irreversibility | rollback symmetry | `IRREVERSIBLE` labelling; UEFI/DFCI/TPM explicitly non-symmetric |

### Honest boundaries

Local code cannot unenroll the device server-side, delete Entra/Intune records,
revoke tokens, or unlock DFCI. Those are documented companion actions
(`docs/COMPANION-ACTIONS.md`), summarized in §17.3 of the contract. The PoC claims
*containment* and *local remnant removal* at the evidence level actually attained —
never cloud remediation.

Containment is defense in depth, not a sandbox: a determined local administrator
can undo DNS and firewall policy. The contract requires the residual-risk register
to say so.

### Validation reality

The sandbox is Linux. Windows PowerShell, DISM, WMI, UEFI variable access, VM,
hardware, and boot behavior are all `NOT RUN` until a human attests to a run.
Linux sandbox results do not establish Windows PowerShell, DISM, firmware, UEFI
variable, hardware, or boot behavior.

### Legal

Defensive research PoC for lawful-owner investigation and remediation. GPLv3 — see
[`LICENSE`](LICENSE). Never execute remediation against a machine you do not own or
are not authorized to remediate.
