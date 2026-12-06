# ATP-GROUP-Hostile-Tenant-Remediation-PoC-
Defensive PowerShell 5.1 IR PoC for adversarial Entra/Intune/Autopilot tenant eviction — UEFI variable forensics, identity &amp; PRT clearing, network containment. Audit-mode default. Zero outbound calls. Research use only

My name (Alex Eska) is a pseudonym -  my real name is not shared for for privacy purposes - everything else is real.

---

## Operations

This repository is driven by a **standing contract**: a single prompt that is
pasted verbatim into every Arena Agent Mode turn.

- **Contract:** [`STANDING-CONTRACT-v3.md`](STANDING-CONTRACT-v3.md) — v3.0.0
  (2026-12-04).
- **Durable state (created on first run):** `MAINTENANCE.md`, `HANDOFF.md`,
  `agent/*`, `validation/records.json`.
- **Next turn's starting point:** `HANDOFF.md` — a 20-line briefing written for a
  model that has never seen the conversation.
- **Review intake:** [`docs/REVIEW-52-REMEDIATION-PLAN.md`](docs/REVIEW-52-REMEDIATION-PLAN.md) — 52 open, unverified acceptance targets; fixes are not claimed.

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
can undo DNS and firewall policy, and encrypted DNS (DoH/DoT/DoQ) is one bypass
among several. The tool performs **zero outbound network calls** to Microsoft or
any vendor; verification of containment requires a human in an isolated lab
(`docs/RUNBOOK-LAB.md`).

### DFCI lock-out hazard (highest-consequence surface)

Deleting an Intune DFCI profile or removing a device from its group does **not**
unlock firmware. The only supported unlock is editing the existing DFCI profile
to allow local UEFI changes and letting the device check in while still enrolled.
DFCI changes hardware state and cannot be fixed by re-imaging the OS; removing
enrollment or Autopilot records before unlocking can leave the endpoint needing
OEM-specific physical recovery steps. This PoC audits DFCI state read-only and
prints this hazard before any DFCI-adjacent action.

### Surface status & documentation map

For live check counts, test counts, guard counts, and raw-byte digests, run
`python3 tools/state.py` or inspect [`validation/records.json`](validation/records.json)
(never trust a hand-typed total in prose).

| Surface | Status in PoC | Coverage / runbook | Evidence |
|---|---|---|---|
| S1 — Enrollment, MDM, MMP-C, IME, identity | Read-only detectors implemented; §8 S1 EXIT MET | [`docs/S1-COVERAGE.md`](docs/S1-COVERAGE.md) | L0 (unrun on Windows) |
| S2 — UEFI Device Link, OOBE guard, DFCI, key-store audit | Read-only detectors implemented; §8 S2 EXIT READY | [`docs/S2-COVERAGE.md`](docs/S2-COVERAGE.md) | L0 (unrun on Windows) |
| S3 — WPBT, firmware CVEs, WDAC coverage, WinRE | Read-only audits implemented; §8 S3 EXIT MET (5/5 sub-clauses verified by `tools/s3_exit.py` + V-115) | [`docs/S3-COVERAGE.md`](docs/S3-COVERAGE.md) | L0 (unrun on Windows) |
| S10 — Secure Boot 2011→2023 trust-chain currency | Read-only servicing-key & `System`/`TPM-WMI` event-log audit implemented; §8 S10 EXIT MET | [`docs/S2-COVERAGE.md`](docs/S2-COVERAGE.md) (`S10-01`, `S10-02`) | L0 (unrun on Windows) |
| S4 — BIOS auth, vendor interfaces, TPM, BitLocker safety | Read-only BitLocker-first protector audit, 48-digit redaction, TPM ownership (`OwnerAuth` redaction), DFCI lock & OEM BIOS WMI audit implemented (`Implemented = $true`, `Mutating = $false`); §8 S4 EXIT MET | `MAINTENANCE.md`, `tests/test_bitlocker_safety.py`, `tests/test_s4_hardware_safety.py` | L0 (unrun on Windows) |
| S5 — Network containment (NRPT, DoH/DoT/DoQ, DRS) | 7 emittable L2-backed NRPT rules (`BR-001`, `BR-004`–`BR-009`, incl. `*.trouter.communications.svc.cloud.microsoft` Intune push containment with Teams/Remote Help collateral disclosure) + read-only OS/Edge/Chrome DoH & port 853 audit/plan (`DoHPolicy=1` Prohibit, never `3` Require); §8 S5 EXIT READY | [`docs/RUNBOOK-LAB.md`](docs/RUNBOOK-LAB.md) (`NOT RUN`) | L0 |
| S6 — Persistent watch, post-reboot evidence | **§8 S6 EXIT READY (L0 on Linux)**: read-only post-reboot evidence diff across all S6 channels with hash-chained S7 baseline verification (`Get-S6BaselineFromJournal`, fail-closed on tampered chain), L2 rogue-device pattern matcher + `-ExtraPatterns`, opt-in bounded watch plan & `Test-WatchTaskSymmetry` (`Implemented = $true`, `Mutating = $false`) | `MAINTENANCE.md`, `tests/test_s6_watch.py` | L0 (unrun on Windows) |
| S7 — Mutation journals, hash chain, installation binding | Journal, hash chain, fail-closed 4-axis `Test-JournalInstallationBinding`, and byte-identical multi-store disposable rollback symmetry verified; store writes gated; §8 S7 EXIT READY | `tools/journal.py`, `tests/test_s7_rollback.py` | L1 |
| S8 — Static checks, isolated harnesses | Canonical validator, Python unit suite, `STABLE` playbook compaction (`tools/playbook.py`), machine-derived SITREP (`tools/sitrep.py`), and Linux CI zero-step gate (`.github/workflows/ci.yml`) | `tools/validate.py`, `tests/`, `tools/sitrep.py` | L2 (Linux only) |
| Companion actions (cloud / OEM / BIOS) | Out of scope for local code; human-executed | [`docs/COMPANION-ACTIONS.md`](docs/COMPANION-ACTIONS.md) | Documented |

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

### Two UEFI flags that are routinely confused

`FORCED_NETWORK_FLAG` and `AUTOPILOT_MARKER` are different variables, and the
difference decides what a report may claim (R-0039).

`FORCED_NETWORK_FLAG` is the firmware carrier for the TenantLockdown CSP's
"require network during device setup". Byte 0 set to `1` makes OOBE demand a
working network, and because the value lives in firmware rather than on disk it
survives a re-image. On a hostile-tenant device this is a real obstacle: the owner
cannot complete OOBE offline, and clearing it is part of the recovery sequence
rather than an optional tidy-up. Dell documents it as readable and writable from
its own BIOS tooling, and notes it is "part of the operating system and not part
of the managed BIOS" — so it is not a firmware lock and requires no OEM unlock.

`AUTOPILOT_MARKER` is a device-identity marker. Microsoft states it cannot be used
to identify whether a device is enrolled in Autopilot, because firmware only
creates it *after* registration. This tool therefore never uses it as an
enrollment oracle.

**What this means for a report:** if `FORCED_NETWORK_FLAG` is set, OOBE will
require a network. That is a statement about the boot experience, not about
enrollment, and it is not evidence that the device is or was Autopilot-registered.
Any tool that reports otherwise has confused the two.

### The Secure Boot key store is two namespaces, and dbx is usually empty

`PK`, `KEK`, `db` and `dbx` are the firmware root of trust, and they do not all
live in one place (R-0040). `PK` and `KEK` are in the EFI global variable GUID
`{8be4df61-93ca-11d2-aa0d-00e098032b8c}`; `db` and `dbx` are in
`{d719b2cb-3d3a-4596-a3bc-dad00e67656f}`. A probe that uses one GUID for all four
returns not-found on a healthy device and reports a confident false absence.

Two things this tool refuses to do:

- **Call an absent `dbx` a finding.** The revocation list is "typically zero or
  more" entries; a device that never received a revocation update has none. It is
  rendered as a legitimate state, with an explicit warning not to "repair" it —
  writing `dbx` is a firmware write.
- **Judge whether the key store is current.** That needs the UEFI Forum
  revocation list. This tool ships no copy of it and makes no network calls, so
  the field is `UNKNOWN` and a populated `dbx` is never treated as a current one.

What it does report is presence, length, and a SHA-256 over exactly the bytes the
firmware returned, per variable. That is enough to prove a key store *changed*
between two runs without putting a certificate into a report.

### WPBT: the persistence a re-image does not remove

The Windows Platform Binary Table is an ACPI table. Firmware publishes a signed
PE image in physical memory; Windows writes it to `C:\Windows\System32\wpbbin.exe`
and Session Manager launches it at every boot, *before* security software
initialises. Because the payload lives in firmware, reinstalling Windows does not
remove it (R-0041).

Reading it honestly means resisting three tempting negatives:

- `EnumSystemFirmwareTables` with a null buffer returns the **required size**, so
  a zero is a failure, not an empty list.
- `GetSystemFirmwareTable` returns only the **first** table per signature, so it
  cannot count them.
- The Windows loader finds WPBT by scanning **low memory**, a wider search than
  the enumerable ACPI list — so "not in the list" is not "not present", and an
  absent `wpbbin.exe` proves nothing at all, because the file is rewritten every
  boot it runs and can delete itself.

The only local switch, `DisableWpbtExecution`, is undocumented in every source
that describes it. This tool reads and reports it and never sets it. The
supported lever is firmware — a vendor option or update — or DFCI, which is the
controlling tenant's setting rather than the owner's.

### Pre-boot RCE: check the window, not the patch level

CVE-2026-97631 lets an unauthenticated attacker overflow a fixed 504-byte ICMP
field in EDK II's PXE driver and run code in the DXE phase — before Secure Boot or
measured boot has verified anything. It is reachable **only while the machine is
PXE-booting**.

This tool therefore does not report "vulnerable" or "patched". It cannot: the
advisory scopes the flaw to an upstream revision, and no complete public
vendor-affected list exists, so a firmware build date is not a patch statement.
That field is `UNKNOWN` by construction.

What it does report is whether the exposure window opens on *this* endpoint —
which is a local, checkable fact, and the difference between two machines with
identical vulnerable firmware:

- Does a firmware boot entry for network boot exist?
- Does it come **before** the disk entry? A network entry that follows the disk
  entry does not open the window on a normal boot.

Two cautions in the output are deliberate. An unreadable boot order is `UNKNOWN`,
not "no network boot". And a failure to recognise a network entry is a
**non-detection**, because entry descriptions are vendor free text — confirm it in
the firmware setup screen before recording network boot as disabled.

Mitigation is an OEM firmware update, or disabling PXE / isolating the
provisioning VLAN. All are companion actions; this tool changes no boot setting.

### Additional S3 & S10 firmware, WDAC, and WinRE audits

- **Hydroph0bia (`CVE-2025-4275`, Insyde H2O), `dbx` content (`CVE-2025-3052`),
  and ASUS DriverHub (`CVE-2025-3462`/`3463`):** read-only audits driven by
  sourced constants (`docs/S3-COVERAGE.md`). DriverHub is evaluated as a version
  gate (`< 1.0.6.0`), not an uninstall — because WPBT delivers it from firmware,
  removing it from disk returns it on the next boot. Advisory life-cycle dates
  are reported as five separately dated phases with no single "patched" boolean.
- **Boot-chain revocation (`CVE-2022-21894` / BlackLotus) and Secure Boot
  2011→2023 trust-chain currency (S10):** a user-mode tool cannot prove a
  bootkit absent, so S3-07 audits the locally decidable question — whether the
  opt-in `dbx` revocation of the Windows Production PCA 2011 signing chain is
  applied — and never invokes `Set-SecureBootUEFI` or applies the revocation
  automatically (it cannot be reverted while Secure Boot is on and can break PXE
  or recovery media). S10 reads the Secure Boot servicing registry keys and
  `System`/`TPM-WMI` event IDs (`1808`, `1801`, `1795`, `1802`, `1803`, `1032`,
  `1797`) read-only with a BitLocker recovery-key escrow warning and UI
  green-checkmark caveat; resetting Secure Boot keys to factory defaults after
  2023 rotation can strip certificates the installed boot manager depends on and
  is prohibited. Per Microsoft `KB5132953` (`R-0075`), following the October 19,
  2026 expiration of Windows Production PCA 2011, unrotated devices continue
  booting on frozen 2011 bootloaders with no future security patches, and custom
  App Control for Business (WDAC) policies pinning PCA 2011 can block updated
  binaries (`docs/COMPANION-ACTIONS.md` §12).
- **BitLocker-first safety, TPM ownership, and vendor firmware interfaces (S4):**
  S4 runs strictly read-only (`Mutating = $false`) in mandatory BitLocker-first
  order: it inventories BitLocker volumes and protectors (`Get-BitLockerVolume`
  with read-only `Win32_EncryptableVolume` CIM fallback, never calling
  `GetKeyProtectorNumericalPassword`), immediately redacts plaintext 48-digit
  `RecoveryPassword` strings and TPM `OwnerAuth` values to length-only markers,
  distinguishes encrypted `ProtectionStatus = Off` (suspended / clear-key) drives
  from `NOT-ENCRYPTED`, refuses to equate `Win32_Tpm` initial flags with
  `TpmReady`, reuses `Get-DfciState` with the `G-009` DFCI non-unlock warning,
  and probes HP/Lenovo/Dell BIOS WMI interfaces read-only with SMBIOS
  degradation recording (`S3 X-4`). Every destructive companion action (TPM
  clear, protector removal, DFCI unlock) remains human-only (`docs/COMPANION-ACTIONS.md`).
- **App Control (WDAC) coverage of WPBT (S3-08) and WinRE recovery artifacts
  (S3-09):** both Microsoft App Control defaults point the wrong way for
  `wpbbin.exe` (option 0 UMCI is off by default; option 3 audit mode is on by
  default), so a loaded policy proves nothing without checking both flags. For
  WinRE, `reagentc /enable` *moves* `Winre.wim` onto the recovery partition, so
  absence at `C:\Windows\System32\Recovery` is the healthy state on a registered
  device; `ReAgent.xml` is reported as historical state only, and the PoC is
  restricted by test to `reagentc /info` (never `/disable`).
- **Lap 6 & Lap 7 containment, firmware, and identity-eviction currency (`MC1509780`,
  `BR-009`, `R-0080`, `R-0083`–`R-0086`, `docs/COMPANION-ACTIONS.md` §13–§15):**
  `MC1509780` (`R-0081`) retires `EnterpriseEnrollment.<domain>` CNAME
  auto-discovery for Windows MDM-only enrollment on January 15, 2027, while
  manual `discovery.svc` enrollment and Entra/hybrid join remain active —
  `BR-001`..`BR-008` blocking remains required both before and after that date.
  `BR-009` (`R-0082`) adds opt-in NRPT containment for
  `*.trouter.communications.svc.cloud.microsoft` (Intune push channel for
  immediate Device actions, Win32 apps, PowerShell scripts, and Remediations)
  with explicit Microsoft Teams and Remote Help collateral disclosure, verified
  in `docs/RUNBOOK-LAB.md` via concrete hostnames logged in
  `NotificationInfra.log` alongside full 7-rule `AntiTenant-BR-*` T10 rollback.
  Corroborated `R-0080` (`468` rogue devices) and `GhostCode` (`R-0086`,
  Intune enrollment surviving token revocation) confirm rogue-device deletion
  must precede `revokeSignInSessions` and credential rotation; `R-0083`
  (`KB5016061` Event `1032`) and `R-0084` (`AADSTS530036` cloud protocol
  tracking) remain current alongside `CVE-2026-97631` (NOT in CISA KEV
  `2026.11.30`, `R-0085`).

### Validation reality and VM-vs-physical split

The sandbox is Linux. Windows PowerShell, DISM, WMI, UEFI variable access, VM,
hardware, and boot behavior are all `NOT RUN` until a human attests to a run.
Linux sandbox results do not establish Windows PowerShell, DISM, firmware, UEFI
variable, hardware, or boot behavior.

**VM vs. physical hardware (§11.6):** Device Link / Device Association paths
require physical hardware with TPM 2.0 and Windows 11 24H2/25H2 (KB5120998 or
later; GA with Windows 11 26H1 September 2026 update KB5124006). Virtual
machines are **not supported** for Device Association — VM evidence covers
logic, idempotency, and rollback (`L4-VM`), whereas firmware/Device Association
validation (`L4-HW`) requires a physical device and signed human attestation.

### Legal

Defensive research PoC for lawful-owner investigation and remediation. GPLv3 — see
[`LICENSE`](LICENSE). Never execute remediation against a machine you do not own or
are not authorized to remediate.
