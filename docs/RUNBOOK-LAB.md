# RUNBOOK — Lab Validation for S5 (network containment)

**Status: NOT RUN. This runbook has never been executed.** No command below has
ever been performed by this project. It exists so that a human can perform them,
because the agent cannot: the sandbox is Linux-only, and the artifact is
forbidden from making network calls to verify its own effects (§2.4).

> Linux sandbox results do not establish Windows PowerShell, DISM, firmware,
> UEFI variable, hardware, or boot behavior.

Reading this file does not raise any evidence level. A level is raised only by a
signed §11.5 evidence bundle produced by running it.

---

## 0. Do not begin until all of this is true

Each line is a **stop condition**. If any is false, stop; do not "proceed
carefully."

- [ ] **Written authorization and owner consent** on file, naming this device.
- [ ] **A lab tenant you control** that reproduces the enrollment pattern. Never
      the real hostile tenant. Never a production tenant.
- [ ] Isolated VLAN. The device can reach the lab tenant and nothing else.
- [ ] **BitLocker recovery key escrowed and verified restorable** — verified by
      actually restoring to a scratch disk once, not by confirming a key exists.
      Losing BitLocker access is a worse outcome than the intrusion (§S4).
- [ ] Rollback media and a test account available.
- [ ] A named human witness present.
- [ ] The device's **DFCI lock state** and **Secure Boot rotation state** recorded
      *before* touching anything (§11.3).
- [ ] You have read §17.3 companion actions. Local containment is not
      remediation; the hostile tenant still owns the cloud records.

S5 mutates name resolution only. It does not touch firmware, TPM, or BitLocker
protectors. If any step below appears to need those, the run is off-script —
stop and write down what happened instead.

---

## 1. What S5 does, precisely

`Invoke-AdversarialTenantIR.ps1 -Phase S5` reads `data/block-rules.json` and, for
each rule that is `emittable`, not `WITHDRAWN`, and carries a namespace, calls:

```powershell
Add-DnsClientNrptRule -Name 'AntiTenant-<RuleId>' -Namespace '<namespace>' -NameServers '0.0.0.0'
```

It journals **before** the write, then re-reads with
`Get-DnsClientNrptRule -Name '<name>'`. A rule that does not read back is
reported `FAILED`, not `OK`.

The tool performs **zero** outbound network calls. It therefore cannot and does
not verify that the block works. It prints:

```
[NOT RUN] S5 :: collateral verification NOT RUN - requires a network query this tool does not make
[NOT RUN] S5 :: channel closure NOT proven - re-association can occur on next check-in ...
```

**Those two lines are your work, not a defect.** Steps T7 and T8 below replace
them with human-measured results.

Current rule set (`data/block-rules.json`, version 1):

| Rule | Namespace | Emittable | Notes |
|---|---|---|---|
| BR-001 | `login.microsoftonline.com` | yes | Entra token acquisition / PRT refresh (`R-0005`, `R-0068`) |
| BR-002 | — | **WITHDRAWN** | kept as negative memory; never emitted (`R-0006`) |
| BR-003 | — | **WITHDRAWN** | device-code flow is a *path*, not a hostname (`R-0007`) |
| BR-004 | `*.dm.microsoft.com` | yes | documented MDM device-management channel (`R-0006`, `R-0068`) |
| BR-005 | `*.manage.microsoft.com` | yes | second documented Intune client/host wildcard (`R-0006`, `R-0068`, `PB-0033`) |
| BR-006 | `enterpriseregistration.windows.net` | yes | Entra Device Registration Service / DRS Endpoint Set ID 59 (`R-0068`) |
| BR-007 | `certauth.enterpriseregistration.windows.net` | yes | Entra DRS certificate-auth Endpoint Set ID 59 (`R-0068`) |
| BR-008 | `device.login.microsoftonline.com` | yes | Entra device authentication endpoint (`R-0068`) |
| BR-009 | `*.trouter.communications.svc.cloud.microsoft` | yes | Intune push notifications (Device actions, Win32 apps, PS scripts, Remediations, Remote Help; Endpoint Set ID 181, `R-0082`) |

`BR-004`, `BR-005`, and `BR-009` are **wildcards** and will block every host under
`dm.microsoft.com`, `manage.microsoft.com`, and `trouter.communications.svc.cloud.microsoft`
(including Teams/Remote Help Trouter signaling for `BR-009`), including hosts nobody enumerated.
Read each rule's `collateral` array before running T5.

S5 also audits encrypted-DNS (DoH/DoT/DoQ) bypass posture read-only (`DoHPolicy`
under `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`, Edge/Chrome
`DnsOverHttpsMode`, and outbound `TCP/UDP 853` firewall rules) and emits a
reversible hardening plan (`DoHPolicy = 1` Prohibit, NEVER `3` Require
encryption; browser `DnsOverHttpsMode = off`; outbound `TCP/UDP 853` blocks
`AntiTenant-DoT-TCP853` / `AntiTenant-DoQ-UDP853` reversed via
`Remove-NetFirewallRule`). Note: Defender network protection inspects the TLS
handshake (not DNS), and DoH rides on `TCP 443` so port blocks alone cannot stop
hardcoded DoH endpoints.

---

## 2. The run

### T0 — record the authorization hash

Before touching the device, hash the authorization document and record it. Every
later artifact is tied to this hash, so a bundle cannot be assembled from two
different runs.

```powershell
Get-FileHash .\AUTHORIZATION.txt -Algorithm SHA256
```

Record: `AUTHORIZATION_SHA256 = ` ________

### T1 — baseline capture (read-only)

Capture the current state so "before" is a file, not a memory. None of these
commands change anything.

```powershell
$stamp = Get-Date -Format 'yyyyMMddTHHmmss'
$base  = "C:\IR-BASELINE-$stamp"
New-Item -ItemType Directory -Path $base | Out-Null

# identity binding
dsregcmd /status                      > "$base\dsregcmd.txt"

# existing NRPT state - CRITICAL: capture before, so you can tell yours from pre-existing
Get-DnsClientNrptRule   | Export-Csv "$base\nrpt-before.csv" -NoTypeInformation
Get-DnsClientNrptPolicy -Effective | Export-Csv "$base\nrpt-effective-before.csv" -NoTypeInformation

# DNS resolution baseline: what resolves NOW
$probe = @('login.microsoftonline.com','login.windows.net',
           'manage.microsoft.com','enterpriseenrollment.manage.microsoft.com',
           'login.live.com','www.microsoft.com',
           'windowsupdate.microsoft.com','ctldl.windowsupdate.com')
$probe | ForEach-Object {
    [pscustomobject]@{
        Host      = $_
        Resolved  = [bool](Resolve-DnsName $_ -ErrorAction SilentlyContinue)
        Addresses = (@(Resolve-DnsName $_ -Type A -ErrorAction SilentlyContinue).IPAddress -join ';')
    }
} | Export-Csv "$base\dns-before.csv" -NoTypeInformation

# Windows Update + Defender health, so T8 has a comparison
Get-MpComputerStatus | Select-Object AMServiceEnabled,RealTimeProtectionEnabled,AntivirusSignatureVersion,AntivirusSignatureLastUpdated |
    Export-Csv "$base\defender-before.csv" -NoTypeInformation

# BitLocker: confirm escrow BEFORE anything else, and record protectors
Get-BitLockerVolume | Select-Object MountPoint,VolumeStatus,ProtectionStatus,KeyProtector |
    Format-List | Out-File "$base\bitlocker-before.txt"

# encrypted-DNS state: DoH may silently bypass NRPT, so record it
Get-DnsClientGlobalSetting | Format-List | Out-File "$base\dns-global-before.txt"
```

Record: `BASELINE_DIR = ` ________

> **Checkpoint T1.** If `Get-DnsClientNrptRule` shows rules you did not create,
> stop and identify them. A corporate NRPT policy can override local rules
> (§S5, layer 1), and your block may be silently ineffective.

### T2 — isolate the network

Put the device on the lab VLAN. Confirm it cannot reach the internet except
through the lab gateway. This is what makes the containment test meaningful: if
the device still has a route out, a "blocked" result may be an upstream failure
rather than your rule.

Record the interface and gateway: ________

### T3 — full `-WhatIf`, and read it

This is the step that must be reviewed before anything mutates. `-WhatIf` must
change nothing.

```powershell
$before = (Get-DnsClientNrptRule | Sort-Object Name | ForEach-Object { $_.Name }) -join ','

.\Invoke-AdversarialTenantIR.ps1 -Mode Remediate -Phase S5 `
    -ConfirmTenantId '<lab-tenant-guid>' -AcknowledgeOwnership -WhatIf

$after = (Get-DnsClientNrptRule | Sort-Object Name | ForEach-Object { $_.Name }) -join ','
if ($before -ne $after) { Write-Error 'WHATIF MUTATED STATE - STOP' }
else { Write-Host 'WhatIf clean: NRPT rule set unchanged' }
```

Expected: seven `would create` lines (`BR-001`, `BR-004`, `BR-005`, `BR-006`,
`BR-007`, `BR-008`, `BR-009`), zero `would overwrite`, then the collateral
checklist, then `plan only`.

> **Checkpoint T3.** If it says `would overwrite`, one or more `AntiTenant-BR-*`
> rules (`AntiTenant-BR-001`, `AntiTenant-BR-004`–`AntiTenant-BR-009`) already
> exist on this device. Stop and find out why before you overwrite somebody
> else's rule.

### T4 — `-Mode Audit` report

```powershell
.\Invoke-AdversarialTenantIR.ps1 -Mode Audit -Phase S5 | Tee-Object "$base\audit.txt"
```

Audit must attempt no mutation. Compare its NRPT output to `dns-before.csv`.

### T5 — apply, one phase, explicit confirmation

```powershell
.\Invoke-AdversarialTenantIR.ps1 -Mode Remediate -Phase S5 `
    -ConfirmTenantId '<lab-tenant-guid>' -AcknowledgeOwnership
```

The driver prompts once for the phase at `ConfirmImpact = 'High'` — S5 is a
`Mutating` phase, and there is deliberately no second prompt inside the phase.
Answer the prompt. Then read the output:

Expected per rule: `[OK] S5 :: AntiTenant-BR-00N applied to <namespace>`.
A `[FAILED] ... did not read back after apply` means the write did not stick —
treat the phase as failed and go to T10.

Independent verification, not trusting the tool's own report:

```powershell
Get-DnsClientNrptRule | Where-Object Name -like 'AntiTenant-*' |
    Select-Object Name,Namespace,NameServers | Format-Table -AutoSize
Get-DnsClientNrptPolicy -Effective | Export-Csv "$base\nrpt-effective-after.csv" -NoTypeInformation
```

> **Checkpoint T5.** `Get-DnsClientNrptPolicy -Effective` is the authoritative
> view. If `-Effective` does not show the rule but `Get-DnsClientNrptRule` does,
> a domain GPO NRPT is overriding it — the block is not in force. Record that.

### T6 — reboot and re-verify

Containment that does not survive a reboot is not containment, and re-association
can happen on the next check-in (§S6).

```powershell
Restart-Computer -Confirm
# after reboot:
Get-DnsClientNrptRule | Where-Object Name -like 'AntiTenant-*' | Format-Table -AutoSize
```

Expected: all 7 `AntiTenant-BR-*` rules (`AntiTenant-BR-001`,
`AntiTenant-BR-004`–`AntiTenant-BR-009`) still present. Record any rule that
vanished.

### T7 — prove containment (human-measured; this replaces a NOT RUN line)

The tool cannot do this. You can. Run each and record the result.
Note on **`BR-009` (`*.trouter.communications.svc.cloud.microsoft`)**: do not
pass a wildcard string to `Resolve-DnsName`; inspect
`C:\ProgramData\Microsoft\IntuneManagementExtension\Logs\NotificationInfra.log`
on the lab device for the concrete `*.trouter.communications.svc.cloud.microsoft`
hostname observed there and include it in `$ObservedTrouterHost`.
Note on **`MC1509780` (`2027-01-15`)**: once Microsoft ends `EnterpriseEnrollment`
CNAME auto-discovery for Windows MDM-only enrollment, attackers or admins can
still target `https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc`
manually (`BR-005`) or use Entra/hybrid join (`BR-006`/`BR-007`), so verify
every host below.

```powershell
$after = "C:\IR-BASELINE-<stamp>-after"
New-Item -ItemType Directory -Path $after | Out-Null

# BLOCKED expectations: these must now fail to resolve
$blockedHosts = @(
  'login.microsoftonline.com',
  'manage.microsoft.com',
  'enrollment.manage.microsoft.com',
  'enterpriseenrollment.manage.microsoft.com',
  'enterpriseregistration.windows.net',
  'certauth.enterpriseregistration.windows.net',
  'device.login.microsoftonline.com'
)
# Also append a concrete *.dm.microsoft.com host and $ObservedTrouterHost from NotificationInfra.log when observed.
$blockedHosts |
  ForEach-Object {
    [pscustomobject]@{
        Host     = $_
        Resolved = [bool](Resolve-DnsName $_ -ErrorAction SilentlyContinue)
        Expected = 'BLOCKED'
        Pass     = -not [bool](Resolve-DnsName $_ -ErrorAction SilentlyContinue)
    }
  } | Export-Csv "$after\containment.csv" -NoTypeInformation

# Functional confirmation: the device must still be usable
nslookup login.microsoftonline.com
```

`Resolve-DnsName` returning nothing (or NXDOMAIN) is the pass condition. A
returned address means the block failed — check `-Effective` (T5 checkpoint) and
whether DoH is bypassing the client resolver (`dns-global-before.txt`).

**Record here, in words, what you saw:**

| Host | Expected | Resolved? | Address if any |
|---|---|---|---|
| login.microsoftonline.com (`BR-001`) | BLOCKED | | |
| `<observed>.dm.microsoft.com` (`BR-004`) | BLOCKED | | |
| manage.microsoft.com / enrollment.manage.microsoft.com (`BR-005`) | BLOCKED | | |
| enterpriseregistration.windows.net (`BR-006`) | BLOCKED | | |
| certauth.enterpriseregistration.windows.net (`BR-007`) | BLOCKED | | |
| device.login.microsoftonline.com (`BR-008`) | BLOCKED | | |
| `<observed>.trouter.communications.svc.cloud.microsoft` (`BR-009`, from `NotificationInfra.log`) | BLOCKED | | |

### T8 — functional regression checklist (this is the collateral budget)

Every ALLOWED assertion in `data/block-rules.json` becomes a line a human
executes. A rule whose collateral test nobody ran is a landmine (§S5).

| # | Check | Expected | Result |
|---|---|---|---|
| 1 | Windows Update: `Get-WindowsUpdateLog`; Settings → Update → Check for updates | reaches update service | |
| 2 | Defender definitions: `Update-MpSignature`; `Get-MpComputerStatus` signature date advances | advances | |
| 3 | Certificate revocation: CRL/AIA over port 80 still resolves | resolves | |
| 4 | Store / driver delivery | works | |
| 5 | Normal browsing to a non-Microsoft site | works | |
| 6 | BitLocker: reboot and unlock | unlocks | |
| 7 | Windows Hello PIN / fingerprint | works | |
| 8 | Printing (if used) | works | |
| 9 | VPN (if used) | works | |
| 10 | Local admin logon, local accounts | works | |
| 11 | Expected intentional collateral: Teams / Remote Help Trouter signaling (`BR-009`) and Microsoft cloud sign-in (`BR-001`) | blocked as documented | |

Any regression here is a **finding against the rule set**, not a reason to
loosen the test. Amend `data/block-rules.json` (narrow the namespace, add the
collateral assertion) and re-run from T3.

### T9 — assemble the evidence bundle

Required for any L4 claim (§11.5):

- transcript of T1–T8
- journal files with verified hash chain (`Test-JournalChain`)
- before/after `dsregcmd`
- NRPT exports before/after/effective
- the completed T7 and T8 tables
- residual-risk register
- signed human attestation: operator, date, hardware, firmware version, Windows
  build, Secure Boot rotation state, TPM state

### T10 — rollback rehearsal

Do this **even if everything passed**. An unrehearsed rollback is a hope.

```powershell
'AntiTenant-BR-001', 'AntiTenant-BR-004', 'AntiTenant-BR-005',
'AntiTenant-BR-006', 'AntiTenant-BR-007', 'AntiTenant-BR-008',
'AntiTenant-BR-009' | ForEach-Object {
    Remove-DnsClientNrptRule -Name $_ -Confirm:$false
}

Get-DnsClientNrptRule | Where-Object Name -like 'AntiTenant-*'   # expect: nothing
```

Then re-run the T7 blocked-probe set. Expected: the names **resolve again**.
That is what proves the block was yours and not an upstream outage — and it is
the only way to tell the two apart after the fact.

### T11 — record what remained blocked or reversible

State plainly what is still true: which channels survived, whether
re-association occurred, whether any rule needed a second application.

---

## 3. Known ways this run produces a false "pass"

1. **A pre-existing NRPT rule** made the block work and yours did nothing.
   Detected by T1's `nrpt-before.csv` and T3's overwrite checkpoint.
2. **A domain GPO NRPT overrode the local rule.** Detected only by
   `-Effective`, never by `Get-DnsClientNrptRule`.
3. **DoH bypassed the client resolver**, so the name still resolves elsewhere.
   Detected by `dns-global-before.txt` and by T7 showing a resolved address.
4. **The device was already offline** for an unrelated reason, so "blocked"
   proves nothing. Detected only by the T10 reversal: if the name does not come
   back after `Remove-DnsClientNrptRule`, the block was never yours.
5. **NRPT governs names, not addresses.** Cached addresses and direct-IP
   connections still work. A "blocked" DNS result is not a closed channel.
6. **A management channel survived** and the tenant re-applied a policy during
   the run, re-creating state you just removed. Detected by re-running
   `Get-DnsClientNrptRule` after a check-in interval.

## 4. What this run cannot establish

- That the tenant's cloud records are gone. They are not; see
  `docs/COMPANION-ACTIONS.md`.
- That the device is unenrolled server-side. Clearing local state does not
  unenroll (§S2 ordering truth).
- That containment is complete. NRPT is one layer of four; DoH, cached
  addresses, and direct-IP connections are documented bypasses (§S5 residual
  risk).
- That any firmware, TPM, or BitLocker state was validated. S5 does not touch
  them, and this runbook does not test them.
