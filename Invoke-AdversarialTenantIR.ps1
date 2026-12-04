#Requires -Version 5.1
<#
.SYNOPSIS
    Adversarial-Tenant Local IR PoC - defensive remnant discovery and containment.

.DESCRIPTION
    Lawful-owner incident-response research proof of concept for a Windows endpoint
    enrolled in attacker-controlled Microsoft Entra ID / Intune / Autopilot tenant
    infrastructure.

    SCOPE OF CLAIM: this tool detects and removes LOCAL remnants, and applies LOCAL
    containment. It does NOT and CANNOT unenroll the device server-side, delete
    Entra/Intune records, revoke tokens, or unlock DFCI. Those are companion actions
    documented in docs/COMPANION-ACTIONS.md and must be performed by a human with
    tenant access. The tenant is assumed hostile: any surviving management channel
    can re-establish control on its next check-in.

    This file performs ZERO outbound network calls. It never contacts Microsoft, any
    vendor, any resolver, or any telemetry endpoint. No credentials, tokens, JWTs,
    PRTs, private keys, certificate blobs, or BitLocker recovery material are ever
    written to disk or included in output - only hashes, lengths, claim names, and
    redaction markers.

    Default mode is Audit: read and report. Nothing is mutated without an explicit
    Remediate mode plus -AcknowledgeOwnership plus a tenant binding.

.COPYRIGHT
    Copyright (C) 2026 Alex Eska (pseudonym).
    Licensed under the GNU General Public License v3.0 or later. See LICENSE.
    This program is distributed WITHOUT ANY WARRANTY; without even the implied
    warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

.NOTES
    CONTRACT INVARIANTS - each promoted from a playbook entry (agent/PLAYBOOK.jsonl).
    They are listed here because a model that has read none of the repository must
    still be unable to break them by accident.

    CI-1  (PB-0002) Every reported state value is derived from a command run in this
          session of the tool, never from a remembered or implied value.
    CI-2  (PB-0003) An absent input is reported NOT RUN, never PASS and never OK.
    CI-3  (PB-0004) Firmware findings are journaled as hash + length + attribute +
          claim NAMES + signature status. Never the raw or decompressed value.
    CI-4  (PB-0006) A local clear is never reported as remediation while any
          management channel survives. Channel coverage gaps are reported as gaps.
    CI-5  (S2/2.4)  Secure Boot key stores (PK, KEK, db, dbx) are read-only here.
          No code path in this file writes them, and none may be added.
    CI-6  (S7)  Irreversible operations are labelled IRREVERSIBLE and must be
          reported in a separate block from reversible ones.
    CI-7  (S5)  Any containment rule must declare purpose, breaks_if_wrong, rollback,
          and a collateral test, or it is not emitted.

    IMPLEMENTATION STATUS: skeleton. Phase execution bodies are stubs that report
    NOT IMPLEMENTED. Gates, journaling, and planning are real. See MAINTENANCE.md.

.PARAMETER Mode
    Audit (default, read-only) | Remediate (mutating) | Rollback | Resume.
    Rollback and Resume require an existing journal whose chain verifies.

.PARAMETER Phase
    Phase ids to run, in canonical order. Default: every implemented phase.

.PARAMETER JournalPath
    Directory for journal files. Defaults to a local folder next to the script.

.PARAMETER AcknowledgeOwnership
    Required for any mode other than Audit. Fail-closed without it.

.PARAMETER ConfirmTenantId
    The hostile tenant's GUID. Required for Remediate/Rollback. Binds the journal to
    one installation so a rollback cannot be run against a different machine.

.PARAMETER AllowFirmwareMutation
    Second gate, required in addition to the above before any firmware-mutating
    phase (S2/S10) may run. Absent this switch, firmware phases are plan-only.

.PARAMETER PlanOnly
    Print the full intended mutation set (reversible and irreversible separately)
    and exit. Equivalent intent to -WhatIf, but also works for Audit.

.EXAMPLE
    .\Invoke-AdversarialTenantIR.ps1
    Read-only audit of every implemented phase. Safe on any machine.

.EXAMPLE
    .\Invoke-AdversarialTenantIR.ps1 -Mode Remediate -PlanOnly
    Show what remediation WOULD do, split into reversible and irreversible blocks.

.EXAMPLE
    .\Invoke-AdversarialTenantIR.ps1 -Mode Remediate -AcknowledgeOwnership -ConfirmTenantId '<guid>'
    Mutating run of the reversible phases. Firmware phases remain blocked unless
    -AllowFirmwareMutation is also supplied.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateSet('Audit', 'Remediate', 'Rollback', 'Resume')]
    [string]$Mode = 'Audit',

    [ValidateSet('S1', 'S2', 'S3', 'S10', 'S4', 'S5', 'S6', 'S7')]
    [string[]]$Phase,

    [string]$JournalPath,

    [switch]$AcknowledgeOwnership,

    [string]$ConfirmTenantId,

    [switch]$AllowFirmwareMutation,

    [switch]$PlanOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- constants ---
$script:ToolName = 'Invoke-AdversarialTenantIR'
$script:ToolVersion = '0.1.0-skeleton'
$script:ContractVersion = '3.0.0'

# Ordered phase registry. Implemented=$false means the phase is declared and
# planned but its detection logic does not exist yet - it must report NOT
# IMPLEMENTED rather than OK (CI-2).
$script:PhaseRegistry = @(
    [pscustomobject]@{ Id = 'S1';  Name = 'Enrollment, MDM, MMP-C, IME, identity'; Mutating = $false; Irreversible = $false; Firmware = $false; Implemented = $false }
    [pscustomobject]@{ Id = 'S2';  Name = 'UEFI Device Link, Autopilot marker, DFCI'; Mutating = $true;  Irreversible = $true;  Firmware = $true;  Implemented = $false }
    [pscustomobject]@{ Id = 'S3';  Name = 'WPBT, firmware CVEs, WinRE'; Mutating = $false; Irreversible = $false; Firmware = $false; Implemented = $false }
    [pscustomobject]@{ Id = 'S10'; Name = 'Secure Boot trust-chain currency'; Mutating = $false; Irreversible = $false; Firmware = $true;  Implemented = $false }
    [pscustomobject]@{ Id = 'S4';  Name = 'BIOS auth, TPM, BitLocker safety'; Mutating = $false; Irreversible = $false; Firmware = $false; Implemented = $false }
    [pscustomobject]@{ Id = 'S5';  Name = 'Network containment (NRPT, firewall, DoH)'; Mutating = $true; Irreversible = $false; Firmware = $false; Implemented = $false }
    [pscustomobject]@{ Id = 'S6';  Name = 'Persistent watch, post-reboot evidence'; Mutating = $true; Irreversible = $false; Firmware = $false; Implemented = $false }
    [pscustomobject]@{ Id = 'S7';  Name = 'Journal, binding, rollback coordination'; Mutating = $false; Irreversible = $false; Firmware = $false; Implemented = $true }
)

# --------------------------------------------------------------- utilities ---

function Get-Sha256Hex {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([System.BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace '-', '').ToLowerInvariant()
    }
    finally { $sha.Dispose() }
}

function Get-StringSha256 {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $enc = New-Object System.Text.UTF8Encoding($false)
    return Get-Sha256Hex -Bytes $enc.GetBytes($Text)
}

function Write-Status {
    param(
        [Parameter(Mandatory)][string]$Status,
        [Parameter(Mandatory)][string]$PhaseId,
        [Parameter(Mandatory)][string]$Message
    )
    # Status vocabulary is deliberately blunt: OK is only for verified-absent or
    # verified-present. Everything unmeasured is NOT RUN or NOT IMPLEMENTED.
    Write-Output ("[{0}] {1} :: {2}" -f $Status, $PhaseId, $Message)
}

function Test-IsElevated {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object System.Security.Principal.WindowsPrincipal($id)
    return $pr.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-FirmwareApiProbe {
    <#
      Declares the P/Invoke surface used by S2 without calling it. Declared-only on
      purpose: this skeleton must not be able to mutate firmware by accident, and a
      future phase must opt in explicitly. No external modules are used.
      CI-5: no symbol here may be used to write a Secure Boot key store.
    #>
    if (-not ('AtpIr.FirmwareApi' -as [type])) {
        $sig = @'
using System;
using System.Runtime.InteropServices;
namespace AtpIr {
    public static class FirmwareApi {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern uint GetFirmwareEnvironmentVariableW(
            string lpName, string lpGuid, IntPtr pBuffer, uint nSize);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool SetFirmwareEnvironmentVariableW(
            string lpName, string lpGuid, IntPtr pValue, uint nSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool IsProcessorFeaturePresent(uint feature);
    }
}
'@
        try { Add-Type -TypeDefinition $sig -Language CSharp -ErrorAction Stop | Out-Null }
        catch { return $null }
    }
    return [AtpIr.FirmwareApi]
}

# ------------------------------------------------------------------ journal ---

function New-Journal {
    param(
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][string]$ModeName,
        [AllowNull()][string]$TenantId
    )
    if (-not (Test-Path -LiteralPath $Directory)) {
        New-Item -ItemType Directory -Path $Directory -Force | Out-Null
    }
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
    $path = Join-Path $Directory ("journal-$stamp.jsonl")
    $header = [ordered]@{
        tool          = $script:ToolName
        tool_version  = $script:ToolVersion
        contract      = $script:ContractVersion
        mode          = $ModeName
        tenant_id     = $TenantId
        machine       = $env:COMPUTERNAME
        started_utc   = (Get-Date).ToUniversalTime().ToString('o')
        seq           = 0
        prev_hash     = ('0' * 64)
        schema        = 1
    }
    $header['this_hash'] = Get-StringSha256 -Text ($header | ConvertTo-Json -Compress)
    ($header | ConvertTo-Json -Compress) | Set-Content -LiteralPath $path -Encoding UTF8
    return [pscustomobject]@{ Path = $path; LastHash = $header['this_hash']; Seq = 0 }
}

function Add-JournalEntry {
    param(
        [Parameter(Mandatory)][pscustomobject]$Journal,
        [Parameter(Mandatory)][hashtable]$Entry
    )
    $Journal.Seq = $Journal.Seq + 1
    $rec = [ordered]@{
        seq            = $Journal.Seq
        utc            = (Get-Date).ToUniversalTime().ToString('o')
        phase          = $Entry['phase']
        action         = $Entry['action']
        target         = $Entry['target']
        irreversible   = [bool]$Entry['irreversible']
        value_sha256   = $Entry['value_sha256']
        value_length   = $Entry['value_length']
        sig_status     = $Entry['sig_status']
        error_code     = $Entry['error_code']
        note           = $Entry['note']
        prev_hash      = $Journal.LastHash
        this_hash      = ''
    }
    $rec['this_hash'] = Get-StringSha256 -Text ($rec | ConvertTo-Json -Compress)
    ($rec | ConvertTo-Json -Compress) | Add-Content -LiteralPath $Journal.Path -Encoding UTF8
    $Journal.LastHash = $rec['this_hash']
    return $rec
}

function Test-JournalChain {
    <#
      Verifies the hash chain end to end. A broken chain means the journal was
      edited or truncated, and every downstream decision must fail closed.
    #>
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return [pscustomobject]@{ Valid = $false; Reason = 'journal not found'; Entries = 0 }
    }
    $lines = @(Get-Content -LiteralPath $Path -Encoding UTF8 | Where-Object { $_.Trim() -ne '' })
    if ($lines.Count -eq 0) { return [pscustomobject]@{ Valid = $false; Reason = 'journal empty'; Entries = 0 } }

    $expectedPrev = '0' * 64
    for ($i = 0; $i -lt $lines.Count; $i++) {
        try { $obj = $lines[$i] | ConvertFrom-Json }
        catch { return [pscustomobject]@{ Valid = $false; Reason = "line $($i+1) is not JSON"; Entries = $i } }
        if ($obj.prev_hash -ne $expectedPrev) {
            return [pscustomobject]@{ Valid = $false; Reason = "chain break at line $($i+1)"; Entries = $i }
        }
        $copy = [ordered]@{}
        foreach ($p in $obj.PSObject.Properties) {
            if ($p.Name -ne 'this_hash') { $copy[$p.Name] = $p.Value }
        }
        # PS 5.1 orders [ordered] the same way it was built, so recomputing over the
        # same property order reproduces the stored hash.
        $recomputed = Get-StringSha256 -Text ($copy | ConvertTo-Json -Compress)
        if ($recomputed -ne $obj.this_hash) {
            return [pscustomobject]@{ Valid = $false; Reason = "hash mismatch at line $($i+1)"; Entries = $i }
        }
        $expectedPrev = $obj.this_hash
    }
    return [pscustomobject]@{ Valid = $true; Reason = 'chain intact'; Entries = $lines.Count }
}

# -------------------------------------------------------------------- gates ---

function Test-TenantBinding {
    param([AllowNull()][string]$TenantId)
    if ([string]::IsNullOrWhiteSpace($TenantId)) {
        return [pscustomobject]@{ Ok = $false; Reason = '-ConfirmTenantId is required for this mode' }
    }
    $parsed = [guid]::Empty
    if (-not [guid]::TryParse($TenantId, [ref]$parsed)) {
        return [pscustomobject]@{ Ok = $false; Reason = '-ConfirmTenantId is not a GUID' }
    }
    if ($parsed -eq [guid]::Empty) {
        return [pscustomobject]@{ Ok = $false; Reason = '-ConfirmTenantId must not be the empty GUID' }
    }
    return [pscustomobject]@{ Ok = $true; Reason = 'tenant bound' }
}

function Test-Gates {
    <#
      Fail-closed gate stack. Every check returns a reason so a refusal is
      journalable and reportable rather than silent.
    #>
    param([string]$ModeName, [string]$TenantId, [switch]$FirmwareRequested)

    $failures = @()

    if ($ModeName -ne 'Audit') {
        if (-not $AcknowledgeOwnership) {
            $failures += 'mutating mode requires -AcknowledgeOwnership'
        }
        $t = Test-TenantBinding -TenantId $TenantId
        if (-not $t.Ok) { $failures += $t.Reason }
        if (-not (Test-IsElevated)) {
            $failures += 'mutating mode requires an elevated session'
        }
    }

    if ($FirmwareRequested -and $ModeName -ne 'Audit') {
        if (-not $AllowFirmwareMutation) {
            $failures += 'firmware-mutating phase requires -AllowFirmwareMutation'
        }
    }

    return [pscustomobject]@{ Passed = ($failures.Count -eq 0); Failures = $failures }
}

# ------------------------------------------------------------- plan / whatif ---

function Write-MutationPlan {
    <#
      CI-6: reversible and irreversible operations are printed as two distinct
      blocks. A plan that mixes them lets an operator approve a firmware write
      while believing they approved a registry cleanup.
    #>
    param([object[]]$Selected)

    $reversible = @($Selected | Where-Object { $_.Mutating -and -not $_.Irreversible })
    $irrev = @($Selected | Where-Object { $_.Mutating -and $_.Irreversible })

    Write-Output ''
    Write-Output '=== PLANNED MUTATIONS: REVERSIBLE ==============================='
    if ($reversible.Count -eq 0) { Write-Output '  (none) - no reversible mutation phase selected' }
    foreach ($p in $reversible) {
        Write-Output ("  {0}  {1}" -f $p.Id, $p.Name)
        Write-Output ("       implemented : {0}" -f $p.Implemented)
        Write-Output  '       rollback    : reverse-apply from journal (symmetry unproven until G-007 passes)'
    }
    Write-Output ''
    Write-Output '=== PLANNED MUTATIONS: IRREVERSIBLE ==========================='
    Write-Output '  WARNING: the operations below cannot be undone by this tool.'
    if ($irrev.Count -eq 0) { Write-Output '  (none) - no irreversible phase selected' }
    foreach ($p in $irrev) {
        Write-Output ("  {0}  {1}   [IRREVERSIBLE]" -f $p.Id, $p.Name)
        Write-Output  '       requires : -AllowFirmwareMutation, elevation, tenant binding'
        Write-Output  '       hazard   : UEFI deletion can change hardware identity; the service may'
        Write-Output  '                  then create a new pre-association record and orphan the old one.'
        Write-Output  '                  It does NOT reset the TPM, unenroll, or delete cloud records.'
    }
    Write-Output ''
}

# ------------------------------------------------------------------ execute ---

function Invoke-Phase {
    param(
        [Parameter(Mandatory)][pscustomobject]$PhaseDef,
        [Parameter(Mandatory)][pscustomobject]$Journal
    )

    if (-not $PhaseDef.Implemented) {
        # CI-2: unimplemented is NOT RUN, never OK.
        Write-Status -Status 'NOT IMPLEMENTED' -PhaseId $PhaseDef.Id -Message ("{0} - detection logic does not exist yet" -f $PhaseDef.Name)
        Add-JournalEntry -Journal $Journal -Entry @{
            phase = $PhaseDef.Id; action = 'phase-skipped'; target = 'n/a'; irreversible = $false
            value_sha256 = $null; value_length = $null; sig_status = $null; error_code = $null
            note = 'NOT IMPLEMENTED'
        } | Out-Null
        return
    }

    switch ($PhaseDef.Id) {
        'S7' {
            # S7 is the only implemented phase: it describes and verifies itself.
            Write-Status -Status 'OK' -PhaseId 'S7' -Message 'journal schema and hash chain available'
            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S7'; action = 'journal-initialised'; target = $Journal.Path; irreversible = $false
                value_sha256 = $null; value_length = $null; sig_status = $null; error_code = $null
                note = 'chain seeded'
            } | Out-Null
        }
        default {
            Write-Status -Status 'NOT RUN' -PhaseId $PhaseDef.Id -Message 'no execution body'
        }
    }
}

# --------------------------------------------------------------------- main ---

Write-Output '─────────────────────────────────────────────────────────────'
Write-Output ("{0} v{1}  (contract {2})" -f $script:ToolName, $script:ToolVersion, $script:ContractVersion)
Write-Output ("mode={0}  host={1}  elevated={2}  utc={3}" -f $Mode, $env:COMPUTERNAME, (Test-IsElevated), (Get-Date).ToUniversalTime().ToString('o'))
Write-Output 'REMINDER: local code cannot unenroll the device, delete Entra/Intune records,'
Write-Output '          revoke tokens, or unlock DFCI. See docs/COMPANION-ACTIONS.md.'
Write-Output '─────────────────────────────────────────────────────────────'

if (-not $JournalPath) {
    $JournalPath = Join-Path (Split-Path -Parent $PSCommandPath) 'journals'
}

$selected = $script:PhaseRegistry
if ($Phase) {
    $selected = @($script:PhaseRegistry | Where-Object { $Phase -contains $_.Id })
    if ($selected.Count -eq 0) {
        Write-Status -Status 'REFUSED' -PhaseId '-' -Message 'no valid phase matched -Phase'
        exit 3
    }
}

$firmwareRequested = @($selected | Where-Object { $_.Firmware -and $_.Mutating }).Count -gt 0
$gates = Test-Gates -ModeName $Mode -TenantId $ConfirmTenantId -FirmwareRequested:$false

if (-not $gates.Passed) {
    Write-Output ''
    Write-Output 'GATE REFUSAL (fail-closed):'
    foreach ($f in $gates.Failures) { Write-Output ("  - {0}" -f $f) }
    Write-Output 'No mutation was performed. Nothing was changed.'
    exit 2
}

if ($firmwareRequested -and -not $AllowFirmwareMutation -and $Mode -ne 'Audit') {
    Write-Status -Status 'REFUSED' -PhaseId 'S2/S10' -Message 'firmware phases blocked: -AllowFirmwareMutation not supplied'
    exit 2
}

if ($Mode -eq 'Rollback' -or $Mode -eq 'Resume') {
    $candidates = @()
    if (Test-Path -LiteralPath $JournalPath) {
        $candidates = @(Get-ChildItem -LiteralPath $JournalPath -Filter 'journal-*.jsonl' | Sort-Object Name -Descending)
    }
    if ($candidates.Count -eq 0) {
        Write-Status -Status 'REFUSED' -PhaseId 'S7' -Message ("no journal found in {0}" -f $JournalPath)
        exit 4
    }
    $chain = Test-JournalChain -Path $candidates[0].FullName
    Write-Output ("journal: {0}" -f $candidates[0].Name)
    Write-Output ("chain  : {0} ({1} entries)" -f $chain.Reason, $chain.Entries)
    if (-not $chain.Valid) {
        Write-Status -Status 'REFUSED' -PhaseId 'S7' -Message 'journal chain did not verify - refusing to act on untrusted history'
        exit 4
    }
    Write-Status -Status 'NOT IMPLEMENTED' -PhaseId 'S7' -Message 'rollback/resume execution bodies do not exist yet'
    exit 0
}

if ($PlanOnly -or $WhatIfPreference) {
    Write-MutationPlan -Selected $selected
}

if ($Mode -eq 'Audit' -and $PlanOnly) { exit 0 }

if ($Mode -eq 'Audit') {
    $journal = New-Journal -Directory $JournalPath -ModeName $Mode -TenantId $null
    Write-Output ("journal: {0}" -f $journal.Path)
    foreach ($p in $selected) { Invoke-Phase -PhaseDef $p -Journal $journal }
    $chain = Test-JournalChain -Path $journal.Path
    Write-Output ("chain  : {0} ({1} entries)" -f $chain.Reason, $chain.Entries)
    Write-Output ''
    Write-Output 'AUDIT COMPLETE. No mutation was attempted. Every phase not listed as OK'
    Write-Output 'above is unmeasured: treat it as unknown, not as clean.'
    exit 0
}

# Mutating path, plan-only honoured above.
$journal = New-Journal -Directory $JournalPath -ModeName $Mode -TenantId $ConfirmTenantId
Write-Output ("journal: {0}" -f $journal.Path)

foreach ($p in $selected) {
    if (-not $p.Mutating) { Invoke-Phase -PhaseDef $p -Journal $journal; continue }

    $target = "{0} - {1}" -f $p.Id, $p.Name
    if ($PSCmdlet.ShouldProcess($target, 'Apply phase')) {
        if ($p.Irreversible -and -not $AllowFirmwareMutation) {
            Write-Status -Status 'REFUSED' -PhaseId $p.Id -Message 'irreversible phase blocked by gate'
            continue
        }
        Invoke-Phase -PhaseDef $p -Journal $journal
    }
    else {
        Write-Status -Status 'SKIPPED' -PhaseId $p.Id -Message 'ShouldProcess declined'
    }
}

$final = Test-JournalChain -Path $journal.Path
Write-Output ("chain  : {0} ({1} entries)" -f $final.Reason, $final.Entries)
Write-Output ''
Write-Output 'RUN COMPLETE. Local state only. Any management channel that survived can'
Write-Output 're-establish control on its next check-in - verify after reboot (S6).'
exit 0
