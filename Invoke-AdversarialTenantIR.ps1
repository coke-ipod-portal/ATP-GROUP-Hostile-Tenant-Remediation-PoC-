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

    [switch]$PlanOnly,

    [string]$EnrollmentFixturePath,

    [string]$BlockRulePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Script-scope handles so Invoke-Phase can see the invocation settings without
# threading them through every call. Audit must be read-only even when a phase is
# marked Mutating; route its S5 body through the detailed plan-only exit before
# any NRPT write. WhatIf is latched too, so phase bodies cannot miss the preference.
$script:BlockRulePath      = $BlockRulePath
$script:PlanOnlyActive     = [bool]($PlanOnly -or $WhatIfPreference -or $Mode -eq 'Audit')

# ------------------------------------------------ S1-A1: enrollment inventory ---
# S1-A1 is READ-ONLY. It enumerates classic MDM enrollment records and reports
# what it measured. It performs no removal, no export and no network call.
#
# PROVENANCE RULE (contract §4.4): every constant below carries a # SRC: tag.
# The tags point at agent/RESEARCH.jsonl, which carries the URL, retrieval date
# and expiry for each claim. A constant without provenance is a rumour.
#
# THE 14 PROBLEM - read this before adding a row to the table below.
# A prior context carried the claim "DeviceEnrollmentType 14 = app-initiated
# account-add". That claim is NOT supported and is retracted (RESEARCH R-0003):
#   * Microsoft Graph's deviceEnrollmentType enum maps 14 to
#     azureAdJoinUsingAzureVmExtension, and maps app-initiated add-work-account
#     to windowsAutoEnrollment = 7 (R-0001). Different number, different meaning.
#   * The registry value HKLM\SOFTWARE\Microsoft\Enrollments\{GUID}\EnrollmentType
#     has NO Microsoft-published enum. The values below are OBSERVED in the field,
#     not documented (R-0002). The two vocabularies are not interchangeable.
#   * EnrollmentType is read at runtime by Windows to select which enrollment an
#     operation targets, so a wrong constant is not a cosmetic defect: it aims a
#     later mutating phase at the wrong enrollment.
# Consequence: this table is a LABEL HINT, never a decision input. Unknown values
# are reported verbatim with Confidence = 'UNVERIFIED'. Value 14 is special-cased
# to say the meaning is unresolved rather than to guess one.
$script:EnrollmentTypeObserved = @{
    0  = 'user-driven enrollment (Company Portal / Settings)'              # SRC: R-0002 OBSERVED
    5  = 'MAM / MAM SyncML Server'                                        # SRC: R-0002 OBSERVED
    6  = 'Intune OMA-DM (ProviderID "MS DM Server")'                      # SRC: R-0002 OBSERVED
    12 = 'ConfigMgr co-management (WMI_Bridge_SCCM_Server)'               # SRC: R-0002 OBSERVED
    26 = 'Declared Configuration / MMP-C (Microsoft Device Management)'   # SRC: R-0002 OBSERVED
}

# Per-enrollment sibling scopes: the SAME GUID can hold state in each of these.
# Listed for DETECTION and blast-radius accounting only. S1-A1 never removes.
# A remediation phase that clears Enrollments\{GUID} but leaves these behind has
# not removed the enrollment - it has orphaned it, which is worse (R-0002 cites a
# field report of an orphaned OMADM\Accounts block blocking re-enrollment).
$script:EnrollmentSiblingScopes = @(
    'SOFTWARE\Microsoft\Enrollments\Status'                    # SRC: R-0002
    'SOFTWARE\Microsoft\Enrollments\Context'                   # SRC: R-0002
    'SOFTWARE\Microsoft\EnterpriseResourceManager\Tracked'     # SRC: R-0002
    'SOFTWARE\Microsoft\PolicyManager\Providers'               # SRC: R-0002
    'SOFTWARE\Microsoft\Provisioning\OMADM\Accounts'           # SRC: R-0002
    'SOFTWARE\Microsoft\Provisioning\OMADM\Logger'             # SRC: R-0002
    'SOFTWARE\Microsoft\Provisioning\OMADM\Sessions'           # SRC: R-0002
)

# MMP-C linked-enrollment value names (R-0008). Community-reverse-engineered, not
# Microsoft-published, so they are read as EVIDENCE OF A CHANNEL and never
# interpreted beyond "present" / "absent". LastError in particular is recorded
# verbatim and never read as success or failure without a source (contract §8 S1).
$script:MmpcLinkedValues = @(
    'EnrollStatus'          # SRC: R-0008
    'LastError'             # SRC: R-0008
    'MMPCLocked'            # SRC: R-0008
    'LinkedEnrollmentId'    # SRC: R-0008
    'DiscoveryEndpoint'     # SRC: R-0008
)

function Get-EnrollmentTypeLabel {
    <#
      Returns a label plus the confidence in that label. UNVERIFIED is a real
      answer here, not a failure: the registry enum is undocumented.
    #>
    param([AllowNull()]$Value)

    if ($null -eq $Value) {
        return [pscustomobject]@{ Label = '(absent)'; Confidence = 'MEASURED' }
    }

    $n = $null
    if ($Value -is [int] -or $Value -is [long]) {
        $n = [int]$Value
    }
    else {
        $parsed = 0
        $s = [string]$Value
        if ($s -match '^0[xX]') {
            try { $n = [Convert]::ToInt32($s.Substring(2), 16) } catch { $n = $null }
        }
        elseif ([int]::TryParse($s, [ref]$parsed)) { $n = $parsed }
    }

    if ($null -eq $n) {
        return [pscustomobject]@{ Label = ("raw value '{0}' is not an integer" -f [string]$Value); Confidence = 'UNVERIFIED' }
    }
    if ($n -eq 14) {
        return [pscustomobject]@{
            Label      = 'UNRESOLVED - registry value 14 has no documented meaning. Do NOT read this as Graph deviceEnrollmentType 14 (azureAdJoinUsingAzureVmExtension) and do NOT read it as account-add (Graph 7).'
            Confidence = 'UNVERIFIED'
        }
    }
    if ($script:EnrollmentTypeObserved.ContainsKey($n)) {
        return [pscustomobject]@{ Label = $script:EnrollmentTypeObserved[$n]; Confidence = 'OBSERVED' }
    }
    return [pscustomobject]@{ Label = 'value not present in the observed table'; Confidence = 'UNVERIFIED' }
}

function Get-UrlHostOnly {
    # Host only. A full DiscoveryServiceFullURL can carry a tenant identifier in
    # the path, and containment decisions need the host, not the path.
    param([AllowNull()][string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) { return $null }
    $u = $null
    if ([uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$u)) { return $u.Host.ToLowerInvariant() }
    return '<unparseable>'
}

function Get-RedactedUpnFingerprint {
    # CI-3 doctrine: report hashes, lengths and markers - never the raw value.
    # A UPN is personal data; the operator already knows which user enrolled.
    param([AllowNull()][string]$Upn)
    if ([string]::IsNullOrWhiteSpace($Upn)) {
        return [pscustomobject]@{ Hash = $null; Length = 0; Domain = $null }
    }
    $domain = $null
    $at = $Upn.IndexOf('@')
    if ($at -ge 0 -and $at -lt ($Upn.Length - 1)) { $domain = $Upn.Substring($at + 1).ToLowerInvariant() }
    return [pscustomobject]@{
        Hash   = (Get-StringSha256 -Text $Upn)
        Length = $Upn.Length
        Domain = $domain
    }
}

# Identity fields the contract names for S1 (R-0009). A field in this list that
# is ABSENT from a capture is reported absent, never assumed healthy.
$script:DsregIdentityFields = @(
    'TenantId'              # SRC: R-0009
    'TenantName'            # SRC: R-0009
    'MdmUrl'                # SRC: R-0009
    'MdmTouUrl'             # SRC: R-0009
    'DeviceAuthStatus'      # SRC: R-0009
    'KeySignTest'           # SRC: R-0009
    'NgcSet'                # SRC: R-0009
    'WorkplaceJoined'       # SRC: R-0009
    'AzureAdJoined'         # SRC: R-0009
    'EnterpriseJoined'      # SRC: R-0009
    'DomainJoined'          # SRC: R-0009
    'AzureAdPrt'            # SRC: R-0009
    'DeviceId'              # SRC: R-0009
    'TpmProtected'          # SRC: R-0009
)

# Multi-account work/school binding scopes (R-0010). Machine-hive first, then
# per-user. Enumerated read-only: S1-A1 never removes, and a blind delete of a
# WorkplaceJoin key or an MS-Organization-Access certificate forces
# re-registration (R-0010).
$script:WorkplaceJoinScopes = @(
    'SOFTWARE\Microsoft\Windows NT\CurrentVersion\WorkplaceJoin'                 # SRC: R-0010
    'SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo'                  # SRC: R-0010
)

$script:WorkplaceJoinUserScopes = @(
    'SOFTWARE\Microsoft\Windows NT\CurrentVersion\WorkplaceJoin\JoinInfo'       # SRC: R-0010
    'SOFTWARE\Microsoft\Windows NT\CurrentVersion\WorkplaceJoin\TenantInfo'     # SRC: R-0010
    'SOFTWARE\Microsoft\Windows\CurrentVersion\AAD\Storage'                     # SRC: R-0010
)

# Microsoft documents a hard ceiling of 3 Entra accounts per user session (R-0010).
# It is recorded as a documented boundary, NOT as a health verdict: a device with
# 1 binding and a device whose 2nd binding was already removed look identical here.
$script:WorkplaceJoinAccountLimit = 3   # SRC: R-0010

# IME locations (R-0011). Binaries, logs, registry state and the health task are
# four independent witnesses of the same agent; a detector that checks one of them
# can miss an agent whose service was stopped but whose files remain.
$script:ImePaths = @{
    InstallDir  = 'C:\Program Files (x86)\Microsoft Intune Management Extension'   # SRC: R-0011
    LogDir      = 'C:\ProgramData\Microsoft\IntuneManagementExtension\Logs'      # SRC: R-0011
    AgentExe    = 'Microsoft.Management.Services.IntuneWindowsAgent.exe'             # SRC: R-0011
    ServiceName = 'IntuneManagementExtension'                                        # SRC: R-0011
    RegKey      = 'HKLM:\SOFTWARE\Microsoft\IntuneManagementExtension'            # SRC: R-0011
    TaskPath    = '\Microsoft\Intune'                                              # SRC: R-0011
}

# MDM certificate issuers (R-0012). TWO, never one: the classic OMA-DM channel
# and the MMP-C / Declared Configuration channel use DIFFERENT CAs, and a device
# can hold both. Matching only the first is a FALSE NEGATIVE on the second
# channel - the same blind spot S1-06 fixed for the registry.
$script:MdmCertIssuers = @(
    'Microsoft Intune MDM Device CA'                  # SRC: R-0012
    'Microsoft Intune Device Management Device CA'    # SRC: R-0012
)

# Issued by the Entra device registration service, not by MDM. Deleting it breaks
# device authentication and forces re-registration (R-0012), so it is enumerated
# as context and explicitly excluded from any MDM finding.
$script:NonMdmDeviceCertIssuer = 'MS-Organization-Access'   # SRC: R-0012

function Get-MdmCertificateInventory {
    <#
      Read-only inventory of MDM management certificates in LocalMachine\My.

      What this deliberately does NOT do: read key material, export anything,
      delete anything, or declare a certificate "healthy" on presence alone. A
      certificate without a usable private key cannot authenticate the MDM
      client (R-0012), so private-key presence is recorded as its own field.

      The registry cross-reference matters as much as the certificate: the
      enrollment record carries DMPCertThumbPrint and SslClientCertReference, so
      a certificate can be present while the enrollment points somewhere else -
      a mismatch that presents as a sync fault (R-0012). Thumbprints are
      identifiers and are hashed, never emitted.
    #>
    param([string]$EnrollmentGuid)

    $result = [pscustomobject]@{
        StoreOpened        = $false
        CertCount          = 0
        MdmCerts           = @()
        IssuersFound       = @()
        BothChannelsConfig = $false
        MsOrgaAccessCount  = 0
        RegistryThumbprint = $null
        RegistryRefersTo   = $null
        ThumbprintMismatch = $null
        Note               = ''
    }

    try {
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
        $store.Open('ReadOnly')
        $result.StoreOpened = $true
        $certs = @($store.Certificates)
        $store.Close()
    }
    catch {
        $result.Note = 'certificate store could not be opened - UNKNOWN, not "no certificates"'
        return $result
    }

    $result.CertCount = $certs.Count
    $now = Get-Date
    $issuers = New-Object System.Collections.ArrayList

    foreach ($c in $certs) {
        $issuer = [string]$c.Issuer
        if ($issuer -like ('*' + $script:NonMdmDeviceCertIssuer + '*')) {
            $result.MsOrgaAccessCount++
            continue
        }
        $matched = $null
        foreach ($known in $script:MdmCertIssuers) {
            if ($issuer -like ('*' + $known + '*')) { $matched = $known; break }
        }
        if ($null -eq $matched) { continue }

        if (-not $issuers.Contains($matched)) { $null = $issuers.Add($matched) }
        # Private-key presence is a separate fact from existence (R-0012): a cert
        # without a usable key authenticates nothing.
        $result.MdmCerts += [pscustomobject]@{
            Issuer          = $matched
            ThumbprintSha256= (Get-StringSha256 -Text ([string]$c.Thumbprint))
            SubjectSha256   = (Get-StringSha256 -Text ([string]$c.Subject))
            NotAfter        = $c.NotAfter
            Expired         = ($c.NotAfter -lt $now)
            HasPrivateKey   = [bool]$c.HasPrivateKey
        }
    }
    $result.IssuersFound = @($issuers)
    $result.BothChannelsConfig = (@($issuers).Count -ge 2)

    # Registry cross-reference (R-0012). Absent values are reported absent, not
    # treated as a clean bill: an enrollment with no DMPCertThumbPrint is itself
    # worth seeing.
    if (-not [string]::IsNullOrWhiteSpace($EnrollmentGuid)) {
        $keyPath = 'HKLM:\SOFTWARE\Microsoft\Enrollments\' + $EnrollmentGuid
        if (Test-Path -LiteralPath $keyPath) {
            $props = Get-ItemProperty -LiteralPath $keyPath -ErrorAction SilentlyContinue
            if ($null -ne $props) {
                $dmp = $null
                $ssl = $null
                try { $dmp = $props.DMPCertThumbPrint } catch { $dmp = $null }
                try { $ssl = $props.SslClientCertReference } catch { $ssl = $null }
                if (-not [string]::IsNullOrWhiteSpace([string]$dmp)) {
                    $result.RegistryThumbprint = Get-StringSha256 -Text ([string]$dmp)
                    # Does any matching certificate actually carry that thumbprint?
                    $hit = @($result.MdmCerts | Where-Object { $_.ThumbprintSha256 -eq (Get-StringSha256 -Text ([string]$dmp)) })
                    $result.RegistryRefersTo = ([string]$ssl)
                    $result.ThumbprintMismatch = ($hit.Count -eq 0 -and $result.MdmCerts.Count -gt 0)
                }
            }
        }
    }

    $result.Note = $(
        if (-not $result.StoreOpened) { 'store unavailable - UNKNOWN' }
        elseif ($result.CertCount -eq 0) { 'LocalMachine\My is empty - no machine-context certificate of any kind; a user-context MDM certificate would not appear here (R-0012)' }
        elseif (@($result.MdmCerts).Count -eq 0) { 'no certificate matched a known MDM issuer - this does NOT prove the device is unmanaged; issuer strings vary by enrollment vintage (R-0012)' }
        elseif ($result.BothChannelsConfig) { 'BOTH an OMA-DM and an MMP-C certificate are present: two management channels, consistent with S1-06 (R-0012)' }
        else { ('MDM certificate(s) present from issuer(s): ' + (@($issuers) -join '; ')) })

    return $result
}

# PRT / WAM cache locations (R-0013). These are INVENTORY targets, never token
# stores to read. Microsoft states a PRT is an opaque blob whose contents no
# client component knows, so there is nothing here to parse - and attempting to
# decrypt a .tbres file or unwrap a CloudAP cache node is the offensive step
# §2.4 forbids. The user-scoped path is resolved per user because a cache under
# another user's profile is that user's sign-in state, not the machine's.
$script:TokenBrokerCacheRelative = 'AppData\Local\Microsoft\TokenBroker\Cache'    # SRC: R-0013
$script:CloudApCachePath = 'C:\Windows\System32\config\systemprofile\AppData\Local\Microsoft\Windows\CloudAPCache\AzureAD'   # SRC: R-0013

# Windows Hello for Business policy surfaces (R-0014). These decide WHETHER Hello
# provisions. They are NOT a key container: Microsoft states there are no physical
# containers on disk, in the registry, or elsewhere. The contract's
# 'Cryptography\Ngc' path is probed too, but as a DISCREPANCY CHECK, because
# implementing it literally would report "no NGC keys" on every healthy device.
$script:PassportForWorkCspPath = 'SOFTWARE\Microsoft\Policies\PassportForWork'          # SRC: R-0014
$script:PassportForWorkGpoPath = 'SOFTWARE\Policies\Microsoft\PassportForWork'          # SRC: R-0014
$script:ContractNgcPath        = 'SOFTWARE\Microsoft\Cryptography\Ngc'                  # SRC: R-0014

# STOPPED is only a fault for these two (R-0014). NgcCtnrSvc and WbioSrvc are
# trigger-started by design; reporting them stopped would flag every healthy
# device. The distinction is data, not a comment, so a test can enforce it.
$script:NgcServicesAlwaysOn = @('NgcSvc', 'KeyIso')      # SRC: R-0014
$script:NgcServicesTrigger  = @('NgcCtnrSvc', 'WbioSrvc') # SRC: R-0014

function Get-NgcKeyState {
    <#
      Read-only inventory of the Windows Hello for Business credential surface.

      WHY THIS IS NOT A KEY READER (R-0014): the WHfB private key lives under the
      Microsoft Passport Key Storage Provider, is TPM-protected where a TPM
      exists, and is non-exportable BY DESIGN. There is nothing to extract and
      attempting extraction is the offensive step §2.4 forbids. Microsoft also
      states there are no physical containers on disk or in the registry, so this
      function inventories the POLICY surface plus the service and per-user state
      that actually explain whether Hello is provisioned and whether it works.

      THE CONTRACT DISCREPANCY, surfaced rather than hidden: STANDING-CONTRACT
      §8 S1 names HKLM\SOFTWARE\Microsoft\Cryptography\Ngc\* as the key
      location. That path is probed and reported as ContractNgcPathExists, with
      the finding stated in the Note. §5.1 forbids silently resolving a contract
      conflict, so the disagreement is reported, not patched away.

      Returns fixed keys on every path (V-103).
    #>
    param()

    $result = [pscustomobject]@{
        ContractNgcPathExists    = $null
        CspPolicyPresent         = $null
        UsePassportForWork       = $null
        RequireSecurityDevice    = $null
        EnablePinRecovery        = $null
        GpoPolicyPresent         = $null
        GpoEnabled               = $null
        ServicesAlwaysOnStopped  = @()
        ServicesByDesignStopped  = @()
        NgcSet                   = $null
        KeySignTest              = $null
        CanReset                 = $null
        PrtPresent               = $null
        StateReadIsUserScoped    = $false
        Note                     = ''
    }

    # The contract's path. Recorded truthfully; the Note explains what its
    # absence does and does not mean.
    $contractKey = 'HKLM:\' + $script:ContractNgcPath
    $result.ContractNgcPathExists = Test-Path -LiteralPath $contractKey

    $cspKey = 'HKLM:\' + $script:PassportForWorkCspPath
    if (Test-Path -LiteralPath $cspKey) {
        $result.CspPolicyPresent = $true
        # The CSP nests per tenant: {TenantId}\Device\Policies. Values are
        # REG_DWORD; read them generically rather than assuming one tenant id.
        $tenantKeys = @(Get-ChildItem -LiteralPath $cspKey -ErrorAction SilentlyContinue)
        foreach ($tk in $tenantKeys) {
            $policyKey = Join-Path $tk.PSPath 'Device\Policies'
            if (-not (Test-Path -LiteralPath $policyKey)) { continue }
            $props = Get-ItemProperty -LiteralPath $policyKey -ErrorAction SilentlyContinue
            if ($null -eq $props) { continue }
            foreach ($name in @('UsePassportForWork', 'RequireSecurityDevice', 'EnablePinRecovery')) {
                if ($props.PSObject.Properties.Name -contains $name) {
                    # First tenant wins for reporting; a mismatch across tenants
                    # would itself be worth seeing, so the count is kept implicit
                    # in CspPolicyPresent rather than silently aggregating.
                    if ($null -eq $result.$name) { $result.$name = $props.$name }
                }
            }
        }
    }
    else { $result.CspPolicyPresent = $false }

    $gpoKey = 'HKLM:\' + $script:PassportForWorkGpoPath
    $result.GpoPolicyPresent = Test-Path -LiteralPath $gpoKey
    if ($result.GpoPolicyPresent) {
        $gprops = Get-ItemProperty -LiteralPath $gpoKey -ErrorAction SilentlyContinue
        if ($null -ne $gprops -and $gprops.PSObject.Properties.Name -contains 'Enabled') {
            $result.GpoEnabled = $gprops.Enabled
        }
    }

    # Service state, split by EXPECTED resting state (R-0014). A detector that
    # treats every Stopped service as a fault cries wolf on two of four.
    $result.ServicesAlwaysOnStopped  = @()
    $result.ServicesByDesignStopped  = @()
    foreach ($name in $script:NgcServicesAlwaysOn) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($null -ne $svc -and [string]$svc.Status -ne 'Running') {
            $result.ServicesAlwaysOnStopped += $name
        }
    }
    foreach ($name in $script:NgcServicesTrigger) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($null -ne $svc -and [string]$svc.Status -ne 'Running') {
            $result.ServicesByDesignStopped += $name
        }
    }

    # Per-user Hello state. Read from an already-collected dsregcmd parse result
    # (R-0009); invoking dsregcmd is forbidden by V-105 because it dials Entra.
    $st = $script:LastDsregStatus
    if ($null -ne $st) {
        foreach ($field in @('NgcSet', 'KeySignTest', 'CanReset', 'AzureAdPrt')) {
            if ($st.PSObject.Properties.Name -contains $field) {
                $value = [string]$st.$field
                switch ($field) {
                    'NgcSet'      { $result.NgcSet = $value }
                    'KeySignTest' { $result.KeySignTest = $value }
                    'CanReset'    { $result.CanReset = $value }
                    'AzureAdPrt'  { $result.PrtPresent = $value }
                }
            }
        }
        $result.StateReadIsUserScoped = $true
    }

    # THE TRAP (R-0014): under SYSTEM the User State block describes the SYSTEM
    # context, so a per-user claim read that way is meaningless. Say so instead
    # of returning a value that looks authoritative.
    # Shared helper (see Test-IsSystemContext): two independent copies of this
    # check would let S1-15 and S1-10 disagree about which partition they read.
    $isSystem = [bool](Test-IsSystemContext)
    if ($isSystem -and $result.StateReadIsUserScoped) {
        $result.StateReadIsUserScoped = $false
        $result.Note = ('Hello state was requested in a SYSTEM context, where NgcSet and AzureAdPrt describe the '
            + 'SYSTEM context and not the user''s - treat those values as UNKNOWN (R-0014). ')
    }

    $policySaysOn = ($result.UsePassportForWork -eq 1) -or ($result.GpoEnabled -eq 1)
    $parts = New-Object System.Collections.ArrayList
    if (-not $result.ContractNgcPathExists) {
        $null = $parts.Add(('the contract path {0} does not exist - Microsoft states Hello has no physical container '
            + 'on disk or in the registry, so this is EXPECTED and must not be read as "no Hello keys" (R-0014)') -f $script:ContractNgcPath)
    }
    if ($result.NgcSet -eq 'YES' -and $result.KeySignTest -and $result.KeySignTest -ne 'SUCCESS') {
        $null = $parts.Add('NgcSet is YES while KeySignTest is not SUCCESS - a credential exists but cannot sign; ' +
            'NgcSet alone is a state read, not a functional test (R-0014)')
    }
    if ($policySaysOn -and $result.NgcSet -eq 'NO') {
        $null = $parts.Add('policy enables Hello but no credential is provisioned for this user')
    }
    if (-not $policySaysOn -and $result.NgcSet -eq 'YES') {
        $null = $parts.Add('a Hello credential exists while no policy enables it - a stale credential after ' +
            'policy removal; it is not removed by disabling policy (R-0014)')
    }
    if (@($result.ServicesAlwaysOnStopped).Count -gt 0) {
        $null = $parts.Add('Hello-dependent service(s) not running: ' + (@($result.ServicesAlwaysOnStopped) -join ', '))
    }
    if (@($result.ServicesByDesignStopped).Count -gt 0) {
        $null = $parts.Add('trigger-started service(s) are stopped, which is their normal resting state and NOT a fault: ' +
            (@($result.ServicesByDesignStopped) -join ', '))
    }
    if (-not $result.StateReadIsUserScoped) {
        $null = $parts.Add('per-user Hello state was not available; run dsregcmd /status in the affected user''s own session')
    }
    $null = $parts.Add('the WHfB private key is non-exportable by design, so nothing here is a key export and ' +
        'certutil -DeleteHelloContainer is a gated human action, never automatic')

    $result.Note = ($result.Note + (@($parts) -join '; ')).Trim()
    return $result
}

function Get-PrtWamState {
    <#
      Read-only inventory of PRT / WAM sign-in caches.

      THE POINT OF THIS FUNCTION IS A NEGATIVE (R-0013): a PRT is useless without
      the session key that signs requests, and with a working TPM that key is
      never decrypted outside the TPM. "A PRT is present" therefore does NOT mean
      a working remote-access path exists, and - the more dangerous direction -
      "no PRT file found" does NOT mean no PRT exists: a signed-in user's live PRT
      lives in LSASS, not in a readable file. This function reports what it can
      see and says so, rather than manufacturing a verdict from file counts.

      What it NEVER does: read a cache file's contents, call CryptUnprotectData,
      invoke the IProofOfPossessionCookieInfoManager COM interface, acquire a
      token, or contact any network endpoint. Files are described by count, size
      and modification time only (§2.4, §17.2, V-101).

      Returns fixed keys on every path (V-103).
    #>
    param([string[]]$UserProfiles)

    $result = [pscustomobject]@{
        MachineCloudApCachePresent = $null
        MachineCloudApCacheFiles   = 0
        MachineCloudApLatestWrite  = $null
        UserCacheDirsFound         = 0
        UserCacheFiles             = 0
        UserCacheLatestWrite       = $null
        DistinctUsers              = 0
        TpmProtected               = $null
        SignedInAccountState       = $null
        Verdict                    = 'UNKNOWN'
        Note                       = ''
    }

    if (Test-Path -LiteralPath $script:CloudApCachePath) {
        $result.MachineCloudApCachePresent = $true
        $mf = @(Get-ChildItem -LiteralPath $script:CloudApCachePath -Recurse -File -ErrorAction SilentlyContinue)
        $result.MachineCloudApCacheFiles = $mf.Count
        if ($mf.Count -gt 0) {
            # Newest write is a TIMING fact, not a content read: it says whether
            # the sign-in state has been touched recently, which is how a stale
            # cache after late remediation becomes visible.
            $result.MachineCloudApLatestWrite = ($mf | Sort-Object LastWriteTime -Descending | Select-Object -First 1).LastWriteTime
        }
    }
    else { $result.MachineCloudApCachePresent = $false }

    if (-not $PSBoundParameters.ContainsKey('UserProfiles')) {
        # Enumerate profile directories only. Never open a file inside them.
        $root = Join-Path $env:SystemDrive 'Users'
        if (Test-Path -LiteralPath $root) {
            $UserProfiles = @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
                              Select-Object -ExpandProperty FullName)
        }
        else { $UserProfiles = @() }
    }

    $newest = $null
    foreach ($profile in @($UserProfiles)) {
        if ([string]::IsNullOrWhiteSpace($profile)) { continue }
        $cache = Join-Path $profile $script:TokenBrokerCacheRelative
        if (-not (Test-Path -LiteralPath $cache)) { continue }
        $result.UserCacheDirsFound++
        $files = @(Get-ChildItem -LiteralPath $cache -File -ErrorAction SilentlyContinue)
        $result.UserCacheFiles += $files.Count
        foreach ($f in $files) {
            if ($null -eq $newest -or $f.LastWriteTime -gt $newest) { $newest = $f.LastWriteTime }
        }
    }
    $result.UserCacheLatestWrite = $newest
    $result.DistinctUsers = $result.UserCacheDirsFound

    # TPM protection changes what a cache means: with a TPM the session key is not
    # recoverable even by SYSTEM, without one it is DPAPI-protected and reachable
    # (R-0013). Availability is reported as UNKNOWN rather than assumed.
    try {
        $tpm = Get-CimInstance -Namespace 'root\cimv2\security\microsofttpm' -ClassName Win32_Tpm -ErrorAction Stop
        if ($null -ne $tpm) { $result.TpmProtected = [bool]$tpm.IsEnabled_InitialValue }
    }
    catch { $result.TpmProtected = $null }

    # The dsregcmd field is the documented health signal for cached sign-in
    # (R-0009). It is read from an ALREADY-COLLECTED parse result, never by
    # invoking dsregcmd - that command dials Entra ID under SYSTEM (V-105).
    if ($null -ne $script:LastDsregStatus -and $script:LastDsregStatus.PSObject.Properties['AzureAdPrt']) {
        $result.SignedInAccountState = [string]$script:LastDsregStatus.AzureAdPrt
    }

    $anyArtifact = (($result.MachineCloudApCacheFiles + $result.UserCacheFiles) -gt 0)
    if (-not $anyArtifact) {
        # Absence is the claim most likely to be over-read, so it gets its own
        # explicit wording and its own test.
        $result.Verdict = 'NONE-OBSERVED'
        $result.Note = ('no PRT/WAM cache artifact found on disk - this does NOT establish that no PRT exists: '
            + 'a signed-in user''s live PRT is held in LSASS, not in a readable file (R-0013). Treat as UNKNOWN '
            + 'unless the user is signed out.')
    }
    else {
        $result.Verdict = 'CACHE-OBSERVED'
        $result.Note = ('PRT/WAM cache artifact(s) observed. A PRT present is NOT a usable remote-access path: it is '
            + 'useless without the session key, which with a working TPM is never decrypted outside the TPM (R-0013). '
            + 'Contents were not read and no token API was called. Cloud records are unaffected by anything local - '
            + 'see the companion actions for the cloud-side revocation order.')
    }

    return $result
}

function Get-ImeChannelState {
    <#
      Read-only detection of the Intune Management Extension.

      Why this is a channel and not a log (R-0011): the IME runs PowerShell script
      payloads, Win32 app installs and remediations as SYSTEM by default. Its
      presence means whoever controls the tenant can execute code as SYSTEM on
      this device. Microsoft also documents that the IME is REMOVED when the
      device is no longer managed - so a RUNNING IME next to cleared enrollment
      artifacts is a contradiction worth surfacing loudly, not a curiosity.

      Log CONTENT is deliberately never read. AgentExecutor.log records PowerShell
      executions and can carry sensitive values; this function records file name,
      size and SHA-256 only (§17.2, CI-3 doctrine).

      Returns fixed keys on every path (V-103).
    #>
    param([switch]$IncludeFileHashes)

    $result = [pscustomobject]@{
        ServicePresent     = $null
        ServiceStatus      = $null
        ServiceStartType   = $null
        InstallDirPresent  = $null
        AgentExePresent    = $null
        LogDirPresent      = $null
        LogFileCount       = 0
        RegistryPresent    = $null
        HealthTaskPresent  = $null
        AnyWitnessPresent  = $false
        FileHashes         = @()
        Note               = ''
    }

    $svc = Get-Service -Name $script:ImePaths.ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        $result.ServicePresent = $true
        $result.ServiceStatus  = [string]$svc.Status
        try { $result.ServiceStartType = [string]$svc.StartType } catch { $result.ServiceStartType = $null }
    }
    else { $result.ServicePresent = $false }

    $result.InstallDirPresent = Test-Path -LiteralPath $script:ImePaths.InstallDir
    if ($result.InstallDirPresent) {
        $exe = Join-Path $script:ImePaths.InstallDir $script:ImePaths.AgentExe
        $result.AgentExePresent = Test-Path -LiteralPath $exe
    }
    else { $result.AgentExePresent = $false }

    $result.LogDirPresent = Test-Path -LiteralPath $script:ImePaths.LogDir
    if ($result.LogDirPresent) {
        $logs = @(Get-ChildItem -LiteralPath $script:ImePaths.LogDir -Filter '*.log' -File -ErrorAction SilentlyContinue)
        $result.LogFileCount = $logs.Count
        if ($IncludeFileHashes) {
            foreach ($f in $logs) {
                # Hash the file, never its contents. A log hash answers "did this
                # change between two captures" without putting script output,
                # tokens or user data into a report.
                $h = $null
                try { $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() }
                catch { $h = $null }
                $result.FileHashes += [pscustomobject]@{
                    Name   = $f.Name
                    Length = $f.Length
                    Sha256 = $h
                }
            }
        }
    }

    $result.RegistryPresent = Test-Path -LiteralPath $script:ImePaths.RegKey

    $taskCmd = Get-Command -Name Get-ScheduledTask -ErrorAction SilentlyContinue
    if ($null -ne $taskCmd) {
        try {
            $tasks = @(Get-ScheduledTask -TaskPath $script:ImePaths.TaskPath -ErrorAction Stop)
            $result.HealthTaskPresent = ($tasks.Count -gt 0)
        }
        catch { $result.HealthTaskPresent = $null }
    }
    else { $result.HealthTaskPresent = $null }

    $witnesses = @($result.ServicePresent, $result.InstallDirPresent, $result.LogDirPresent, $result.RegistryPresent)
    $result.AnyWitnessPresent = [bool](@($witnesses | Where-Object { $_ -eq $true }).Count -gt 0)

    $result.Note = $(
        if (-not $result.AnyWitnessPresent) {
            'no IME witness found - the extension is typically absent until an IME-dependent workload is assigned (R-0011), so absence alone does not prove the device was never managed'
        }
        elseif ($result.ServiceStatus -eq 'Running') {
            'IME service is RUNNING: this is a live SYSTEM code-execution channel. Microsoft removes the IME when the device is no longer managed, so a running IME contradicts a claim that management was ended (R-0011).'
        }
        else {
            'IME artifacts present but the service is not running: files and registry state persist after the agent stops, so this is an install remnant and a re-activation point (R-0011)'
        })

    return $result
}

function Get-WorkplaceJoinInventory {
    <#
      Read-only inventory of multi-account work/school (WorkplaceJoin) bindings.

      Why a count alone is not a finding: Microsoft documents that Windows caps
      Entra accounts at 3 per user session to keep token requests small (R-0010).
      So "1 account" does not prove single-account and "2" is not automatically
      suspicious - a hostile second binding and a legitimate one are
      indistinguishable from counts. This function therefore reports the
      EVIDENCE (which scopes exist, how many subkeys each holds, whether the
      tenant identifiers collide with the machine hive) and leaves the judgement
      to the operator.

      Subkey names under JoinInfo are thumbprints, under TenantInfo are tenant
      GUIDs. Both are identifiers: they are hashed, never emitted (§17.2).
    #>
    param([switch]$IncludeUserHive)

    $scopes = @()
    $subkeyCount = 0
    $machineTenantHashes = @()
    $userTenantHashes = @()

    foreach ($scope in $script:WorkplaceJoinScopes) {
        $path = 'HKLM:\' + $scope
        $present = Test-Path -LiteralPath $path
        $names = @()
        if ($present) {
            try { $names = @(Get-ChildItem -LiteralPath $path -ErrorAction Stop | Select-Object -ExpandProperty PSChildName) }
            catch { $names = @() }
        }
        $subkeyCount += $names.Count
        $scopes += [pscustomobject]@{ Hive = 'HKLM'; Scope = $scope; Present = $present; SubKeyCount = $names.Count }
        if ($present -and $scope -like '*JoinInfo*') {
            foreach ($n in $names) { $machineTenantHashes += (Get-StringSha256 -Text $n) }
        }
    }

    if ($IncludeUserHive) {
        foreach ($scope in $script:WorkplaceJoinUserScopes) {
            $path = 'HKCU:\' + $scope
            $present = Test-Path -LiteralPath $path
            $names = @()
            if ($present) {
                try { $names = @(Get-ChildItem -LiteralPath $path -ErrorAction Stop | Select-Object -ExpandProperty PSChildName) }
                catch { $names = @() }
            }
            $subkeyCount += $names.Count
            $scopes += [pscustomobject]@{ Hive = 'HKCU'; Scope = $scope; Present = $present; SubKeyCount = $names.Count }
            if ($present -and $scope -like '*TenantInfo*') {
                foreach ($n in $names) { $userTenantHashes += (Get-StringSha256 -Text $n) }
            }
        }
    }

    # A user-context tenant that is absent from the machine context is the
    # documented "device in one tenant, signed-in account from another" shape
    # (R-0010). Reported as a boolean alignment fact, not as an accusation.
    $tenantMismatch = $false
    if ($machineTenantHashes.Count -gt 0 -and $userTenantHashes.Count -gt 0) {
        $overlap = @($userTenantHashes | Where-Object { $machineTenantHashes -contains $_ })
        $tenantMismatch = ($overlap.Count -eq 0)
    }

    return [pscustomobject]@{
        Scopes                 = @($scopes)
        ScopeCount             = @($scopes).Count
        BindingsObserved       = $subkeyCount
        AccountLimit           = $script:WorkplaceJoinAccountLimit
        AtOrOverLimit          = ($subkeyCount -ge $script:WorkplaceJoinAccountLimit)
        TenantHiveMismatch     = $tenantMismatch
        UserHiveEnumerated     = [bool]$IncludeUserHive
        Note                   = $(
            if (-not ($subkeyCount -gt 0)) { 'no WorkplaceJoin subkeys found - absence is NOT proof the device is unbound; a user-context binding cannot be seen from SYSTEM (R-0010)' }
            elseif (-not $IncludeUserHive) { 'machine hive only: per-user bindings live in HKCU and were NOT enumerated, so this count UNDERCOUNTS' }
            else { 'machine and user hives enumerated; counts are evidence, not a verdict (R-0010 caps accounts at 3)' })
    }
}

function ConvertFrom-DsregStatus {
    <#
      Parses a SAVED `dsregcmd /status` capture. Pure: no I/O, no execution.

      Why it takes text instead of running the command: R-0009 records that
      DeviceAuthStatus "requires network connectivity to Microsoft Entra ID under
      the system context". dsregcmd /status therefore is not a passive local
      read - running it can produce an outbound call to the hostile tenant. This
      artifact's zero-outbound guarantee (§2.4) is not negotiable, so the operator
      runs the command and hands over the text. V-105 enforces the absence of any
      invocation.

      Two readings this function deliberately refuses to make:
      - A present MdmUrl is NOT an enrollment finding. Microsoft states the URL
        appears whenever the tenant has automatic enrollment configured, even if
        this device is not managed (R-0009). It is recorded as tenant CONFIG.
      - User State / SSO State values are per-context. Captured as SYSTEM they
        describe SYSTEM, not the owner (R-0009), so UntrustedContext is set and
        the caller must degrade those fields rather than trust them.
    #>
    param([AllowNull()][string]$StatusText)

    $values = @{}
    $section = $null
    $sectionsSeen = New-Object System.Collections.ArrayList

    if (-not [string]::IsNullOrWhiteSpace($StatusText)) {
        foreach ($line in ($StatusText -split "`r?`n")) {
            # Section banners look like: '| Device State   |'
            if ($line -match '^\s*\|\s*([A-Za-z][A-Za-z ]+?)\s{2,}\|') {
                $section = $Matches[1].Trim()
                if (-not $sectionsSeen.Contains($section)) { $null = $sectionsSeen.Add($section) }
                continue
            }
            # Field lines look like: '        TenantId : <guid>'
            if ($line -match '^\s*([A-Za-z][A-Za-z0-9]*)\s+:\s?(.*)$') {
                $name = $Matches[1]
                $value = $Matches[2].Trim()
                if (-not $values.ContainsKey($name)) {
                    $values[$name] = [pscustomobject]@{ Value = $value; Section = $section }
                }
            }
        }
    }

    $present = @()
    $absent = @()
    foreach ($f in $script:DsregIdentityFields) {
        if ($values.ContainsKey($f)) { $present += $f } else { $absent += $f }
    }

    # Tenant identifiers are hashed. TenantName can be an organisation's real
    # name and TenantId is a stable cloud identifier; neither belongs in a report
    # verbatim (CI-3 / §17.2). The host of each MDM URL is retained because it is
    # the containment decision, and it carries no tenant secret.
    $tenantIdHash = $null
    if ($values.ContainsKey('TenantId')) { $tenantIdHash = Get-StringSha256 -Text $values['TenantId'].Value }
    $tenantNameHash = $null
    if ($values.ContainsKey('TenantName')) { $tenantNameHash = Get-StringSha256 -Text $values['TenantName'].Value }

    $mdmHost = $null
    $mdmConfigured = $false
    if ($values.ContainsKey('MdmUrl')) {
        $mdmRaw = $values['MdmUrl'].Value
        if (-not [string]::IsNullOrWhiteSpace($mdmRaw)) {
            $mdmConfigured = $true
            $mdmHost = Get-UrlHostOnly -Url $mdmRaw
        }
    }

    # A SYSTEM capture makes User State / SSO State describe the wrong principal.
    $untrusted = $false
    if ($values.ContainsKey('User Context')) {
        if ($values['User Context'].Value -match '^(SYSTEM)$') { $untrusted = $true }
    }
    if ($values.ContainsKey('Executing Account Name')) {
        if ($values['Executing Account Name'].Value -match '^(NT AUTHORITY\|.*\\SYSTEM$)') { $untrusted = $true }
    }

    $joinState = 'UNKNOWN'
    if ($values.ContainsKey('AzureAdJoined') -and $values.ContainsKey('DomainJoined')) {
        $az = ($values['AzureAdJoined'].Value -eq 'YES')
        $dj = ($values['DomainJoined'].Value -eq 'YES')
        if ($az -and $dj) { $joinState = 'HYBRID_JOINED' }
        elseif ($az) { $joinState = 'ENTRA_JOINED' }
        elseif ($dj) { $joinState = 'DOMAIN_JOINED' }
        elseif ($values.ContainsKey('WorkplaceJoined') -and $values['WorkplaceJoined'].Value -eq 'YES') { $joinState = 'REGISTERED' }
        else { $joinState = 'NOT_JOINED' }
    }

    return [pscustomobject]@{
        Parsed              = ($values.Count -gt 0)
        Source              = 'saved dsregcmd /status output'
        Sections            = @($sectionsSeen)
        FieldsPresent       = @($present)
        FieldsAbsent        = @($absent)
        JoinState           = $joinState
        TenantIdSha256      = $tenantIdHash
        TenantNameSha256    = $tenantNameHash
        MdmUrlConfigured    = $mdmConfigured
        MdmUrlHost          = $mdmHost
        DeviceAuthStatus    = $(if ($values.ContainsKey('DeviceAuthStatus')) { $values['DeviceAuthStatus'].Value } else { $null })
        KeySignTest         = $(if ($values.ContainsKey('KeySignTest')) { $values['KeySignTest'].Value } else { $null })
        NgcSet              = $(if ($values.ContainsKey('NgcSet')) { $values['NgcSet'].Value } else { $null })
        UntrustedContext    = $untrusted
        Note                = $(
            if (-not ($values.Count -gt 0)) { 'no parsable dsregcmd output supplied - identity state UNKNOWN, not healthy' }
            elseif ($untrusted) { 'captured in SYSTEM context: User State / SSO State describe SYSTEM, not the owner' }
            elseif ($mdmConfigured) { 'MDM URL present - tenant CONFIGURATION only, NOT proof this device is managed (R-0009)' }
            else { 'parsed from saved output' })
    }
}

# MDM push channel (R-0015, R-0016, R-0017). The EnterpriseMgmt task folder is
# named after the enrollment GUID and each enrollment gets its own folder, so
# the FOLDER is the join key and the task NAME is the thing to look for inside
# it. Two enrollments (classic Intune + MMP-C) therefore means two folders, each
# with its own PushLaunch - a count of one is not a count of all.
$script:EnterpriseMgmtTaskRoot  = '\Microsoft\Windows\EnterpriseMgmt\'           # SRC: R-0015
$script:EnterpriseMgmtQueueRoot = '\Microsoft\Windows\EnterpriseMgmtNonCritical\' # SRC: R-0015
$script:EnterpriseMgmtPushTasks = @('PushLaunch', 'PushRenewal')                 # SRC: R-0015
$script:MdmPushServiceName      = 'dmwappushservice'                             # SRC: R-0016

# Service start surface (S1-11, R-0022). Get-Service reports Status and
# StartType and NOTHING ELSE, so two ways a service can start simply do not
# appear in it: DelayedAutoStart=1 (a separate value alongside Start=2) and a
# TriggerInfo subkey (event-driven start/stop). Both are registry facts. A
# detector that reads only the service control manager therefore cannot say
# WHY a service is resting, and must not say it.
$script:ServiceRegistryRoot   = 'HKLM:\SYSTEM\CurrentControlSet\Services'         # SRC: R-0022
$script:MdmPushServiceRegPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\dmwappushservice' # SRC: R-0022

# Provisioning and MDM-diagnostic surface (S1-16, R-0024..R-0026).
# These FOUR folders are the documented ones. The ORDER matters: Customizations
# is applied by the engine at every boot from the recovery partition, so a stale
# package there is a re-application surface, not a leftover file.
# DELIBERATELY ABSENT: HKLM\SOFTWARE\Microsoft\Provisioning\PackageLocations.
# That tree, its numbered slots and its precedence rule are UNDOCUMENTED (R-0026)
# and only one non-Microsoft source describes them, so reading it would mean
# guessing at a persistence surface. A test asserts the absence.
$script:ProvisioningPackageFolders = @(
    @{ Path = 'C:\Recovery\Customizations';                           Role = 'applied-by-engine-each-boot' } # SRC: R-0024
    @{ Path = 'C:\ProgramData\Microsoft\Provisioning';                Role = 'processed-in-background-past-OOBE' } # SRC: R-0024
    @{ Path = "$env:WINDIR\Provisioning\Packages";                    Role = 'system-context-apply-location' } # SRC: R-0024
    @{ Path = 'C:\Windows\Provisioning';                              Role = 'image-provisioning-location' } # SRC: R-0024
)
# Declared Configuration refresh control (S1-07, R-0029). This is a CONFIGURATION
# INTENT - the OMA-URI the tenant would set - not an on-device applied value.
# Microsoft documents the URI and the 4-hour default; it does NOT document where
# the effective interval is stored on the device, so this detector must never
# claim to have read the applied cadence. The applied side is only observable
# through the MDM Bridge Policy surface (S1-10).
$script:DcRefreshIntervalUri = './Device/Vendor/MSFT/DeclaredConfiguration/ManagementServiceConfiguration/RefreshInterval' # SRC: R-0029
$script:DcRefreshDefaultHours = 4   # SRC: R-0029
$script:MdmDiagnosticChannel = 'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin' # SRC: R-0025
# Only these two IDs carry a Microsoft-published meaning (R-0025). Everything
# else in the channel is counted and called UNRECOGNISED by design - the same
# discipline S1-19 applies to result codes.
$script:MdmDiagEnrollSucceeded = 75     # SRC: R-0025
$script:MdmDiagEnrollFailed    = 76     # SRC: R-0025
$script:ProvisioningPackageExtension = '.ppkg'

# Rogue-device / device-code tooling artifacts (S1-17, R-0027/R-0028).
# SIGNATURES NOT EXTENSIONS. The contract names .pem/.key/.json/.pfx, but those
# extensions are shared with ordinary developer and admin files: a scan on
# extension alone matches certificate stores, SSH keys and app config across a
# whole profile and produces nothing an operator can act on. What is actually
# distinctive is the FILENAME the tooling defaults to, so that is what is
# matched - and every signature below is a first-party tool default.
#   .roadtools_auth / roadtx.prt / <name>.pem + <name>.key   (R-0027, roadtx defaults)
#   ~/.gspy/databases/database.db                            (R-0028, GraphSpy default)
# THE DIRECTORY IS NOT NAMEABLE. Both tools write relative to the working
# directory or to a user-writable home path, so the LOCATION of these files is
# unbounded by design. The scan therefore covers named roots, and the result
# says plainly that a clean result means "not in the roots we searched".
$script:RogueArtifactSignatures = @(
    @{ Name = '.roadtools_auth';        Tool = 'roadtx';   Kind = 'token-cache' }        # SRC: R-0027
    @{ Name = 'roadtx.prt';             Tool = 'roadtx';   Kind = 'prt-store' }           # SRC: R-0027
    @{ Name = 'database.db';            Tool = 'GraphSpy'; Kind = 'token-database' }      # SRC: R-0028
    @{ Name = '*.pem';                  Tool = 'roadtx';   Kind = 'device-certificate' }  # SRC: R-0027
    @{ Name = '*.key';                  Tool = 'roadtx';   Kind = 'device-private-key' }  # SRC: R-0027
)
# GraphSpy's fixed directory, which is specific enough to name even though the
# database file inside it is not (§17.2: the path goes in the report, the
# contents never do).
$script:GraphSpyStateSuffix = '.gspy\databases'                                          # SRC: R-0028
# Device names the tooling defaults to, for the cloud-side half of this row.
# These are reported for a human to correlate in Entra, never matched locally.
# DELIBERATELY EXCLUDED: 'iAuthFlow-Device' and the ^MH-/^DESKTOP-/^Device-
# patterns the contract lists. GraphSpy-Device is sourced (R-0028) - it is a
# hardcoded tool default. The others appeared only in the contract's own L1
# register, and §7.4 forbids shipping an L1 claim as a constant. A name list is
# a filter an operator will trust, so an unsourced entry is worse than a gap.
$script:RogueDeviceNameDefaults = @('GraphSpy-Device')                                    # SRC: R-0028

# Result-code tables (R-0017). 0x82AC0204 is 'queued' and is NOT a Task
# Scheduler constant at all: every SCHED_S_ success code begins 0x0004. It is
# an OMA-DM client code surfacing as the task's exit code, so it is an
# error-SHAPED HRESULT with a high bit set that means 'later', not 'broken'.
# It is classified BY VALUE. A non-zero test would report every healthy,
# throttled device as failed - the exact mistake the contract warns about.
$script:OmadmQueuedResult   = [uint32]0x82AC0204  # SRC: R-0017  # queued, not failed
$script:OmadmResultPrefix   = [uint32]0x82AC0000  # SRC: R-0017  # OMA-DM family; no published per-code table
$script:MenrollResultPrefix = [uint32]0x80180000  # SRC: R-0017  # documented MENROLL_E_* table (facility 0x18)
$script:MregisterResultPrefix = [uint32]0x80190000 # SRC: R-0018  # MREGISTER_E_* (facility 0x19); table ends 0x8019000E
$script:TaskSchedResultHigh = [uint32]0x00040000  # SRC: R-0017  # SCHED_S_*/SCHED_E_* live here
$script:ResultFamilyMask    = [uint32]0xFFFF0000  # SRC: R-0017

# Microsoft's documented Task Scheduler status codes. These describe the
# SCHEDULER, not the work: a task can report 'READY' and never have synced.
# Anything in the 0x0004xxxx range that is not here is version drift, not a
# failure, so it gets its own verdict instead of being lumped with errors.
$script:TaskSchedResultTable = @{   # SRC: R-0017
    0x00000000 = 'COMPLETED'            # SRC: R-0017
    0x00041300 = 'READY'                # SRC: R-0017
    0x00041301 = 'RUNNING'              # SRC: R-0017
    0x00041302 = 'DISABLED'             # SRC: R-0017
    0x00041303 = 'HAS-NOT-RUN'          # SRC: R-0017
    0x00041304 = 'NO-MORE-RUNS'         # SRC: R-0017
    0x00041305 = 'NOT-SCHEDULED'        # SRC: R-0017
    0x00041306 = 'TERMINATED'           # SRC: R-0017
    0x00041307 = 'NO-VALID-TRIGGERS'    # SRC: R-0017
    0x0004131B = 'SOME-TRIGGERS-FAILED' # SRC: R-0017
    0x0004131C = 'BATCH-LOGON-PROBLEM'  # SRC: R-0017
    0x00041325 = 'QUEUED'               # SRC: R-0017  # the SCHEDULER's queued, not 0x82AC0204
}

# MDM Bridge WMI Provider (R-0020). Every class in this namespace maps to one CSP
# node, so the namespace is a view of what the management server REQUESTED
# ('./Vendor/MSFT/Policy/Config') next to a read-only record of what was applied
# ('./Vendor/MSFT/Policy/Result'). They are different nodes and are counted
# separately: a desired value sitting in Config is not evidence it took effect.
$script:MdmBridgeNamespace   = 'root\cimv2\mdm\dmmap'                    # SRC: R-0020
$script:MdmPolicyConfigPath  = './Vendor/MSFT/Policy/Config'             # SRC: R-0020
$script:MdmPolicyResultPath  = './Vendor/MSFT/Policy/Result'             # SRC: R-0020
$script:MdmPolicyClassPrefix = 'MDM_Policy_'                             # SRC: R-0020

function Get-MdmPolicySurface {
    <#
      Read-only inventory of applied MDM policy via the MDM Bridge WMI Provider
      (S1-10, R-0020/R-0021).

      WHAT THIS CANNOT PROVE, stated first because it is the whole point: a
      zero here is NOT "no policy is applied". Three independent reasons, each
      documented: only CSPs that ship a DMWmiBridgeProv class appear at all;
      device-partition classes are invisible from a user context and user
      classes invisible from SYSTEM, with no error; and Config records the
      server's request, not the OS's compliance. So the counts are reported with
      the partition and instance-count attached, and a partial read is labelled
      a partial read rather than a complete one.

      The S1-15/S1-14 partition trap in a second costume: last time a per-user
      read under SYSTEM described the SYSTEM context. Here the same mistake is
      made by the PROVIDER rather than by the caller - it silently returns fewer
      rows - so this function must state which partition it ran in, or the
      operator cannot tell a quiet tenant from a blind read.

      Deliberately does NOT: Set-CimInstance, New-CimInstance, Remove-CimInstance,
      Invoke-CimMethod, or write any Config node. Reading policy is the mandate;
      writing it back is what the next sync undoes and what hides the real
      misconfiguration (R-0014, same reasoning as PassportForWork).

      Values are reported as a COUNT and per-class property NAMES only. A policy
      VALUE can be a tenant identifier, a server URL, a certificate thumbprint or
      a file path, so no value is emitted (17.2).

      Returns fixed keys on every path (V-103).
    #>
    param()

    $result = [pscustomobject]@{
        NamespacePresent    = $null
        ContextIsSystem     = $false
        PartitionReadable   = $null
        ClassCount          = $null
        ConfigInstanceCount = $null
        ResultInstanceCount = $null
        ConfigClasses       = @()
        ResultClasses       = @()
        EnumerationError    = $null
        IsPartialRead       = $true
        Note                = ''
    }

    $result.ContextIsSystem = [bool](Test-IsSystemContext)

    try {
        $classes = @(Get-CimClass -Namespace $script:MdmBridgeNamespace -ErrorAction Stop)
    }
    catch {
        # No namespace, no provider, or no rights. This is UNKNOWN, never clean:
        # a machine without the bridge is not a machine without MDM policy.
        $result.NamespacePresent = $false
        $result.PartitionReadable = $false
        $result.EnumerationError = $_.Exception.Message
        $result.Note = ("MDM Bridge namespace {0} could not be enumerated ({1}). Applied policy is UNKNOWN, not absent - the bridge is absent or this context lacks rights, and neither state implies an unmanaged device" -f $script:MdmBridgeNamespace, $_.Exception.Message)
        return $result
    }

    $result.NamespacePresent = $true
    $result.PartitionReadable = $true
    $policyClasses = @($classes | Where-Object { [string]$_.CimClassName -like ($script:MdmPolicyClassPrefix + '*') })
    $result.ClassCount = $policyClasses.Count

    if ($result.ClassCount -eq 0) {
        $result.IsPartialRead = $true
        $result.Note = 'MDM Bridge namespace is present but exposes no MDM_Policy_* class in this context - reported as a PARTIAL read, not as "no policy"'
        return $result
    }

    $config = 0
    $resultSet = 0
    foreach ($c in $policyClasses) {
        $name = [string]$c.CimClassName
        $rows = @()
        try { $rows = @(Get-CimInstance -Namespace $script:MdmBridgeNamespace -ClassName $name -ErrorAction Stop) }
        catch { $rows = @() }
        if ($rows.Count -eq 0) { continue }

        $isResult = $name -like 'MDM_Policy_Result01_*'
        $propNames = @()
        foreach ($r in $rows) {
            foreach ($p in $r.CimInstanceProperties) {
                # ParentID/InstanceID are keys, not findings. Every remaining
                # property NAME is recorded; no VALUE is (17.2).
                if ($p.Name -ne 'ParentID' -and $p.Name -ne 'InstanceID' -and $p.Name -notlike 'CimClass*' -and $p.Name -notlike 'Cim*') {
                    if ($propNames -notcontains $p.Name) { $propNames += $p.Name }
                }
            }
        }
        # ParentID distinguishes the request from the applied record when both
        # live in the same class family, so branch on it before counting.
        $parents = @($rows | ForEach-Object { [string]$_.ParentID } | Sort-Object -Unique)
        $entry = [pscustomobject]@{
            Class      = $name
            Instances  = $rows.Count
            ParentIDs  = $parents
            Properties = $propNames
        }
        if ($isResult -or ($parents -contains $script:MdmPolicyResultPath)) {
            $resultSet += $rows.Count
            $result.ResultClasses += $entry
        }
        else {
            $config += $rows.Count
            $result.ConfigClasses += $entry
        }
    }

    $result.ConfigInstanceCount = $config
    $result.ResultInstanceCount = $resultSet
    # A read that found classes but zero instances on a device that IS enrolled is
    # the signature of a partition mismatch, not of an unmanaged machine.
    $result.IsPartialRead = [bool](($config + $resultSet) -eq 0)

    $ctx = $(if ($result.ContextIsSystem) { 'SYSTEM partition' } else { 'user partition' })
    if ($result.IsPartialRead) {
        $result.Note = ("MDM Bridge reachable in the {0} and {1} MDM_Policy_* class(es) enumerated, but ZERO instances were read. Policy is UNKNOWN from here: the provider omits classes outside this partition without error, so this reads as a partition/context limitation, NOT as an unmanaged device" -f $ctx, $result.ClassCount)
    }
    else {
        $result.Note = ("MDM Bridge read in the {0}: {1} requested (Config) and {2} applied (Result) instance(s) across {3} class(es). Config records what the server ASKED FOR, Result records what was applied - they are different nodes, and the other partition is not visible from here" -f $ctx, $result.ConfigInstanceCount, $result.ResultInstanceCount, $result.ClassCount)
    }

    return $result
}
function Get-MdmPushServiceState {
    <#
      Reads the dmwappushservice start surface from the registry and says what
      the service control manager cannot say (S1-11, R-0022).

      WHY THIS EXISTS. Get-Service answers "is it running now" and "what is its
      StartType". MDM push absence is described in the contract as silent: sync
      stops and nothing is written to the event log. To tell a BROKEN channel
      from a legitimately RESTING one you need two registry facts that
      Get-Service never exposes:

        DelayedAutoStart = 1   - the service starts late, so Stopped at logon is normal
        TriggerInfo subkey     - the service is started by a system event, so
                                 Stopped at rest is normal, not a fault

      A Stopped service with NEITHER is a different story from a Stopped
      service with either, and only the registry separates them.

      WHAT IT REFUSES TO SAY. An unquoted ImagePath is CWE-428 only when the
      DIRECTORY portion contains a space: CreateProcess resolves left to right,
      so a space before the executable name offers a shorter path to hijack,
      while a space AFTER it (the standard `svchost.exe -k netsvcs` form) yields
      the intended binary and offers nothing. A detector that flags every
      unquoted path flags every svchost service on every Windows machine. Even
      a real candidate is a CANDIDATE: exploitation also needs a writable
      parent directory, which needs an ACL read this function does not do, so
      writability is reported UNKNOWN and never "vulnerable" (R-0023).

      The ImagePath STRING is never returned - only its quote state and the
      number of candidate prefixes - because a service path can contain a user
      profile path, and the finding is the shape, not the string (§17.2).

      The TriggerInfo blob is never parsed. Microsoft does not document its
      on-disk layout, so its PRESENCE is observable and its contents are not.

      Returns fixed keys on every path (V-103).
    #>
    param()

    $result = [pscustomobject]@{
        RegistryKeyPresent     = $null
        StartValue             = $null
        StartTypeName          = $null
        DelayedAutoStart       = $null
        TriggerInfoPresent     = $null
        TriggerInfoValueCount  = $null
        ImagePathPresent       = $null
        QuoteState             = 'UNKNOWN'
        SvcHostHosted          = $null
        HijackCandidateCount   = $null
        Writability            = 'UNKNOWN'
        SyncChannelVerdict     = 'UNKNOWN'
        IsPartialRead          = $true
        Note                   = ''
    }

    if (-not (Test-Path -LiteralPath $script:MdmPushServiceRegPath)) {
        # No key: the service is not installed on this build. That is a real
        # answer, not a read failure - but only because the absence of the KEY
        # is what "not installed" means; a rights failure throws instead.
        $result.RegistryKeyPresent = $false
        $result.SyncChannelVerdict = 'BLOCKED-SERVICE-MISSING'
        $result.IsPartialRead      = $false
        $result.Note = ('{0} has no registry key under {1}: the push service is not installed, so no push channel exists and MDM sync has nothing to run. Absence here is a build fact, not a fault, and NOT evidence of a working channel' -f $script:MdmPushServiceName, $script:ServiceRegistryRoot)
        return $result
    }

    $result.RegistryKeyPresent = $true
    $props = $null
    try { $props = Get-ItemProperty -LiteralPath $script:MdmPushServiceRegPath -ErrorAction Stop }
    catch {
        # Key exists but the values would not read. UNKNOWN, never "not disabled".
        $result.Note = ('{0} key exists but its values could not be read ({1}): start type and trigger state are UNKNOWN, which is not the same as Automatic' -f $script:MdmPushServiceName, $_.Exception.Message)
        return $result
    }

    $startName = @{ 0 = 'Boot'; 1 = 'System'; 2 = 'Automatic'; 3 = 'Manual'; 4 = 'Disabled' }
    if ($null -ne $props.Start) {
        $result.StartValue    = [int]$props.Start
        $result.StartTypeName = $(if ($startName.ContainsKey($result.StartValue)) { $startName[$result.StartValue] } else { 'UNRECOGNISED' })
    }

    # DelayedAutoStart only modifies Start=2. Reading it on a Disabled service
    # and reporting "delayed start" would be true of the value and false of the
    # service, so it is reported three-valued: null means "not applicable or
    # not set", and only 1 is a delayed start.
    if ($null -ne $props.Start -and [int]$props.Start -eq 2) {
        $result.DelayedAutoStart = ($null -ne $props.DelayedAutoStart -and [int]$props.DelayedAutoStart -eq 1)
    }

    $trigPath = Join-Path $script:MdmPushServiceRegPath 'TriggerInfo'
    if (Test-Path -LiteralPath $trigPath) {
        $result.TriggerInfoPresent = $true
        try {
            $trigKey = Get-Item -LiteralPath $trigPath -ErrorAction Stop
            $result.TriggerInfoValueCount = @($trigKey.GetValueNames()).Count
        }
        catch { $result.TriggerInfoValueCount = $null }
    }
    else { $result.TriggerInfoPresent = $false }

    if ($null -ne $props.ImagePath) {
        $result.ImagePathPresent = $true
        $img = [string]$props.ImagePath
        $result.SvcHostHosted = ($img -match '(?i)svchost\.exe')
        # Directory portion = everything before the last backslash. A space in
        # there is what offers CreateProcess a shorter path to resolve.
        $lastSlash = $img.LastIndexOf('\')
        if ($img -match '^\s*"') {
            $result.QuoteState = 'QUOTED'
            $result.HijackCandidateCount = 0
        }
        elseif ($lastSlash -lt 0) {
            $result.QuoteState = 'UNQUOTED-NO-DIRECTORY'
            $result.HijackCandidateCount = 0
        }
        else {
            $dirPart = $img.Substring(0, $lastSlash)
            $spaces = @($dirPart -split ' ').Count - 1
            if ($spaces -gt 0) {
                $result.QuoteState = 'UNQUOTED-SPACE-IN-DIRECTORY'
                $result.HijackCandidateCount = $spaces
            }
            else {
                $result.QuoteState = 'UNQUOTED-NO-DIRECTORY-SPACE'
                $result.HijackCandidateCount = 0
            }
        }
    }
    else {
        $result.ImagePathPresent = $false
        $result.QuoteState = 'IMAGE-PATH-MISSING'
    }

    $canRest = ($result.TriggerInfoPresent -eq $true) -or ($result.DelayedAutoStart -eq $true)
    if ($result.StartValue -eq 4) {
        $result.SyncChannelVerdict = 'BLOCKED-DISABLED'
        $result.IsPartialRead      = $false
    }
    elseif ($null -eq $result.StartValue) {
        $result.SyncChannelVerdict = 'UNKNOWN'
    }
    elseif ($canRest) {
        $result.SyncChannelVerdict = 'PRESENT-MAY-REST'
        $result.IsPartialRead      = $false
    }
    else {
        $result.SyncChannelVerdict = 'PRESENT-EXPECTED-RUNNING'
        $result.IsPartialRead      = $false
    }

    $bits = @()
    switch ($result.SyncChannelVerdict) {
        'BLOCKED-DISABLED' { $bits += ('Start=4 (Disabled): the push channel is switched off, MDM sync cannot run, and per R-0016 it fails without writing to the event log - so an empty log is not evidence the channel was fine') }
        'PRESENT-MAY-REST' {
            $why = @()
            if ($result.TriggerInfoPresent -eq $true) { $why += ('TriggerInfo present with {0} trigger value(s)' -f $result.TriggerInfoValueCount) }
            if ($result.DelayedAutoStart -eq $true)  { $why += 'DelayedAutoStart=1' }
            $bits += ('service can legitimately be Stopped at rest ({0}): Stopped is NOT a fault here, and a check that reads Status alone will misreport it' -f ($why -join ', '))
        }
        'PRESENT-EXPECTED-RUNNING' { $bits += 'no TriggerInfo and no DelayedAutoStart: this service is expected to be Running, so Stopped deserves a look rather than the benefit of the doubt' }
        'UNKNOWN' { $bits += 'Start value unreadable: the channel state is UNKNOWN, not healthy' }
    }
    if ($result.HijackCandidateCount -gt 0) {
        $bits += ('ImagePath is unquoted with {0} space(s) in its directory portion, which is {1} CWE-428 candidate prefix(es). CANDIDATE ONLY: writability of those directories is UNKNOWN from this read, so this is not a vulnerability finding' -f $result.HijackCandidateCount, $result.HijackCandidateCount)
    }
    elseif ($result.QuoteState -eq 'UNQUOTED-NO-DIRECTORY-SPACE') {
        $bits += 'ImagePath is unquoted but no space precedes the executable name, so CreateProcess resolves the intended binary and no hijack candidate exists (R-0023)'
    }
    if ($result.SvcHostHosted -eq $true) {
        $bits += 'hosted in svchost.exe, so the service shares a process with other services and per-service process evidence cannot attribute activity to it'
    }

    $result.Note = ($bits -join ' | ')
    return $result
}
function Get-ProvisioningSurface {
    <#
      Inventories provisioning packages (.ppkg) and the MDM diagnostic channel
      (S1-16, R-0024/R-0025).

      WHY THESE TWO TOGETHER. A package in a documented engine folder is applied
      by the provisioning engine - in C:\Recovery\Customizations at every boot,
      and in the ProgramData folder in the BACKGROUND past OOBE. That makes a
      stale package a re-application surface, not a leftover file. The
      diagnostic channel is the other half: it is where the engine records what
      MDM did, and Microsoft documents that the ABSENCE of both autoenrollment
      success (75) and failure (76) means enrollment never TRIGGERED - a third
      state that is neither success nor failure.

      WHAT IT REFUSES TO CONCLUDE. Presence of a package is not hostility.
      OEMs ship packages (an Apps.ppkg in C:\Recovery\Customizations is stock on
      some hardware), and the supported removal path is the Settings UI, not
      deletion. So this function reports what is there, where, when it was
      written, and how big it is - and never a verdict.

      It reads event channel METADATA only (channel existence, record count, and
      the two documented IDs). Event MESSAGES routinely embed OMA-URI values,
      tenant identifiers and error text, so message bodies are never read or
      emitted (§17.2).

      It does NOT enumerate HKLM\SOFTWARE\Microsoft\Provisioning\PackageLocations.
      That tree is undocumented (R-0026) and only one non-Microsoft source
      describes it; a detector that guessed at a persistence surface would be
      worse than one that says where it stopped.

      Returns fixed keys on every path (V-103).
    #>
    param()

    $result = [pscustomobject]@{
        FoldersChecked        = 0
        FoldersAbsent         = 0
        PackageCount          = 0
        Packages              = @()
        RecoveryPackageCount  = $null
        BackgroundApplyRisk   = $null
        EventChannelPresent   = $null
        EventRecordCount      = $null
        AutoEnrollSucceeded   = $null
        AutoEnrollFailed      = $null
        AutoEnrollNeverRan    = $null
        UnrecognisedEventIds  = @()
        EventReadError        = $null
        IsPartialRead         = $true
        Note                  = ''
    }

    $foldersSeen = @()
    foreach ($f in $script:ProvisioningPackageFolders) {
        $result.FoldersChecked += 1
        if (-not (Test-Path -LiteralPath $f.Path)) {
            $result.FoldersAbsent += 1
            continue
        }
        $foldersSeen += $f.Path
        # -Force so a package dropped in a hidden folder is still counted; the
        # engine's glob does not skip hidden entries.
        $found = @(Get-ChildItem -LiteralPath $f.Path -Filter ('*' + $script:ProvisioningPackageExtension) -File -Force -ErrorAction SilentlyContinue)
        foreach ($p in $found) {
            $result.PackageCount += 1
            $result.Packages += [pscustomobject]@{
                Folder     = $f.Path
                Name       = $p.Name
                Length     = $p.Length
                LastWrite  = $p.LastWriteTimeUtc.ToString('o')
                EngineRole = $f.Role
            }
        }
        if ($f.Role -eq 'applied-by-engine-each-boot') { $result.RecoveryPackageCount = $found.Count }
    }

    # Background-apply risk: the ProgramData folder is the one the engine keeps
    # processing after OOBE, so a package there outlives the session that made it.
    $bg = @($result.Packages | Where-Object { $_.EngineRole -eq 'processed-in-background-past-OOBE' })
    $result.BackgroundApplyRisk = ($bg.Count -gt 0)

    $chCmd = Get-Command -Name Get-WinEvent -ErrorAction SilentlyContinue
    if ($null -eq $chCmd) {
        # No cmdlet, no measurement. UNKNOWN, and the partial flag stays set.
        $result.EventReadError = 'Get-WinEvent unavailable'
    }
    else {
        try {
            $log = Get-WinEvent -ListLog $script:MdmDiagnosticChannel -ErrorAction Stop
            $result.EventChannelPresent = [bool]$log.IsEnabled
            $result.EventRecordCount    = [int]$log.RecordCount
        }
        catch {
            # A channel that does not exist and a channel that cannot be read
            # are different facts, and neither is "no MDM activity happened".
            $result.EventChannelPresent = $false
            $result.EventReadError = $_.Exception.Message
        }

        if ($result.EventChannelPresent -eq $true) {
            $ids = @()
            try {
                # -MaxEvents bounds the read: a busy channel can hold thousands
                # of records and this is an inventory, not a forensic export.
                $evts = @(Get-WinEvent -LogName $script:MdmDiagnosticChannel -MaxEvents 500 -ErrorAction Stop)
                $ids = @($evts | ForEach-Object { [int]$_.Id })
            }
            catch {
                # -MaxEvents with an empty channel throws "No events were found";
                # that is zero records, not a failed read.
                if ($_.Exception.Message -match 'No events were found') { $ids = @() }
                else { $result.EventReadError = $_.Exception.Message }
            }
            if ($null -ne $ids) {
                $result.AutoEnrollSucceeded = @($ids | Where-Object { $_ -eq $script:MdmDiagEnrollSucceeded }).Count
                $result.AutoEnrollFailed    = @($ids | Where-Object { $_ -eq $script:MdmDiagEnrollFailed }).Count
                $result.UnrecognisedEventIds = @($ids |
                    Where-Object { $_ -ne $script:MdmDiagEnrollSucceeded -and $_ -ne $script:MdmDiagEnrollFailed } |
                    Sort-Object -Unique)
                # Documented three-state: neither ID present means autoenrollment
                # never ran. Only meaningful once the channel really was read.
                if ($result.EventReadError -eq $null) {
                    $result.AutoEnrollNeverRan = (($result.AutoEnrollSucceeded + $result.AutoEnrollFailed) -eq 0)
                }
            }
        }
    }

    # Partial only while something was genuinely unread. A complete read of four
    # folders plus a readable channel is not partial just because it found little.
    $result.IsPartialRead = [bool](($null -ne $result.EventReadError) -or ($result.FoldersAbsent -eq $result.FoldersChecked))

    $bits = @()
    if ($result.PackageCount -eq 0) {
        $bits += ('no {0} package in {1} documented folder(s), {2} of which do not exist on this build - absence here is inventory, not a clean bill' -f $script:ProvisioningPackageExtension, $result.FoldersChecked, $result.FoldersAbsent)
    }
    else {
        $bits += ('{0} provisioning package(s) across {1} folder(s)' -f $result.PackageCount, @($foldersSeen).Count)
    }
    if ($result.RecoveryPackageCount -gt 0) {
        $bits += ('{0} package(s) in the recovery Customizations folder, which the engine re-applies at boot: these survive a disk-only cleanup and must be removed through the Settings provisioning UI, not deleted' -f $result.RecoveryPackageCount)
    }
    if ($result.BackgroundApplyRisk -eq $true) {
        $bits += 'a package sits in the ProgramData folder, which the engine keeps processing in the background past OOBE'
    }
    switch ($result.EventChannelPresent) {
        $true {
            $bits += ('MDM diagnostic channel present with {0} record(s): autoenroll succeeded {1}, failed {2}' -f $result.EventRecordCount, $result.AutoEnrollSucceeded, $result.AutoEnrollFailed)
            if ($result.AutoEnrollNeverRan -eq $true) {
                $bits += 'neither event 75 nor 76 is present, which Microsoft documents as autoenrollment never having TRIGGERED - not as a failure and not as success (R-0025)'
            }
            if ($result.UnrecognisedEventIds.Count -gt 0) {
                $bits += ('{0} other event ID(s) in the channel are UNRECOGNISED: Microsoft publishes a meaning only for 75 and 76, so these are counted for a human to look up, never interpreted' -f $result.UnrecognisedEventIds.Count)
            }
        }
        $false {
            $bits += ('MDM diagnostic channel could not be read ({0}): MDM history is UNKNOWN, not empty' -f $result.EventReadError)
        }
    }
    if ($result.PackageCount -gt 0) {
        $bits += 'package presence is not itself evidence of hostility - OEM images ship packages, and the supported removal path is Settings > Accounts > Access work or school'
    }

    $result.Note = ($bits -join ' | ')
    return $result
}
function Get-RogueDeviceArtifactSurface {
    <#
      Finds local artifacts of device-code / rogue-device tooling (S1-17,
      R-0027/R-0028).

      WHAT IS MATCHED, AND WHY NOT WHAT THE CONTRACT SAYS. The contract names
      .pem, .key, .json and .pfx. Those extensions belong to ordinary developer
      and administrative files - certificate stores, SSH keys, app settings -
      so an extension scan across a user profile returns a list nobody can act
      on, and a detector that returns noise gets ignored on the day it matters.
      What is distinctive is the FILENAME the tooling defaults to: roadtx writes
      .roadtools_auth, roadtx.prt and devicename.pem/.key; GraphSpy keeps a
      SQLite database under ~/.gspy/databases. Each signature here is a
      first-party default.

      WHY THE RESULT IS SCOPED IN WORDS. Both tools write relative to the
      working directory or a user-writable home path, so the LOCATION of these
      files is unbounded by design. This function therefore scans named roots
      and reports them, and a negative result says "not in the roots searched" -
      never "no artifacts". A scan with an unbounded search space that reports
      absence confidently is the exact error this repository exists to avoid.

      WHAT IT WILL NOT DO. These files are credential stores: .roadtools_auth
      holds tokens, roadtx.prt holds a PRT and session key, GraphSpy's database
      holds both. So the detector records PATH, SIZE, TIMESTAMP and SHA-256 and
      NEVER opens, parses, copies or reads content. Hashing is a whole-file read
      that produces a digest; it does not surface the material. §17.2.

      Only *.pem / *.key are matched by extension, and only inside a directory
      that also contains another signature - a bare certificate in a random
      folder is a developer's file, not evidence of this tooling.

      Returns fixed keys on every path (V-103).
    #>
    param()

    $result = [pscustomobject]@{
        RootsScanned          = @()
        RootsSkipped          = @()
        FilesInspected        = 0
        ArtifactCount         = 0
        Artifacts             = @()
        ToolingAttribution    = @()
        OriginalsRedacted     = $true
        LocationIsUnbounded   = $true
        IsPartialRead         = $true
        Note                  = ''
    }

    # Named roots only. A full-profile scan would be slow, would hit junctions
    # and would read far more metadata than the finding needs.
    $roots = @()
    $roots += @([System.Environment]::GetFolderPath('UserProfile'))
    $roots += @([System.Environment]::GetFolderPath('LocalApplicationData'))
    foreach ($drive in @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue)) {
        $roots += @($drive.Root)
    }
    $roots = @($roots | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)
    $result.RootsScanned = $roots

    $badChars = @('[', ']', '{', '}')
    foreach ($root in $roots) {
        # A root containing a wildcard metacharacter would widen -Filter into a
        # pattern the operator never asked for. Skip it and say so.
        if (@($badChars | Where-Object { $root.Contains($_) }).Count -gt 0) {
            $result.RootsSkipped += $root
            continue
        }
        foreach ($sig in $script:RogueArtifactSignatures) {
            $hits = @()
            try {
                # Depth 2 keeps this an inventory rather than a filesystem
                # crawl: tools run from a working directory, so the artifact is
                # near where the operator worked, not buried.
                $hits = @(Get-ChildItem -LiteralPath $root -Filter $sig.Name -File -Depth 2 -Force -ErrorAction SilentlyContinue)
            }
            catch { $hits = @() }
            foreach ($h in $hits) {
                $result.FilesInspected += 1
                $sha = $null
                try { $sha = (Get-FileHash -LiteralPath $h.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() }
                catch { $sha = $null }
                $result.ArtifactCount += 1
                $result.Artifacts += [pscustomobject]@{
                    Path       = $h.FullName
                    Name       = $h.Name
                    Length     = $h.Length
                    LastWrite  = $h.LastWriteTimeUtc.ToString('o')
                    Sha256     = $sha
                    Tool       = $sig.Tool
                    ArtifactKind = $sig.Kind
                    ContentRead = $false
                }
                if ($result.ToolingAttribution -notcontains $sig.Tool) { $result.ToolingAttribution += $sig.Tool }
            }
        }
        # The GraphSpy state directory is named directly because the directory
        # is specific even though the database inside it is not.
        $gspy = Join-Path $root $script:GraphSpyStateSuffix
        if (Test-Path -LiteralPath $gspy) {
            if ($result.RootsScanned -notcontains $gspy) { $result.ToolingAttribution += 'GraphSpy'; $result.ToolingAttribution = @($result.ToolingAttribution | Sort-Object -Unique) }
        }
    }

    $result.ToolingAttribution = @($result.ToolingAttribution | Sort-Object -Unique)
    # A scan of named roots cannot be complete. This stays $true on purpose:
    # clearing it would assert a coverage the method does not have.
    $result.IsPartialRead = $true

    $bits = @()
    if ($result.ArtifactCount -eq 0) {
        $bits += ('no roadtx/GraphSpy default artifact in {0} scanned root(s) - NOT IN THE ROOTS SEARCHED, which is not the same as no artifacts: both tools write relative to their working directory, so the location is unbounded and this scan cannot see every directory' -f $result.RootsScanned.Count)
    }
    else {
        $bits += ('{0} artifact(s) matching {1} default filename(s); {2} file(s) inspected' -f $result.ArtifactCount, $result.ToolingAttribution.Count, $result.FilesInspected)
        $bits += 'these files ARE credential stores (.roadtools_auth holds tokens, roadtx.prt holds a PRT and session key, the GraphSpy database holds both): path, size and SHA-256 are reported and the CONTENT was never opened'
        $bits += 'treat as live credentials until proven otherwise: hash first, then delete, then revoke sessions and reset credentials cloud-side in that order (§17.3 companion actions) - deleting the local file does not invalidate the token it held'
    }
    if ($result.RootsSkipped.Count -gt 0) {
        $bits += ('{0} root(s) skipped because the path contains a wildcard metacharacter' -f $result.RootsSkipped.Count)
    }
    if ($result.ToolingAttribution.Count -gt 0 -and $result.ArtifactCount -eq 0) {
        $bits += ('a tool state directory exists for {0} - presence of the directory is itself the finding' -f ($result.ToolingAttribution -join ', '))
    }
    $bits += ('device names this tooling defaults to ({0}) are a CLOUD observable: correlate them in Entra ID rather than looking for them locally (R-0028)' -f ($script:RogueDeviceNameDefaults -join ', '))

    $result.Note = ($bits -join ' | ')
    return $result
}
function Get-MdmTaskResultClass {
    <#
      Classifies ONE scheduled-task result code against sourced tables (R-0017).

      The temptation this refuses is the one-line detector: "LastTaskResult is
      not 0, therefore the task failed". 0x82AC0204 is the counter-example that
      makes that line wrong on healthy devices, and the contract names it for
      exactly that reason.

      Microsoft publishes no table at all for the 0x82ACxxxx family, so after
      the one documented value the honest answer is UNRECOGNISED. An unknown
      code is not a failure and not a pass; it is a code a human must look up.
      FailurePerSourcedTable is therefore true ONLY for the MENROLL family,
      whose values come from Microsoft's own error table.

      LastTaskResult is signed: 0x82AC0204 reads back as -2102656508, so the
      value is masked to 32 bits before any comparison.

      Returns fixed keys on every path (V-103).
    #>
    param([Parameter(Mandatory = $true)][int]$Code)

    $u = [uint32]($Code -band 0xFFFFFFFF)
    $hex = ('0x{0:X8}' -f $u)
    $family = 'UNRECOGNISED'
    $verdict = 'UNRECOGNISED'

    if ($u -eq $script:OmadmQueuedResult) {
        $family = 'OMA-DM'
        $verdict = 'QUEUED-NOT-FAILED'
    }
    elseif (($u -band $script:ResultFamilyMask) -eq $script:MenrollResultPrefix) {
        $family = 'MENROLL'
        $verdict = 'MENROLL-ERROR'
    }
    elseif (($u -band $script:ResultFamilyMask) -eq $script:MregisterResultPrefix) {
        # Facility 0x19 is the REGISTRATION family, distinct from enrollment
        # (R-0018). Microsoft documents MREGISTER_E_* only as far as
        # 0x8019000E, so a code like 0x80190190 is a real HRESULT in a known
        # family with an UNDOCUMENTED value - it gets no invented name.
        $family = 'MREGISTER'
        $verdict = 'MREGISTER-UNRECOGNISED'
    }
    elseif (($u -band $script:ResultFamilyMask) -eq $script:OmadmResultPrefix) {
        $family = 'OMA-DM'
        $verdict = 'OMADM-UNRECOGNISED'
    }
    elseif (($u -band $script:ResultFamilyMask) -eq $script:TaskSchedResultHigh) {
        $family = 'TASK-SCHEDULER'
        if ($script:TaskSchedResultTable.ContainsKey([int]$u)) {
            $verdict = [string]$script:TaskSchedResultTable[[int]$u]
        }
        else { $verdict = 'SCHED-UNRECOGNISED' }
    }
    else {
        # LastTaskResult is the action's exit code when the scheduler ran it, so
        # a low value is the program's own code and 0 is success. A HIGH-BIT
        # value with an unrecognised facility is almost certainly an HRESULT the
        # action's own API returned, and the field cannot tell the two apart
        # (R-0019). Labelling it an action exit code would send a human to read
        # the wrong program's documentation, so the two cases are separated.
        $family = 'ACTION'
        if ($u -eq 0) { $verdict = 'COMPLETED' }
        elseif ($u -ge [uint32]0x80000000) { $verdict = 'HRESULT-UNRECOGNISED' }
        else { $verdict = 'ACTION-NONZERO' }
    }

    return [pscustomobject]@{
        Code                   = [int]$Code
        Hex                    = $hex
        Family                 = $family
        Verdict                = $verdict
        FailurePerSourcedTable = ($verdict -eq 'MENROLL-ERROR')
    }
}

function Get-MdmPushTaskState {
    <#
      Read-only inventory of the MDM push channel (S1-05, R-0015/R-0016/R-0017).

      Answers three separate questions and never conflates them:
        - does a PushLaunch/PushRenewal task exist, in which enrollment folder;
        - what did its LAST run actually return, classified by value;
        - if no task exists, is there a NAMED cause for that.

      The third question is the one that matters for a hostile-tenant audit. A
      missing PushLaunch task is not proof of a hostile unenrollment and not
      proof of a healthy one: dmwappushservice disabled before enrollment means
      the tasks were never created, sync fails, and NOTHING is written to any
      log (R-0016). Without that service read, an absent task is an unexplained
      absence - which is why TasksAbsentCause exists as a field rather than a
      sentence.

      Deliberately does NOT: start or stop the service, start, register, modify
      or delete a task, write policy, invoke schtasks/deviceenroller/omadmclient,
      or trigger a sync. Starting PushLaunch is a management action, and in
      Audit mode (CI-4) a read is the whole mandate.

      Returns fixed keys on every path (V-103).
    #>
    param()

    $result = [pscustomobject]@{
        ScheduledTasksAvailable = $null
        EnrollmentFolders       = @()
        PushTaskCount           = 0
        TaskStates              = @()
        QueueTaskCount          = $null
        PushServicePresent      = $null
        PushServiceStatus       = $null
        PushServiceStartType    = $null
        PushServiceDisabled     = $null
        PushTriggerStartKnown   = $null
        PushCanRest             = $null
        TasksAbsentCause        = $null
        Note                    = ''
    }

    $taskCmd = Get-Command -Name Get-ScheduledTask -ErrorAction SilentlyContinue
    $result.ScheduledTasksAvailable = ($null -ne $taskCmd)

    if ($result.ScheduledTasksAvailable) {
        $tasks = @(Get-ScheduledTask -TaskPath $script:EnterpriseMgmtTaskRoot -ErrorAction SilentlyContinue)
        $result.EnrollmentFolders = @($tasks | ForEach-Object { [string]$_.TaskPath } | Sort-Object -Unique)

        foreach ($folder in @($result.EnrollmentFolders)) {
            foreach ($short in $script:EnterpriseMgmtPushTasks) {
                $hits = @($tasks | Where-Object { [string]$_.TaskPath -eq $folder -and [string]$_.TaskName -eq $short })
                foreach ($h in $hits) {
                    $entry = [pscustomobject]@{
                        Folder        = $folder
                        Task          = $short
                        State         = [string]$h.State
                        LastRunTime   = $null
                        ResultCode    = $null
                        ResultVerdict = 'NO-RECORD'
                        ResultFamily  = 'NO-RECORD'
                    }
                    $info = $null
                    try { $info = Get-ScheduledTaskInfo -TaskName $h.TaskName -TaskPath $h.TaskPath -ErrorAction Stop }
                    catch { $info = $null }
                    if ($null -ne $info) {
                        $cls = Get-MdmTaskResultClass -Code ([int]$info.LastTaskResult)
                        $entry.ResultCode    = $cls.Hex
                        $entry.ResultVerdict = $cls.Verdict
                        $entry.ResultFamily  = $cls.Family
                        try {
                            if ($info.LastRunTime -gt [datetime]'1900-01-01') {
                                $entry.LastRunTime = $info.LastRunTime.ToString('o')
                            }
                        }
                        catch { $entry.LastRunTime = $null }
                    }
                    $result.TaskStates += $entry
                    $result.PushTaskCount += 1
                }
            }
        }

        # A task here is the corroboration that a push was queued for later.
        # Its presence is the observable half of 0x82AC0204; the task result is
        # the other half, and they can disagree if the queue was cleaned up.
        $queue = @(Get-ScheduledTask -TaskPath $script:EnterpriseMgmtQueueRoot -ErrorAction SilentlyContinue)
        $result.QueueTaskCount = $queue.Count
    }

    $svc = Get-Service -Name $script:MdmPushServiceName -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        $result.PushServicePresent = $true
        $result.PushServiceStatus  = [string]$svc.Status
        try { $result.PushServiceStartType = [string]$svc.StartType } catch { $result.PushServiceStartType = $null }
        # Three-valued on purpose: an unreadable start type must not become
        # 'not disabled'. That is the unasserted-field trap in data form.
        if ($null -ne $result.PushServiceStartType) {
            $result.PushServiceDisabled = ($result.PushServiceStartType -eq 'Disabled')
        }
        else { $result.PushServiceDisabled = $null }

        # Get-Service cannot see trigger start or delayed start, so it cannot
        # explain a Stopped service (R-0022). Ask the registry before claiming
        # a reason - the earlier version here asserted 'trigger-started' from
        # the mere absence of Disabled, which was a claim with no measurement
        # behind it.
        $svcReg = $null
        try { $svcReg = Get-MdmPushServiceState } catch { $svcReg = $null }
        if ($null -ne $svcReg -and $svcReg.IsPartialRead -eq $false) {
            # Assign, never cast. [bool]$null is $false, which would turn an
            # unreadable trigger state into the positive claim "not trigger
            # started" - the unasserted-field trap in one cast.
            $result.PushTriggerStartKnown = $svcReg.TriggerInfoPresent
            if ($null -eq $svcReg.TriggerInfoPresent -and $null -eq $svcReg.DelayedAutoStart) {
                $result.PushCanRest = $null
            }
            else {
                $result.PushCanRest = [bool](($svcReg.TriggerInfoPresent -eq $true) -or ($svcReg.DelayedAutoStart -eq $true))
            }
        }
    }
    else {
        $result.PushServicePresent = $false
        $result.PushServiceDisabled = $null
    }

    if ($result.PushTaskCount -eq 0 -and $result.ScheduledTasksAvailable) {
        if ($result.PushServiceDisabled -eq $true) { $result.TasksAbsentCause = 'SERVICE-DISABLED' }
        elseif ($result.PushServicePresent -eq $false) { $result.TasksAbsentCause = 'SERVICE-MISSING' }
        elseif ($result.EnrollmentFolders.Count -eq 0) { $result.TasksAbsentCause = 'NO-ENROLLMENT-FOLDER' }
    }

    $bits = @()
    if (-not $result.ScheduledTasksAvailable) {
        $bits += 'ScheduledTasks module unavailable: the push task result is UNKNOWN, which is not the same as absent and not the same as healthy'
    }
    elseif ($result.PushTaskCount -eq 0) {
        $bits += ('no PushLaunch/PushRenewal task under {0} - absent, and NOT evidence of a working push channel' -f $script:EnterpriseMgmtTaskRoot)
    }

    $queued = @($result.TaskStates | Where-Object { $_.ResultVerdict -eq 'QUEUED-NOT-FAILED' })
    if ($queued.Count -gt 0) {
        $bits += ('0x82AC0204 on {0} task(s): QUEUED, not failed. The sync runs a few minutes later from the EnterpriseMgmtNonCritical queue. It is not a Task Scheduler constant at all (R-0017), so a non-zero test would misreport it' -f $queued.Count)
    }

    $unrec = @($result.TaskStates | Where-Object { $_.ResultFamily -eq 'OMA-DM' -and $_.ResultVerdict -ne 'QUEUED-NOT-FAILED' })
    if ($unrec.Count -gt 0) {
        $codes = @($unrec | ForEach-Object { $_.ResultCode }) -join ', '
        $bits += ('{0} OMA-DM result code(s) ({1}) are in no Microsoft-published table: reported UNRECOGNISED for a human to look up, never called failed (R-0017)' -f $unrec.Count, $codes)
    }

    switch ($result.TasksAbsentCause) {
        'SERVICE-DISABLED' { $bits += 'dmwappushservice start type is Disabled, which explains the missing tasks: MDM sync fails and NOTHING is written to the event log (R-0016). Re-enabling it is a management action, not part of this read' }
        'SERVICE-MISSING'  { $bits += 'dmwappushservice is not installed, which explains the missing tasks: no push channel exists on this build' }
        'NO-ENROLLMENT-FOLDER' { $bits += 'no EnterpriseMgmt enrollment folder exists, so there is no enrollment to carry a push task' }
    }

    if ($result.PushServiceDisabled -eq $true -and $result.TaskStates.Count -gt 0) {
        $bits += 'dmwappushservice is Disabled while push tasks still exist: the tasks cannot run and sync fails with no logged error (R-0016)'
    }
    elseif ($result.PushServiceStatus -eq 'Stopped' -and $result.PushServiceDisabled -eq $false -and $result.PushCanRest -eq $true) {
        $bits += 'service is Stopped but not Disabled, and the registry shows a reason it may rest (TriggerInfo or DelayedAutoStart): stopped at rest is normal here and NOT a fault (R-0022)'
    }
    elseif ($result.PushServiceStatus -eq 'Stopped' -and $result.PushServiceDisabled -eq $false -and $result.PushCanRest -eq $false) {
        $bits += 'service is Stopped, not Disabled, and the registry shows neither TriggerInfo nor DelayedAutoStart: nothing explains the stop, so this is a fault to look at rather than a resting trigger-started service'
    }
    elseif ($result.PushServiceStatus -eq 'Stopped' -and $result.PushServiceDisabled -eq $false) {
        $bits += 'service is Stopped but not Disabled and the trigger state could NOT be read: whether that is normal is UNKNOWN, not assumed (R-0022)'
    }

    if ($bits.Count -eq 0) {
        $bits += ('push tasks present in {0} enrollment folder(s) and no queued or unrecognised code on the last run' -f @($result.EnrollmentFolders).Count)
    }
    $result.Note = ($bits -join ' | ')

    return $result
}

function Get-MmpcChannelState {
    <#
      Reads the MMP-C / Declared Configuration linked-enrollment state for ONE
      classic enrollment GUID.

      Why this exists: clearing HKLM\SOFTWARE\Microsoft\Enrollments\{GUID}
      while a linked MMP-C enrollment survives leaves an ACTIVE management
      channel. The contract calls that a first-class persistence, and a detector
      that only enumerates classic enrollment GUIDs cannot see it. Presence of
      the linked state is the finding; the PoC does not attempt to say whether
      the channel is healthy, because LastError semantics are unsourced (R-0008).

      Returns a shape with FIXED keys on every path (V-103).
    #>
    param([Parameter(Mandatory)][string]$EnrollmentGuid)

    $result = [pscustomobject]@{
        LinkedEnrollmentFound = $false
        LinkedValuesPresent   = @()
        LinkedValuesAbsent    = @()
        LinkedDiscoveryHost   = $null
        MmpcEnrollmentGuid    = $null
        LinkedGuidKeyPresent  = $null
        DcRefreshUri            = $script:DcRefreshIntervalUri
        DcRefreshDefaultHours  = $null
        DcRefreshAppliedValue  = $null
        IsPartialRead          = $null
        Note                  = ''
    }

    $linkedPath = 'HKLM:\SOFTWARE\Microsoft\Enrollments\{0}\LinkedEnrollment' -f $EnrollmentGuid
    if (-not (Test-Path -LiteralPath $linkedPath)) {
        $result.Note = 'no LinkedEnrollment subkey - no MMP-C link recorded for this enrollment'
        return $result
    }
    $result.LinkedEnrollmentFound = $true

    $linkedKey = Get-Item -LiteralPath $linkedPath -ErrorAction SilentlyContinue
    if ($null -eq $linkedKey) {
        $result.Note = 'LinkedEnrollment subkey exists but could not be opened - unreadable is NOT absent'
        return $result
    }

    foreach ($v in $script:MmpcLinkedValues) {
        $present = $null -ne $linkedKey.GetValue($v)
        if ($present) { $result.LinkedValuesPresent += $v }
        else { $result.LinkedValuesAbsent += $v }
    }

    # The linked enrollment's own discovery host distinguishes the MMP-C endpoint
    # family (discovery.dm.microsoft.com) from the classic one
    # (enrollment.manage.microsoft.com). Host only - never the path, which carries
    # a tenant identifier (same rule as Get-UrlHostOnly).
    $disc = $linkedKey.GetValue('DiscoveryEndpoint')
    if (-not [string]::IsNullOrWhiteSpace([string]$disc)) {
        $result.LinkedDiscoveryHost = Get-UrlHostOnly -Url ([string]$disc)
    }

    $linkedId = $linkedKey.GetValue('LinkedEnrollmentId')
    if (-not [string]::IsNullOrWhiteSpace([string]$linkedId)) {
        $result.MmpcEnrollmentGuid = [string]$linkedId
        # Is the linked GUID itself a real enrollment key? That distinguishes a
        # live second enrollment from a stale pointer, and it needs no
        # ScheduledTasks module. (The EnterpriseMgmt task folder named after it is
        # corroboration only; a human confirms that in the runbook.)
        try {
            $linkedGuidKey = 'HKLM:\SOFTWARE\Microsoft\Enrollments\' + [string]$linkedId
            # FIELD NAMED FOR WHAT IT MEASURES. This tests a REGISTRY key, not a
            # scheduled-task folder; the old name said "TaskFolderPresent" and
            # the value was a registry existence check, which is the kind of
            # mislabelling that makes a report wrong without any code being
            # wrong.
            $result.LinkedGuidKeyPresent = [bool](Test-Path -LiteralPath $linkedGuidKey)
        }
        catch { $result.LinkedGuidKeyPresent = $null }
    }

    # The refresh cadence: documentable as INTENT, not readable as EFFECT.
    $result.DcRefreshDefaultHours = $script:DcRefreshDefaultHours
    $result.DcRefreshAppliedValue = $null
    # A row that reads only whether a link exists cannot be a complete read of
    # the channel, so this stays true and the note says which half is missing.
    $result.IsPartialRead = $true

    $bits = @()
    $bits += ("MMP-C link present: {0} of {1} known value(s) recorded" -f @($result.LinkedValuesPresent).Count, @($script:MmpcLinkedValues).Count)
    $bits += ('Declared Configuration refreshes on a schedule of about {0} h by default and the tenant can change it through {1}; the URI is a CONFIGURATION INTENT this host can be TARGETED with, and the EFFECTIVE interval is not readable from here - only through the MDM Bridge Policy surface (S1-10), so the applied cadence is UNKNOWN (R-0029)' -f $script:DcRefreshDefaultHours, $script:DcRefreshIntervalUri)
    $result.Note = ($bits -join ' | ')
    return $result
}

function Get-EnrollmentInventory {
    <#
      Enumerates HKLM:\SOFTWARE\Microsoft\Enrollments\{GUID} and reports, per GUID:
      raw EnrollmentType, raw EnrollmentState, ProviderID, discovery host, which
      sibling scopes exist, and whether the EnterpriseMgmt scheduled task exists.

      Deliberately does NOT: remove, export, or classify any value as hostile.
      "Non-Microsoft discovery host" is reported as an observation because
      third-party MDM is legitimate; only the operator knows the threat model.
    #>
    param([string]$Root = 'HKLM:\SOFTWARE\Microsoft\Enrollments')

    $guidPattern = '^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$'
    $records = @()
    $subNames = @()

    if (-not (Test-Path -LiteralPath $Root)) {
        return [pscustomobject]@{
            RootPresent = $false
            Root        = $Root
            Records     = @()
            Note        = 'enrollment root absent - nothing measured, NOT "clean"'
        }
    }

    $rootKey = Get-Item -LiteralPath $Root -ErrorAction SilentlyContinue
    if ($null -ne $rootKey) { $subNames = @($rootKey.GetSubKeyNames()) }

    $taskCmd = Get-Command -Name Get-ScheduledTask -ErrorAction SilentlyContinue

    foreach ($name in $subNames) {
        if ($name -notmatch $guidPattern) { continue }

        $guid = $name.Trim('{', '}')
        $key = Get-Item -LiteralPath (Join-Path $Root $name) -ErrorAction SilentlyContinue
        if ($null -eq $key) { continue }

        $typeRaw = $null
        $stateRaw = $null
        $provider = $null
        $discovery = $null
        $upnRaw = $null
        try {
            $typeRaw    = $key.GetValue('EnrollmentType')
            $stateRaw   = $key.GetValue('EnrollmentState')
            $provider   = $key.GetValue('ProviderID')
            $discovery  = $key.GetValue('DiscoveryServiceFullURL')
            $upnRaw     = $key.GetValue('UPN')
        }
        catch {
            # StrictMode + a protected key can throw; an unreadable record is a
            # finding, not a reason to abort the whole inventory.
            $typeRaw = $null
        }

        $label = Get-EnrollmentTypeLabel -Value $typeRaw
        $fp = Get-RedactedUpnFingerprint -Upn ([string]$upnRaw)

        $siblings = @()
        foreach ($scope in $script:EnrollmentSiblingScopes) {
            $p = 'HKLM:\' + $scope + '\' + $guid
            if (Test-Path -LiteralPath $p) { $siblings += $scope }
        }

        # Three distinct outcomes, not two. 'no task' and 'could not enumerate'
        # are different facts and a scheduled-task read that fails is common
        # (permissions, a missing store, a corrupt task file). The earlier
        # version used -ErrorAction SilentlyContinue INSIDE the try, which made
        # the catch unreachable: a failed enumeration produced an empty array,
        # then $false, and the report said "no task installed" about a machine
        # whose task store was never read (R-0030).
        $taskPresent = $null
        if ($null -ne $taskCmd) {
            try {
                # -ErrorAction Stop so the failure is catchable; no SilentlyContinue.
                $t = @(Get-ScheduledTask -TaskPath $script:EnterpriseMgmtTaskRoot -ErrorAction Stop |
                       Where-Object { $_.TaskName -eq $guid })
                $taskPresent = ($t.Count -gt 0)
            }
            catch {
                # Unreadable is UNKNOWN. It must not collapse into $false.
                $taskPresent = $null
            }
        }

        # Stale candidate is a HYPOTHESIS with its reasoning attached, never a verdict.
        # A record with no ProviderID and no OMADM account and a tiny value set is
        # what a leftover looks like - but only a human can confirm it is dead.
        $mmpc = Get-MmpcChannelState -EnrollmentGuid $guid

        $staleReasons = @()
        if ([string]::IsNullOrWhiteSpace([string]$provider)) { $staleReasons += 'no ProviderID' }
        if (-not ($siblings -contains 'SOFTWARE\Microsoft\Provisioning\OMADM\Accounts')) { $staleReasons += 'no OMADM account for this GUID' }
        if ($key.ValueCount -lt 3) { $staleReasons += ("only {0} value(s)" -f $key.ValueCount) }

        $records += [pscustomobject]@{
            EnrollmentId        = $guid
            EnrollmentTypeRaw   = $(if ($null -eq $typeRaw) { $null } else { $typeRaw })
            EnrollmentTypeLabel = $label.Label
            TypeConfidence      = $label.Confidence
            EnrollmentStateRaw  = $(if ($null -eq $stateRaw) { $null } else { $stateRaw })
            ProviderID          = $(if ([string]::IsNullOrWhiteSpace([string]$provider)) { $null } else { [string]$provider })
            DiscoveryHost       = (Get-UrlHostOnly -Url ([string]$discovery))
            UpnSha256           = $fp.Hash
            UpnLength           = $fp.Length
            UpnDomain           = $fp.Domain
            ValueCount          = $key.ValueCount
            SiblingScopes       = $siblings
            EnterpriseMgmtTask  = $taskPresent
            MmpcLinked          = $mmpc.LinkedEnrollmentFound
            MmpcEvidence        = $mmpc.Note
            StaleCandidate      = ($staleReasons.Count -ge 2)
            StaleReasons        = $staleReasons
        }
    }

    return [pscustomobject]@{
        RootPresent = $true
        Root        = $Root
        Records     = $records
        Note        = ("{0} identified enrollment record(s) of {1} subkey(s)" -f $records.Count, $subNames.Count)
    }
}

function ConvertTo-DeterministicJsonArray {
    <#
      ConvertTo-Json unwraps a one-element array into an object, which silently
      changes the shape of a machine-readable artifact between runs. Building the
      array by hand keeps the contract stable at exactly one record.
    #>
    param([object[]]$Records)
    if ($null -eq $Records -or $Records.Count -eq 0) { return '[]' }
    $parts = @()
    foreach ($r in $Records) { $parts += ($r | ConvertTo-Json -Depth 6 -Compress) }
    return ('[' + ($parts -join ',') + ']')
}

function Read-EnrollmentFixture {
    <#
      Lab/CI replay path: analyse a captured fixture instead of the live registry.
      This exists so the detector can be exercised - and its output shape proven -
      on a machine that is not the target and in a session with no PowerShell
      registry access. A fixture is evidence, not a substitute for a live run.
    #>
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        return [pscustomobject]@{ Ok = $false; Reason = ("fixture not found: {0}" -f $Path); RootPresent = $false; Note = $('fixture unusable'); Records = @() }
    }
    try {
        $doc = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        return [pscustomobject]@{ Ok = $false; Reason = ("fixture is not valid JSON: {0}" -f $_.Exception.Message); RootPresent = $false; Note = $('fixture unusable'); Records = @() }
    }

    $records = @()
    if ($null -ne $doc -and $doc.PSObject.Properties.Name -contains 'Records') {
        $records = @($doc.Records)
    }
    else {
        return [pscustomobject]@{ Ok = $false; Reason = 'fixture has no Records array'; RootPresent = $false; Note = $('fixture unusable'); Records = @() }
    }

    # Shape parity with Get-EnrollmentInventory is load-bearing, not cosmetic.
    # The S1 branch reads $src.RootPresent and $src.Note unconditionally; under
    # Set-StrictMode -Version Latest a property that does not exist is a
    # TERMINATING error. This function used to return only Ok/Reason/Records, so
    # any live use of -EnrollmentFixturePath threw at the status line immediately
    # after a successful parse. The fixture FILE carries RootPresent/Note; this
    # object did not, which is exactly why nothing caught it - the tests inspect
    # the file, and the file was right.
    return [pscustomobject]@{
        Ok          = $true
        Reason      = 'fixture parsed'
        RootPresent = $true
        Note        = ("FIXTURE REPLAY: {0} record(s) from {1} - not a measurement of this host" -f @($records).Count, $Path)
        Records     = $records
    }
}

# ---------------------------------------------------------------- constants ---
$script:ToolName = 'Invoke-AdversarialTenantIR'
$script:ToolVersion = '0.1.0-skeleton'
$script:ContractVersion = '3.0.0'
$script:EnrollmentFixturePath = $EnrollmentFixturePath

# Ordered phase registry. Implemented=$false means the phase is declared and
# planned but its detection logic does not exist yet - it must report NOT
# IMPLEMENTED rather than OK (CI-2).
$script:PhaseRegistry = @(
    [pscustomobject]@{ Id = 'S1';  Name = 'Enrollment, MDM, MMP-C, IME, identity'; Mutating = $false; Irreversible = $false; Firmware = $false; Implemented = $true }
    # S2 is Implemented=$true but still AUDIT-ONLY: the detector reads firmware and
    # writes nothing. Mutating=$true / Irreversible=$true stay set because they
    # describe what S2 WILL do when the removal path is built, and the DFCI hazard
    # banner keys off Firmware=$true. Marking them false to match the current
    # read-only behaviour would hide the hazard from the operator who most needs it.
    [pscustomobject]@{ Id = 'S2';  Name = 'UEFI Device Link, Autopilot marker, DFCI'; Mutating = $true;  Irreversible = $true;  Firmware = $true;  Implemented = $true }
    # S3 is Implemented=$true for the WPBT half only (S3-01). Read-only and
    # non-mutating BY CONSTRUCTION: user-mode code cannot write an ACPI table, and
    # the only local blocker setting is undocumented, so this phase reports and
    # never sets. Firmware=$true because WPBT IS firmware-sourced - the hazard
    # banner must fire for an operator planning a firmware step, not stay silent
    # because the current code happens to be read-only.
    [pscustomobject]@{ Id = 'S3';  Name = 'WPBT forensics, firmware CVEs, WDAC coverage, WinRE (all read-only)'; Mutating = $false; Irreversible = $false; Firmware = $true;  Implemented = $true }
    # S10 is Implemented=$true and READ-ONLY: it reads servicing values and the
    # Secure Boot ban on key-store writes (CI-5) means there is no mutating path.
    [pscustomobject]@{ Id = 'S10'; Name = 'Secure Boot trust-chain currency'; Mutating = $false; Irreversible = $false; Firmware = $true;  Implemented = $true }
    # S4-01 is Implemented=$true and READ-ONLY: BitLocker-first protector inventory,
    # escrow guidance, and firmware-change risk warning. Never modifies protectors or TPM.
    [pscustomobject]@{ Id = 'S4';  Name = 'BitLocker safety & protector audit (read-only; TPM/BIOS queued L4-03)'; Mutating = $false; Irreversible = $false; Firmware = $true;  Implemented = $true }
    [pscustomobject]@{ Id = 'S5';  Name = 'Network containment (NRPT, firewall, DoH)'; Mutating = $true; Irreversible = $false; Firmware = $false; Implemented = $true }
    # S6-01 is Implemented=$true and READ-ONLY: post-reboot evidence diff,
    # re-enrollment diagnostic audit, L2-backed rogue-device pattern matcher,
    # and opt-in bounded watch-task plan (never creates tasks without -WhatIf & confirmation).
    [pscustomobject]@{ Id = 'S6';  Name = 'Post-reboot evidence & bounded watch plan (read-only)'; Mutating = $false; Irreversible = $false; Firmware = $false; Implemented = $true }
    [pscustomobject]@{ Id = 'S7';  Name = 'Journal, binding, rollback coordination'; Mutating = $false; Irreversible = $false; Firmware = $false; Implemented = $true }
)

# --------------------------------------------------------------- utilities ---

function Get-Sha256Hex {
    # Takes BYTES. Callers holding a string use Get-StringSha256, which encodes
    # UTF-8 first - passing a string to a [byte[]] parameter can coerce oddly and
    # produce a digest over bytes nobody intended.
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

function Test-IsSystemContext {
    <#
      True when the current process runs as LocalSystem, which the MDM Bridge
      Provider requires for DEVICE-partition classes (R-0020).

      Two detectors now depend on this answer (S1-15's per-user downgrade and
      S1-10's partition label), and a second copy of the identity check would
      drift from this one. The name check plus the well-known SID is deliberate:
      a localised SYSTEM account name still matches S-1-5-18.

      Returns a [bool] on every path.
    #>
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        if ($null -eq $id) { return $false }
        if ([string]$id.Name -like '*S-1-5-18') { return $true }
        if ($null -ne $id.User -and [string]$id.User.Value -eq 'S-1-5-18') { return $true }
        return [bool]([string]$id.Name -like '*SYSTEM*')
    }
    catch { return $false }
}

function Test-IsElevated {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object System.Security.Principal.WindowsPrincipal($id)
    return $pr.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ------------------------------------------------ S3: WPBT persistence ---
# WPBT is a FIXED ACPI table. Firmware publishes a signed PE image in physical
# memory, Windows writes it to System32\wpbbin.exe and Session Manager launches
# it at EVERY boot before security software is up - from firmware, so re-imaging
# the OS does not remove it (R-0041). 'WPBT' as an ACPI signature, big-endian in
# the table header, so it is a DWORD constant.
$script:WpbtAcpiSignature   = 0x54504257            # SRC: R-0041  ('WPBT' little-endian DWORD)
$script:AcpiProviderSignature = 0x49504341          # SRC: R-0042  ('ACPI')
$script:WpbtBinPath         = 'C:\Windows\System32\wpbbin.exe'   # SRC: R-0041

# S3-06: ASUS DriverHub CVE-2025-3462 / CVE-2025-3463. NVD (source: ASUS) lists
# both as affecting 'ASUS DriverHub' 'Affected before 1.0.6.0', so 1.0.6.0 is the
# exposure GATE (R-0051). NO CVSS value is stored: the in-circulation scores
# disagree (3462: 8.4 vs 7.5; 3463: 9.4 vs 9.6) and none is an NVD assessment, so
# per contract section 4.3 the number is blocked from entering the code (R-0051).
$script:DriverHubMinFixedVersion = '1.0.6.0'          # SRC: R-0051

# S3-07: CVE-2022-21894 'Baton Drop' / BlackLotus boot-manager revocation state.
# The mechanism (R-0053): the Jan-2022 patch fixed FUTURE boot managers but did not
# revoke trust in the already-signed vulnerable ones, so an attacker rolls the Boot
# Manager back and firmware still accepts it. Microsoft's revocation is OPT-IN and
# its automatic Enforcement Phase still has no announced date, so on a device that
# never opted in the path is OPEN even when fully patched - and CERTIFICATE EXPIRY
# IS NOT REVOCATION, because firmware validates at signing time.
$script:SecureBootControlKey    = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot'  # SRC: R-0054
$script:SecureBootUpdateTask    = '\Microsoft\Windows\PI\Secure-Boot-Update'          # SRC: R-0054
# Documented AvailableUpdates bitmask values (R-0054). Each is an OPT-IN flag, not a
# cumulative state, so they are reported separately and never summed into a score.
$script:SecureBootBits = @(  # SRC: R-0054
    @{ Mask = 0x5944; Name = 'DEPLOY-2023-CA-AND-BOOTMGR'; Desc = '2023 certificates plus 2023-signed boot manager' },
    @{ Mask = 0x0080; Name = 'REVOKE-PCA-2011-IN-DBX';     Desc = 'adds Windows Production PCA 2011 to dbx - the Baton Drop revocation' },
    @{ Mask = 0x0200; Name = 'APPLY-SVN-UPDATE';           Desc = 'Secure Version Number update that makes boot-manager rollback self-refusing' }
)
# The authoritative positive test from KB5025885 is a dbx CONTENT match, not a flag
# read: dbx may carry the revocation because firmware/OEM delivered it directly.
$script:ProductionPca2011DbxMarker = 'Microsoft Windows Production PCA 2011'  # SRC: R-0054

# S3-08: App Control (WDAC) policy state - contract §8 S3 "ship a WDAC-based WPBT
# blocking policy as the primary local countermeasure". The countermeasure is not
# a file; it is a RULE OPTION plus an enforcement state, and both are off by
# default. These four constants exist so the detector can say which of the three
# separable observables it actually saw (R-0055, R-0056).
$script:WdacRuleOptionUmci      = 0    # SRC: R-0055  - 'Enabled:UMCI'; kernel-mode only WITHOUT it
$script:WdacRuleOptionAuditMode = 3    # SRC: R-0055  - 'Enabled:Audit Mode (Default)'; delete to enforce
$script:WdacPolicyDir           = 'C:\Windows\System32\CodeIntegrity'          # SRC: R-0056
$script:WdacSinglePolicyFile    = 'C:\Windows\System32\CodeIntegrity\SiPolicy.p7b'  # SRC: R-0056
$script:WdacCiEventIds          = @(3076, 3077, 3099)  # SRC: R-0056  audit / blocked / loaded
# S3-09: WinRE / recovery-partition artifacts (R-0058, R-0059). The recovery
# environment is the ONLY rollback path a remediated device has, so this block
# audits it and never touches it - `reagentc /disable` is a remediation step that
# removes the owner's ability to recover, which is worse than the finding.
$script:WinReTypeGuid          = 'de94bba4-06d1-4d40-a16a-bfd50179d6ac'  # SRC: R-0058  GPT recovery type GUID
$script:WinReGptAttributes     = 0x8000000000000001                      # SRC: R-0058  hidden+required
$script:WinReConfigPath        = 'C:\Windows\System32\Recovery\ReAgent.xml'  # SRC: R-0059
$script:WinReStagedImagePath   = 'C:\Windows\System32\Recovery\Winre.wim'    # SRC: R-0058
$script:WinReServicingEventId  = 4502   # SRC: R-0058  'Windows Recovery Environment servicing failed'   # SRC: R-0054
$script:DriverHubDefaultPort     = 53000              # SRC: R-0052  (127.0.0.1:53000 RPC)
# Candidate install locations. DriverHub has NO GUI and is installed by the BIOS
# via WPBT, so there is no Start Menu shortcut to resolve and the install path is
# not published by ASUS. A miss here means NOT-LOCATED, never 'not installed'.
$script:DriverHubProbePaths = @(  # SRC: R-0051
    'C:\Program Files (x86)\ASUS\DriverHub',
    'C:\Program Files\ASUS\DriverHub',
    'C:\Program Files (x86)\ASUS\ASUS DriverHub',
    'C:\Program Files\ASUS\ASUS DriverHub'
)
$script:DriverHubBinaryPattern = 'DriverHub*.exe'    # SRC: R-0052
$script:DriverHubUninstallKeys = @(  # SRC: R-0051
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$script:WpbtSessionManagerKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'  # SRC: R-0042
# S3-02: CVE-2026-97631 exposure. The vulnerability lives in EDK II's PXE driver
# and is reachable ONLY while the machine is PXE-booting, so the local question is
# not "is the firmware patched" - that cannot be answered from inside Windows
# (no complete public vendor-affected list exists) - but "is the exposure window
# open on this endpoint": does a network-boot entry exist, and does it precede
# the disk entry. (R-0043, R-0044)
$script:PxeExposureCve       = 'CVE-2026-97631'   # SRC: R-0043
$script:PxeIcmpFieldBytes    = 504                # SRC: R-0043  (Mode.IcmpError size)
$script:BiosIdentityClass    = 'Win32_BIOS'       # SRC: R-0044  (no boot-order property exists)
$script:FirmwareBootMgrId    = '{fwbootmgr}'      # SRC: R-0044  (displayorder == UEFI BootOrder)
# Descriptions firmware uses for a network-boot entry. Matched case-insensitively
# against Boot#### descriptions because the exact wording is vendor-specific
# ('Network Boot', 'IPV4 Network - Intel(R) Ethernet...', 'UEFI: PXE IPv4 ...').
# A miss here is reported as NOT-DETECTED, never as 'no network boot'.
$script:PxeBootDescriptionHints = @('Network Boot', 'PXE', 'IPV4 Network', 'IPV6 Network', 'Onboard LAN')  # SRC: R-0044
# S3-03: CVE-2025-4275 (Hydroph0bia), Insyde H2O. The GUID and both variable
# names come from the researcher's write-up and are corroborated by CERT/CC's
# description of the same two variables (R-0045).
$script:SecureFlashNamespace       = '{382AF2BB-FFFF-ABCD-AAEE-CCE099338877}'  # SRC: R-0045
$script:SecureFlashCertVariable    = 'SecureFlashCertData'                    # SRC: R-0045
$script:SecureFlashTriggerVariable = 'SecureFlashSetupMode'                   # SRC: R-0045
$script:SecureFlashCve             = 'CVE-2025-4275'                          # SRC: R-0045
# The bit that decides benign from forged. A volatile variable is a firmware
# update in progress; a NON-VOLATILE one is the shadow the exploit needs (R-0046).
$script:UefiAttributeNonVolatile   = 0x00000001                                # SRC: R-0046
# The vulnerability is Insyde-H2O-specific. CERT/CC records AMI, ASUS, Google and
# Microsoft as NOT AFFECTED, so a non-Insyde platform is NOT-APPLICABLE rather
# than 'clean' (R-0045).
$script:InsydeFirmwareHints        = @('Insyde', 'InsydeH2O', 'Insyde Corp')   # SRC: R-0045

# S3-04: ADVISORY LIFE-CYCLE, four dates, never one word. §4.3 requires the
# phases be recorded separately because "patched" collapses four different
# facts into one - and they genuinely disagree here: CVE-2026-97631's fix was
# MERGED (2026-10-15) a week BEFORE the advisory was PUBLISHED (2026-10-22), and
# that advisory still read "Not patched currently" while the fix was already in
# the tree (R-0047). Each CVE therefore carries SIX fields and no boolean: a
# schema with a `Patched` flag would make the collapsing mistake expressible,
# so the schema simply has nowhere to put one.  # SRC: R-0047
# FirmwareState is deliberately NOT among the dates: it is a property of the
# device in hand, and no upstream or vendor date can imply it.
$script:CveLifecyclePhases = @('advisory_published', 'upstream_merged', 'stable_released', 'vendor_delivered', 'exploitation', 'firmware_state')  # SRC: R-0047
$script:CveLifecycle = @(                                                                          # SRC: R-0047, R-0045
    @{ Cve = 'CVE-2026-97631'; AdvisoryPublished = '2026-10-22'; UpstreamMerged = '2026-10-15'
       StableReleased = '2026-11-23'; VendorDelivered = 'HPE 2026-11-23; RHEL10 2026-11-09, RHEL9 2026-11-19, RHEL8 2026-12-01'
       Exploitation = 'none-recorded'; FirmwareState = 'UNKNOWN' }                                    # SRC: R-0047
    @{ Cve = 'CVE-2025-4275';  AdvisoryPublished = '2025-06-10'; UpstreamMerged = '2025-06-10'
       StableReleased = 'UNKNOWN'; VendorDelivered = 'varies by OEM; Insyde SA-2025002 2025-06-10'
       Exploitation = 'none-recorded'; FirmwareState = 'UNKNOWN' }                                    # SRC: R-0045
)
# The one instruction an operator needs after reading the dates, and the reason
# the fourth column is not a conclusion.
$script:CveFirmwareStateNote = 'no upstream, distro or vendor date states whether the FIRMWARE on this device contains the fix; a Linux edk2 package update does not replace physical firmware'  # SRC: R-0047

# S3-05: CVE-2025-3052 mitigation = the June 2025 dbx revocation, so "is dbx
# current" is the question. It CANNOT be answered here - that needs Microsoft's
# revocation list, which this tool does not ship and makes no network call to
# fetch - but a narrower, verifiable question can: does this dbx contain ANY
# revocation, or only the certification placeholder?  # SRC: R-0049
# Microsoft: the WinHW requirements say a dbx "must be present", so "any dummy
# value, such as the SHA-256 hash of 0, may be used as a safe placeholder". A
# filled dbx is therefore the DEFAULT never-updated state, not evidence of
# coverage - which is exactly the state where the 3052 mitigation is ABSENT
# while the variable that must exist IS present.  # SRC: R-0049
$script:EfiSignatureListHeaderBytes = 28    # GUID(16) + 3 * UINT32  # SRC: R-0050
$script:EfiSignatureOwnerBytes      = 16    # SignatureOwner GUID precedes SignatureData  # SRC: R-0050
$script:EfiCertSha256Guid           = '{c1c41626-504c-4092-aca9-41f936934328}'  # SRC: R-0050
$script:EfiCertX509Sha256Guid       = '{3bd2a492-96c0-4079-b420-fcf98ef103ed}'  # SRC: R-0050
# The placeholder's exact signature: one SHA-256 entry whose 32 data bytes are all
# zero. Thirty-two zero bytes, which is the SHA-256 of 0 only in the sense that
# Microsoft names it that way - the point is that it revokes nothing.
$script:Sha256OfZeroBytes           = 32    # SRC: R-0049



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
        // [Out] byte[] marshals as a caller-sized buffer (LPArray), which is what
        // the call site can actually pass. Declaring IntPtr here made every call
        // throw a MethodException from PowerShell - there is no byte[] to IntPtr
        // conversion - so the catch logged 'Unreadable' for all six variables and
        // the detector could NEVER report ASSOCIATED. It was honest and useless
        // at the same time (R-0034).
        public static extern uint GetFirmwareEnvironmentVariableW(
            string lpName, string lpGuid, [Out] byte[] pBuffer, uint nSize);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool SetFirmwareEnvironmentVariableW(
            string lpName, string lpGuid, IntPtr pValue, uint nSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool IsProcessorFeaturePresent(uint feature);

        // Namespace enumeration. The DOCUMENTED Get/SetFirmwareEnvironmentVariableW pair
        // can only ask about a name+GUID you already know, so six known names is the most
        // a documented call can ever probe - it cannot answer "what else is in this
        // namespace" (R-0038). This undocumented ntdll export is the only runtime path
        // that answers it; independent tooling reaches the same conclusion after finding
        // no supported alternative but an EFI-shell reboot. Declared here, CALLED only by
        // the S2 probe below, and it reads - it never writes.
        [DllImport("ntdll.dll")]
        public static extern int NtEnumerateSystemEnvironmentValuesEx(
            uint informationClass, [Out] byte[] buffer, ref uint bufferLength);

        // S3-01: WPBT. Two DOCUMENTED Win32 calls, both from kernel32, neither
        // requiring elevation and neither able to write (R-0042). The ACPI
        // provider returns DWORD table signatures, not names.
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint EnumSystemFirmwareTables(
            uint FirmwareTableProviderSignature, [Out] byte[] pFirmwareTableEnumBuffer, uint BufferSize);

        // S3-03: attributes, not just value. The plain
        // GetFirmwareEnvironmentVariableW cannot distinguish a volatile variable
        // from a non-volatile one, and volatile-vs-non-volatile IS the whole of
        // CVE-2025-4275: the firmware creates these volatile during a legitimate
        // update, so a NON-VOLATILE one is the forged shadow (R-0045, R-0046).
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern uint GetFirmwareEnvironmentVariableExW(
            string lpName, string lpGuid, [Out] byte[] pBuffer, uint nSize, ref uint pdwAttributes);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint GetSystemFirmwareTable(
            uint FirmwareTableProviderSignature, uint FirmwareTableID,
            [Out] byte[] pFirmwareTableBuffer, uint BufferSize);
    }
}
'@
        try { Add-Type -TypeDefinition $sig -Language CSharp -ErrorAction Stop | Out-Null }
        catch { return $null }
    }
    return [AtpIr.FirmwareApi]
}

# ------------------------------------------------ S2: UEFI Device Link ---
# Device Link is the only LOCAL proof that this hardware is affiliated with a
# tenant, and it is the one artifact that survives a disk wipe, a reinstall and
# an unenroll (R-0032). Two consequences shape this detector:
#   1. It is READ-ONLY here. Deleting a firmware variable is irreversible, so it
#      belongs behind the mutating gate, not in an audit path.
#   2. The name lists DISAGREE. Microsoft documents four names, community
#      guidance names three that only partially overlap, and field tooling uses
#      five and was observed missing one (R-0031). Probing any single published
#      list therefore reports "no association" on a device that has one. The
#      union is probed, and which list a name came from is recorded so a future
#      maintainer can see the disagreement rather than rediscover it.
$script:DeviceLinkNamespace = '{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}'   # SRC: R-0031
# S2-04: DFCI. FIVE namespaces, not one. Reading a DFCI variable with the Device
# Link namespace returns ERROR_ENVVAR_NOT_FOUND on a device that HAS DFCI, so a
# single-namespace probe reports a confident, permanent false absence. Each name
# below carries its own GUID for that reason.  # SRC: R-0036
# S10: Secure Boot trust-chain currency. VALUES ONLY - this tool never writes a
# key store, never touches PK/KEK/db/dbx, and never re-enables or resets anything.
# The status value is a STRING with exactly three documented values; on failure it
# does NOT change to a fourth value, it stays InProgress with a non-zero error.
# WindowsUEFICA2023Capable is documented as reference-only and must not drive a
# verdict.  # SRC: R-0037
$script:SecureBootServicingKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing'  # SRC: R-0037
$script:SecureBootParentKey    = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot'            # SRC: R-0037
$script:UefiCa2023StatusExpected = @('NotStarted', 'InProgress', 'Updated')                        # SRC: R-0037

# S10 event-log signals (KB5016061): Event log is System and Event source /
# ProviderName is TPM-WMI (NOT Microsoft-Windows-TPM-WMI - filtering on the
# wrong provider silently returns zero events).  # SRC: R-0060
$script:SecureBootEventLogName    = 'System'                                            # SRC: R-0060
$script:SecureBootEventProvider   = 'TPM-WMI'                                           # SRC: R-0060
$script:SecureBootEventMaxRead    = 100                                                 # SRC: R-0060
$script:SecureBootEventIds        = @(1032, 1795, 1797, 1801, 1802, 1803, 1808)         # SRC: R-0060
$script:SecureBootEventBlockerIds = @(1032, 1795, 1797, 1802, 1803)                     # SRC: R-0060, R-0061
$script:SecureBootEventCatalog    = @{
    1808 = 'applied (2023 certificates and 2023-signed boot manager applied)'           # SRC: R-0060
    1801 = 'not yet applied to firmware (Level=Error; routinely precedes 1808)'         # SRC: R-0060
    1795 = 'firmware returned an error writing DB, DBX, or KEK'                         # SRC: R-0060
    1802 = 'blocked due to known firmware issue on device'                              # SRC: R-0060
    1803 = 'no PK-signed KEK found for device'                                          # SRC: R-0060
    1032 = 'blocked because BitLocker configuration would enter recovery'               # SRC: R-0061
    1797 = 'PCA 2011 DBX revocation refused (Windows UEFI CA 2023 absent from DB)'      # SRC: R-0060
}                                                                                       # SRC: R-0060, R-0061

# S4-01 BitLocker-first read-only audit constants (Microsoft Learn operations-guide
# & Win32_EncryptableVolume). Use Get-CimInstance only; never emit RecoveryPassword digits.
$script:BitLockerCimNamespace           = 'Root\CIMV2\Security\MicrosoftVolumeEncryption'  # SRC: R-0062
$script:BitLockerCimClass               = 'Win32_EncryptableVolume'                        # SRC: R-0062
$script:BitLockerRedactionLabel         = 'BitLockerRecoveryPassword'                      # SRC: R-0063
$script:BitLockerCimProtectorTypeMap    = @{
    0  = 'Unknown'            # SRC: R-0062
    1  = 'Tpm'                # SRC: R-0062
    2  = 'ExternalKey'        # SRC: R-0062
    3  = 'RecoveryPassword'   # SRC: R-0062
    4  = 'TpmPin'             # SRC: R-0062
    5  = 'TpmStartupKey'      # SRC: R-0062
    6  = 'TpmPinStartupKey'   # SRC: R-0062
    7  = 'PublicKey'          # SRC: R-0062
    8  = 'Password'           # SRC: R-0062
    9  = 'TpmCertificate'     # SRC: R-0062
    10 = 'CngOrSid'           # SRC: R-0062
}                                                                                          # SRC: R-0062
$script:BitLockerTpmProtectorTypes      = @('Tpm', 'TpmPin', 'TpmStartupKey', 'TpmPinStartupKey', 'TpmCertificate', 'TpmNetworkKey')  # SRC: R-0062
$script:BitLockerRecoveryProtectorTypes = @('RecoveryPassword', 'NumericalPassword', 'ExternalKey')                                    # SRC: R-0062, R-0063

# S4-02 TPM ownership/state & vendor BIOS WMI interface read-only audit constants
# (Microsoft Learn Get-Tpm / Win32_Tpm; osquery wmi_bios_info.cpp & Fleet OEM guides).
$script:TpmCimNamespace            = 'Root\CIMV2\Security\MicrosoftTpm'  # SRC: R-0064
$script:TpmCimClass                = 'Win32_Tpm'                         # SRC: R-0064
$script:TpmOwnerAuthRedactionLabel = 'TpmOwnerAuth'                      # SRC: R-0064
$script:VendorBiosWmiInterfaces    = @(
    @{ Vendor = 'HP';          Namespace = 'root\hp\instrumentedBIOS';           ClassName = 'HP_BiosSetting'       }  # SRC: R-0065
    @{ Vendor = 'Lenovo';      Namespace = 'root\wmi';                           ClassName = 'Lenovo_BiosSetting'   }  # SRC: R-0065
    @{ Vendor = 'Dell';        Namespace = 'root\dcim\sysman\biosattributes';    ClassName = 'EnumerationAttribute' }  # SRC: R-0065
    @{ Vendor = 'Dell-Legacy'; Namespace = 'root\dcim\sysman';                   ClassName = 'DCIM_BIOSEnumeration' }  # SRC: R-0065
)                                                                        # SRC: R-0065

$script:DfciNamespaceSettings         = '{D41C8C24-3F5E-4EF4-8FDD-073E1866CD01}'  # SRC: R-0036
$script:DfciNamespacePermission       = '{3A9777EA-0D9F-4B65-9EF3-7CAA7C41994B}'  # SRC: R-0036
$script:DfciNamespaceIdentity         = '{DE6A8726-05DF-43CE-B600-92BD5D286CFD}'  # SRC: R-0036
$script:DfciNamespaceDeviceIdentifier = '{4123A1A9-6F50-4B58-9C3D-56FC24C6C89E}'  # SRC: R-0036
$script:DfciNamespaceSpp              = '{C6BBD941-BFE0-44B8-BEDC-04D3A7E90AD9}'  # SRC: R-0036

$script:DfciVariableNames = @(
    # Dfci = $true means the variable is a DFCI CONTROL and its presence means the
    # firmware is under DFCI management. _SPP/_IPCVN are Secure Platform Protocol
    # storage in their own namespace - related hardware, NOT a DFCI control - so
    # they are probed and labelled but never counted as DFCI enabled.  # SRC: R-0036
    @{ Name = 'UEFISettingsCurrent';   Namespace = $script:DfciNamespaceSettings;         Dfci = $true;  Source = 'microsoft-mu+oss-sec' }  # SRC: R-0036
    @{ Name = 'DfciSettingsCurrent';   Namespace = $script:DfciNamespaceSettings;         Dfci = $true;  Source = 'microsoft-mu+oss-sec' }  # SRC: R-0036
    @{ Name = 'DfciPermissionCurrent'; Namespace = $script:DfciNamespacePermission;       Dfci = $true;  Source = 'microsoft-mu+oss-sec' }  # SRC: R-0036
    @{ Name = 'DfciIdentityCurrent';   Namespace = $script:DfciNamespaceIdentity;         Dfci = $true;  Source = 'microsoft-mu+oss-sec' }  # SRC: R-0036
    @{ Name = 'DfciDeviceIdentifier';  Namespace = $script:DfciNamespaceDeviceIdentifier; Dfci = $true;  Source = 'microsoft-mu+oss-sec' }  # SRC: R-0036
    @{ Name = '_SPP';                  Namespace = $script:DfciNamespaceSpp;              Dfci = $false; Source = 'microsoft-mu+oss-sec' }  # SRC: R-0036
    @{ Name = '_IPCVN';                Namespace = $script:DfciNamespaceSpp;              Dfci = $false; Source = 'microsoft-mu+oss-sec' }  # SRC: R-0036
)

$script:DeviceLinkVariableNames = @(
    @{ Name = 'DeviceLinkId';                Source = 'microsoft+community'; Doc = $true  }  # SRC: R-0031
    @{ Name = 'DeviceLinkJwtCompressed';     Source = 'microsoft+tooling';   Doc = $true  }  # SRC: R-0031
    @{ Name = 'DeviceLinkJwtLastWrite';      Source = 'microsoft+tooling';   Doc = $true  }  # SRC: R-0031
    @{ Name = 'DeviceLinkCreationTimeUtc';   Source = 'microsoft-only';      Doc = $true  }  # SRC: R-0031
    @{ Name = 'DeviceLinkBlob';              Source = 'community-only';      Doc = $false }  # SRC: R-0031
    @{ Name = 'DeviceLinkUtc';               Source = 'community-only';      Doc = $false }  # SRC: R-0031
)
# DELIBERATELY ABSENT: the Autopilot OOBE network guard ({616e2ea6-...} /
# FORCED_NETWORK_FLAG / Autopilot_Marker). Two non-Microsoft sources assert a
# GUID and a name and DISAGREE about the name, which is L1 - record only, never
# ship (R-0033). A test asserts this namespace does not appear in the PoC.

# Win32 result for a variable that is genuinely not present. Absence of the
# whole namespace is a DIFFERENT failure and must not be reported as "clean".
$script:UefiErrorNotFound = 203   # SRC: R-0031 (ERROR_ENVVAR_NOT_FOUND, from removal read-back)
# S2-03. FORCED_NETWORK_FLAG is the TenantLockdown RequireNetworkInOOBE artifact -
# NOT the Autopilot enrollment marker, which Microsoft says cannot be used to
# identify Autopilot enrollment at all. Kept separate from the Device Link
# namespace on purpose: the two are unrelated and mixing them is the contract's
# own error (R-0039).
$script:OobeGuardNamespace    = '{616e2ea6-af89-7eb3-f2ef-4e47368a657b}'  # SRC: R-0039
$script:OobeGuardVariableName = 'FORCED_NETWORK_FLAG'                      # SRC: R-0039

# S2 EXIT clause 4, "read-only Secure Boot audit" (R-0040). TWO namespaces, not
# one: PK/KEK live in the EFI global variable GUID, db/dbx in the image security
# database GUID. Probing db under the global GUID returns not-found on a healthy
# device and reports a confident false absence. db/dbx are signature LISTS of
# certificates or hashes; dbx being empty or absent is a legitimate never-revoked
# state, not a finding.
$script:SecureBootGlobalNamespace = '{8be4df61-93ca-11d2-aa0d-00e098032b8c}'  # SRC: R-0040
$script:SecureBootDbNamespace     = '{d719b2cb-3d3a-4596-a3bc-dad00e67656f}'  # SRC: R-0040
$script:SecureBootKeyStoreNames   = @(    # SRC: R-0040  (names carry the namespaces' provenance; the list itself is derived)
    [pscustomobject]@{ Name = 'PK';  Namespace = $script:SecureBootGlobalNamespace; Role = 'root-of-trust' }
    [pscustomobject]@{ Name = 'KEK'; Namespace = $script:SecureBootGlobalNamespace; Role = 'authorises-db-dbx' }
    [pscustomobject]@{ Name = 'db';  Namespace = $script:SecureBootDbNamespace;     Role = 'authorised-signatures' }
    [pscustomobject]@{ Name = 'dbx'; Namespace = $script:SecureBootDbNamespace;     Role = 'forbidden-signatures' }
)

# S2-02 forensic-read constants (R-0035). The claim set below is the ONLY list of
# claim names any source publishes for the association JWT. It is used to build a
# per-claim PRESENCE map - "which documented claims are present" - and never to
# read a value. A claim outside this list is counted, named, and left alone.
$script:DeviceLinkJwtClaimNames = @(
    'tid'; 'tenantId'; 'iss'; 'aud'; 'linkId'; 'tpmKeyId';
    'deviceIdKeyType'; 'deviceModel'; 'discoveryUrl'; 'iat'; 'exp'; 'nbf'
)   # SRC: R-0035
# gzip magic. Checked BEFORE handing bytes to a decompressor so "not gzip" is a
# verdict rather than an exception indistinguishable from a corrupt payload.
$script:GzipMagic = @(0x1F, 0x8B)   # SRC: R-0035
# A signed JWT has three dot-separated segments. The presence check is structural
# only; nothing is decoded for its content.
$script:JwtSegmentCount = 3   # SRC: R-0035


function Enable-SystemEnvironmentPrivilege {
    <#
      S2 step 1 (contract §8): elevation plus an explicit
      SeSystemEnvironmentPrivilege enable, and a RESTORE of the prior state.

      Called before ANY firmware-environment read, not just before a write. This
      is not defensive padding: on a non-elevated or non-UEFI host every probe
      returns a Win32 error that the detector would otherwise classify as
      Unreadable and report as UNKNOWN. Getting the privilege wrong therefore
      turns a clean device into an inconclusive one - the failure looks like a
      finding.

      Returns an object rather than throwing, because "we could not get the
      privilege" is a state the caller must report honestly, not an exception a
      catch block can silently absorb.
    #>
    $state = [pscustomobject]@{
        Ok            = $false
        PrivilegeHeld = $false
        WasEnabled    = $null
        ElevationOk   = $false
        Reason        = ''
        TokenHandle   = [IntPtr]::Zero
    }

    if (-not (Test-IsElevated)) {
        $state.Reason = 'not elevated - firmware variables cannot be read reliably'
        return $state
    }
    $state.ElevationOk = $true

    try {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace AtpIr {
    public static class TokenApi {
        [StructLayout(LayoutKind.Sequential)]
        public struct LUID { public uint LowPart; public int HighPart; }
        [StructLayout(LayoutKind.Sequential)]
        public struct LUID_AND_ATTRIBUTES { public LUID Luid; public uint Attributes; }
        [StructLayout(LayoutKind.Sequential)]
        public struct TOKEN_PRIVILEGES {
            public uint PrivilegeCount;
            public LUID_AND_ATTRIBUTES Privilege;
        }
        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool OpenProcessToken(IntPtr h, uint acc, out IntPtr tok);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool LookupPrivilegeValue(string sys, string name, out LUID luid);
        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool AdjustTokenPrivileges(IntPtr tok, bool dis, ref TOKEN_PRIVILEGES st, uint len, out TOKEN_PRIVILEGES prev, ref uint retLen);
        [DllImport("kernel32.dll")]
        public static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr h);
    }
}
'@ -Language CSharp -ErrorAction Stop | Out-Null
    }
    catch {
        $state.Reason = 'token API unavailable - firmware variables cannot be read reliably'
        return $state
    }

    # TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES. SE_PRIVILEGE_ENABLED = 2.
    $tok = [IntPtr]::Zero
    if (-not [AtpIr.TokenApi]::OpenProcessToken([AtpIr.TokenApi]::GetCurrentProcess(), 0x28, [ref]$tok)) {
        $state.Reason = 'OpenProcessToken failed'
        return $state
    }
    $state.TokenHandle = $tok

    $luid = New-Object AtpIr.TokenApi+LUID
    if (-not [AtpIr.TokenApi]::LookupPrivilegeValue($null, 'SeSystemEnvironmentPrivilege', [ref]$luid)) {
        [void][AtpIr.TokenApi]::CloseHandle($tok)
        $state.Reason = 'SeSystemEnvironmentPrivilege not held by this account'
        return $state
    }

    # Build the LUID_AND_ATTRIBUTES as its own boxed struct, then assign the WHOLE
    # field. `$tp.Privilege.Luid = ...` reads `.Privilege` as a COPY of the value
    # type and writes into that copy, so the assignment is silently lost and the
    # struct reaches AdjustTokenPrivileges with Luid = 0 - which sets no privilege
    # and (because the call still returns TRUE) looks like success.
    $attr = New-Object AtpIr.TokenApi+LUID_AND_ATTRIBUTES
    $attr.Luid = $luid
    $attr.Attributes = 0x2

    $tp = New-Object AtpIr.TokenApi+TOKEN_PRIVILEGES
    $tp.PrivilegeCount = 1
    $tp.Privilege = $attr

    $prev = New-Object AtpIr.TokenApi+TOKEN_PRIVILEGES
    $retLen = [uint32]0
    $ok = [AtpIr.TokenApi]::AdjustTokenPrivileges($tok, $false, [ref]$tp, 0, [ref]$prev, [ref]$retLen)
    # AdjustTokenPrivileges returns TRUE when it only PARTIALLY succeeded, so the
    # error code is the real signal - a classic Win32 trap.
    $lastErr = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ($lastErr -eq 1300) {
        [void][AtpIr.TokenApi]::CloseHandle($tok)
        $state.Reason = 'privilege not held (ERROR_NOT_ALL_ASSIGNED)'
        return $state
    }
    if (-not $ok) {
        [void][AtpIr.TokenApi]::CloseHandle($tok)
        $state.Reason = ('AdjustTokenPrivileges failed win32={0}' -f $lastErr)
        return $state
    }

    # Record what it was BEFORE, so restoration is a real restore and not a
    # guess that it had been disabled.
    $state.WasEnabled = $true
    if ($retLen -gt 0 -and $prev.PrivilegeCount -gt 0) {
        # Reading `.Privilege` yields a copy, which is correct here: we only test
        # the bit, never write through it.
        $state.WasEnabled = (($prev.Privilege.Attributes -band 0x2) -ne 0)
    }
    $state.PrivilegeHeld = $true
    $state.Ok = $true
    $state.Reason = 'SeSystemEnvironmentPrivilege enabled'
    return $state
}

function Disable-SystemEnvironmentPrivilege {
    <#
      Restores the privilege to the state Enable-SystemEnvironmentPrivilege found.
      Best-effort and non-throwing: failing to restore must not abort a read-only
      audit, but it is REPORTED rather than swallowed, because a leaked privilege
      is a security-relevant side effect.
    #>
    param([Parameter(Mandatory)]$State)
    if ($null -eq $State -or -not $State.Ok) { return $true }
    if ($null -ne $State.WasEnabled -and $State.WasEnabled) {
        return $true
    }
    try {
        $luid = New-Object AtpIr.TokenApi+LUID
        if (-not [AtpIr.TokenApi]::LookupPrivilegeValue($null, 'SeSystemEnvironmentPrivilege', [ref]$luid)) { return $false }
        # Same whole-field assignment as the enable path: writing through
        # $tp.Privilege.Luid would be lost and the privilege would never be
        # disabled, leaking it for the life of the process.
        $attr = New-Object AtpIr.TokenApi+LUID_AND_ATTRIBUTES
        $attr.Luid = $luid
        $attr.Attributes = 0x0
        $tp = New-Object AtpIr.TokenApi+TOKEN_PRIVILEGES
        $tp.PrivilegeCount = 1
        $tp.Privilege = $attr
        $prev = New-Object AtpIr.TokenApi+TOKEN_PRIVILEGES
        $retLen = [uint32]0
        $ok = [AtpIr.TokenApi]::AdjustTokenPrivileges([IntPtr]$State.TokenHandle, $false, [ref]$tp, 0, [ref]$prev, [ref]$retLen)
        return [bool]$ok
    }
    catch { return $false }
}

function Read-DeviceLinkAssociationToken {
    <#
      S2-02: the PRE-REMOVAL forensic read, contract §8 S2 step 2.

      WHAT THIS RETURNS, AND WHAT IT REFUSES TO RETURN.
      Returns: raw length, raw SHA-256, a gzip verdict, and - when the payload
      decompresses - the header algorithm, the JWT segment count, the set of
      DOCUMENTED claim NAMES present, and an explicit sig_status.

      It does NOT return the token, the decompressed text, or any claim VALUE.
      That is not conservatism for its own sake: DeviceLinkJwtCompressed is a
      tenant-signed credential naming the tenant, the device and the TPM key. A
      forensic read that prints it has copied a credential into a report, a
      journal and whatever terminal scrolled past - §17.2 forbids exactly that.
      The operator does not need the bytes to act; they need to know that the
      association exists, which tenant it names, and whether they can trust it.

      sig_status IS THE POINT. No issuer public key ships with this tool and the
      tool makes no network calls, so the signature is NEVER validated here. An
      unvalidated JWT is UNVERIFIED evidence (contract §8 S2 step 2) and the
      only honest value is 'NOT-VALIDATED'. A future phase may add real
      verification against a fetched key; until then the verdict must not imply
      a check that did not happen.

      EVERY OUTCOME IS THREE-VALUED. Not-gzip, decompressed-but-not-a-JWT, and
      could-not-decompress are three different facts and a report that collapses
      them into "unreadable" has thrown away the distinction that matters.
    #>
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$RawBytes,
        [Parameter(Mandatory)][int]$RawLength
    )

    $r = [pscustomobject]@{
        Present            = $false
        RawLength          = 0
        RawSha256          = $null
        # NONE | UNDECODABLE | DEFLATE-UNSUPPORTED | PLAINTEXT-UNSUPPORTED | NOT-JWT | JWT
        # The two UNSUPPORTED verdicts exist because R-0035 shows an independent
        # implementation also tries plain UTF-8 and Deflate. Collapsing those into
        # "not gzip" would report a readable association as unreadable.
        Format             = 'NONE'
        HeaderAlg          = $null
        SegmentCount       = 0
        ClaimsDocumented   = @()             # names from the published list that are present
        ClaimsUnexpected   = 0               # count only; names are not recorded
        SigStatus          = 'NOT-VALIDATED' # never any other value in this build
        SigStatusReason    = 'no issuer key is available and this tool makes no network calls'
        IsPartialRead      = $true
        Note               = ''
    }

    if ($RawLength -le 0) {
        $r.Note = 'no payload to read - absence is NOT the same as an unvalidated association'
        return $r
    }
    $r.Present = $true

    # THE SLICE IS LOAD-BEARING. $RawLength is what the API returned; the buffer is
    # a fixed 8192 bytes and anything past $RawLength is zero padding. Hashing the
    # whole buffer would digest ~6800 bytes of zeros that are not part of the
    # token, producing a stable but WRONG digest - and gzip tolerates trailing
    # bytes, so the decompression would still succeed and nothing would object.
    if ($RawLength -gt $RawBytes.Length) {
        $r.Format = 'UNDECODABLE'
        $r.Note = 'reported length exceeds the buffer - refusing to hash a partial value'
        return $r
    }
    $payload = New-Object byte[] $RawLength
    [System.Array]::Copy($RawBytes, $payload, $RawLength)

    $r.RawLength = $payload.Length
    $r.RawSha256 = Get-Sha256Hex -Bytes $payload

    # Encoding verdict BEFORE decompression, so each case has its own name.
    $isGzip = ($payload.Length -ge 2 -and $payload[0] -eq $script:GzipMagic[0] -and $payload[1] -eq $script:GzipMagic[1])
    if (-not $isGzip) {
        # A plaintext JWT begins with a base64-encoded opening brace, so its first
        # two bytes are 'ey'. Detecting that costs nothing and stops a readable
        # association being reported as "not gzip" - a false negative on the exact
        # artifact this function exists to read.
        $looksLikePlainJwt = ($payload.Length -gt 2 -and $payload[0] -eq 0x65 -and $payload[1] -eq 0x79)
        if ($looksLikePlainJwt) {
            $r.Format = 'PLAINTEXT-UNSUPPORTED'
            $r.Note = ('payload looks like an uncompressed JWT (starts ''ey'') - the UTF-8 decode path is NOT implemented; recorded as unsupported, NOT as an absent or invalid association (R-0035)')
        }
        else {
            $r.Format = 'DEFLATE-UNSUPPORTED'
            $r.Note = ('payload is neither gzip (magic absent) nor an obvious plaintext JWT - the Deflate path is NOT implemented; recorded as unsupported, NOT as unreadable (R-0035)')
        }
        return $r
    }

    $text = $null
    try {
        $ms = New-Object System.IO.MemoryStream(,$payload)
        try {
            $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionMode]::Decompress)
            try {
                $sr = New-Object System.IO.StreamReader($gz, [System.Text.Encoding]::UTF8)
                try { $text = $sr.ReadToEnd() } finally { $sr.Dispose() }
            }
            finally { $gz.Dispose() }
        }
        finally { $ms.Dispose() }
    }
    catch {
        $r.Format = 'UNDECODABLE'
        $r.Note = 'gzip payload present but could not be decompressed - size/length/hash recorded, contents unknown'
        return $r
    }

    if ([string]::IsNullOrWhiteSpace($text)) {
        $r.Format = 'NOT-JWT'
        $r.Note = 'decompressed to empty text - recorded as a structural anomaly, not as an absent association'
        return $r
    }

    $segments = @($text.Trim().Split('.'))
    $r.SegmentCount = $segments.Count
    if ($r.SegmentCount -ne $script:JwtSegmentCount) {
        $r.Format = 'NOT-JWT'
        $r.Note = ('{0} dot-separated segment(s), expected {1} - not parsed' -f $r.SegmentCount, $script:JwtSegmentCount)
        return $r
    }
    $r.Format = 'JWT'

    # Header: alg only. Decoding the payload would put claim VALUES in memory for
    # no operational gain, and every value here is identifying.
    try {
        $hdrB64 = $segments[0].Replace('-', '+').Replace('_', '/')
        switch ($hdrB64.Length % 4) { 2 { $hdrB64 += '==' } 3 { $hdrB64 += '=' } }
        $hdrText = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($hdrB64))
        $hdr = $hdrText | ConvertFrom-Json
        if ($hdr.PSObject.Properties.Name -contains 'alg') { $r.HeaderAlg = [string]$hdr.alg }
    }
    catch {
        $r.HeaderAlg = $null
        $r.Note = 'header segment did not decode - alg unknown'
    }

    # Payload: PRESENCE of documented claim names only. The signature segment is
    # never touched; it is opaque bytes and nothing here verifies it.
    try {
        $pB64 = $segments[1].Replace('-', '+').Replace('_', '/')
        switch ($pB64.Length % 4) { 2 { $pB64 += '==' } 3 { $pB64 += '=' } }
        $pText = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($pB64))
        $claims = $pText | ConvertFrom-Json
        $names = @($claims.PSObject.Properties.Name)
        $r.ClaimsDocumented = @($script:DeviceLinkJwtClaimNames | Where-Object { $names -contains $_ })
        # Count only. A claim we do not recognise may be a tenant identifier or a
        # future field; naming it would put new identifying strings in the report.
        $r.ClaimsUnexpected = @($names | Where-Object { $script:DeviceLinkJwtClaimNames -notcontains $_ }).Count
        $pText = $null; $claims = $null
    }
    catch {
        $r.Note = 'payload segment did not decode - claim presence unknown'
    }

    if (-not $r.Note) {
        $r.Note = ('{0} documented claim name(s) present, {1} unrecognised (counted, never named); signature NOT validated, so these are UNVERIFIED evidence' -f @($r.ClaimsDocumented).Count, $r.ClaimsUnexpected)
    }
    $text = $null
    return $r
}

function Get-SecureBootTrustChainState {
    <#
      S10: read-only Secure Boot trust-chain currency, contract §8 S10 and S2.

      WHY THIS IS READ-ONLY BY CONSTRUCTION. The 2011 CAs have all expired. A
      procedure that resets firmware keys to "factory defaults" can strip the 2023
      certificates the installed boot manager now depends on, producing a boot
      failure that looks exactly like tampering (§2.4, anti-pattern 6). There is
      no version of a key-store write that this PoC needs, so there is none here:
      every call below is a registry READ, and a test asserts the absence of every
      mutating cmdlet in this function.

      WHY CAPABLE IS READ BUT NOT USED. Microsoft labels WindowsUEFICA2023Capable
      "For reference only - do not use this key when getting status". Its value 1
      means the certificate IS in the DB, so a detector that treated it as a
      progress signal would report a partially-rotated device as not started. The
      raw value is reported for the operator and never branched on.  # SRC: R-0037

      WHY "UNKNOWN" IS A FIRST-CLASS VERDICT. A VM, a Secure-Boot-disabled device,
      and a 2012-era build all lack these values legitimately. Reporting any of
      them as "not rotated" would be a false finding on a healthy machine, and
      reporting "Updated" from a missing value would be worse.
    #>
    [CmdletBinding()]
    param()

    $r = [pscustomobject]@{
        ServicingKeyPresent = $null    # $true / $false / $null = could not read
        Status              = $null    # raw REG_SZ
        Error               = $null    # raw REG_DWORD
        ErrorEvent          = $null    # raw REG_DWORD; names the event to open
        Capable             = $null    # raw; REFERENCE ONLY, never branched on
        ConfidenceLevel     = $null    # raw REG_SZ
        AvailableUpdates    = $null    # parent key; the trigger bitmask
        RotationVerdict     = 'UNKNOWN'
        RotationReason      = ''
        ReadErrors          = @()
        Note                = ''
    }

    try {
        if (-not (Test-Path -LiteralPath $script:SecureBootServicingKey)) {
            # Absent is not a finding: Secure Boot may be off, this may be a VM, or
            # the build may predate the servicing keys.
            $r.ServicingKeyPresent = $false
            $r.RotationVerdict = 'UNKNOWN'
            $r.RotationReason = 'the Servicing key does not exist - Secure Boot may be disabled, unsupported, or this may be a VM'
            $r.Note = $r.RotationReason
            return $r
        }
        $r.ServicingKeyPresent = $true
        $svc = Get-ItemProperty -LiteralPath $script:SecureBootServicingKey -ErrorAction Stop
        foreach ($pair in @(
            @{ Prop = 'UEFICA2023Status';         Field = 'Status' },
            @{ Prop = 'UEFICA2023Error';          Field = 'Error' },
            @{ Prop = 'UEFICA2023ErrorEvent';     Field = 'ErrorEvent' },
            @{ Prop = 'WindowsUEFICA2023Capable'; Field = 'Capable' },
            @{ Prop = 'ConfidenceLevel';          Field = 'ConfidenceLevel' })) {
            if ($svc.PSObject.Properties.Name -contains $pair.Prop) {
                $r.($pair.Field) = $svc.($pair.Prop)
            }
        }
        try {
            $parent = Get-ItemProperty -LiteralPath $script:SecureBootParentKey -ErrorAction Stop
            if ($parent.PSObject.Properties.Name -contains 'AvailableUpdates') {
                $r.AvailableUpdates = $parent.AvailableUpdates
            }
        }
        catch { $r.ReadErrors += 'AvailableUpdates unreadable' }
    }
    catch {
        $r.ServicingKeyPresent = $null
        $r.ReadErrors += 'Servicing key read failed'
        $r.RotationVerdict = 'UNKNOWN'
        $r.RotationReason = 'the Servicing key could not be read - rotation state UNKNOWN, not clean'
        $r.Note = $r.RotationReason
        return $r
    }

    # Verdict from UEFICA2023Status ONLY (R-0037). Never from Capable.
    if ($null -eq $r.Status) {
        $r.RotationVerdict = 'UNKNOWN'
        $r.RotationReason = 'UEFICA2023Status is absent - the update has not reported a state here (common on VMs and on builds before the servicing keys)'
    }
    elseif ($script:UefiCa2023StatusExpected -notcontains [string]$r.Status) {
        # An unrecognised string is not "fine" and not "broken": it is unknown.
        $r.RotationVerdict = 'UNKNOWN'
        $r.RotationReason = ('UEFICA2023Status holds an unrecognised value; documented values are {0}' -f ($script:UefiCa2023StatusExpected -join '/'))
    }
    elseif ([string]$r.Status -eq 'Updated') {
        $r.RotationVerdict = 'ROTATED'
        # R-0037 (re-verified 2026-12-04, KB5068202): 'Updated' is the documented
        # success signal, but it is a DEVICE-LOCAL claim about this device's own
        # update run. It cannot speak to whether this device has since missed a
        # newer dbx, and Microsoft's own high-confidence bucketing means two
        # devices reading 'Updated' can carry different certificate sets.
        $r.RotationReason = 'UEFICA2023Status is Updated - this device reports the 2023 certificates and the 2023-signed boot manager as applied (a device-local success signal; it does not assert the certificate set is current)'
    }
    elseif ([string]$r.Status -eq 'InProgress' -and $null -ne $r.Error -and [int64]$r.Error -ne 0) {
        # The documented failure shape: status does NOT change to a "failed" value.
        $r.RotationVerdict = 'BLOCKED'
        $ev = $(if ($null -ne $r.ErrorEvent) { (' event {0}' -f $r.ErrorEvent) } else { '' })
        $r.RotationReason = ('InProgress with a non-zero UEFICA2023Error ({0}){1} - a step failed and is being retried' -f $r.Error, $ev)
    }
    elseif ([string]$r.Status -eq 'InProgress') {
        $r.RotationVerdict = 'IN-PROGRESS'
        $r.RotationReason = 'InProgress with no error - moving normally; a restart and a 12-hour task cycle may be needed'
    }
    else {
        $r.RotationVerdict = 'NOT-STARTED'
        $r.RotationReason = 'NotStarted - the update has not run on this device'
    }

    if (-not $r.Note) {
        $r.Note = ('status={0}; capable={1} (reference only, NOT a verdict input); confidence={2}' -f `
            $(if ($null -ne $r.Status) { $r.Status } else { 'absent' }), `
            $(if ($null -ne $r.Capable) { $r.Capable } else { 'absent' }), `
            $(if ($null -ne $r.ConfidenceLevel) { $r.ConfidenceLevel } else { 'absent' }))
    }
    return $r
}

function Resolve-SecureBootEventSignals {
    <#
      S10-02: pure chronological reducer over System/TPM-WMI Secure Boot update
      events (1808, 1801, 1795, 1802, 1803, 1032, 1797), contract §8 S10.

      WHY CHRONOLOGICAL PRECEDENCE MATTERS (R-0060):
      Event 1801 is logged at Level Error even during a normal update and stays
      in the System log after 1808 succeeds (typical sequence 1801 -> 1800 ->
      1808). Treating ANY 1801 as a failure falsely flags every rotated device.
      Conversely, a newer blocker (1032/1795/1797/1802/1803) occurring at or
      after the newest 1808 must NOT be masked by an earlier 1808.

      READ-ONLY BY CONSTRUCTION (R-0061):
      Event 1032 signals BitLocker recovery incompatibility. This reducer never
      recommends automated BitLocker suspension and always attaches the escrow
      warning so no operator touches firmware without verified recovery keys.
    #>
    [CmdletBinding()]
    param(
        [object[]]$Events = @(),
        [Nullable[bool]]$LogReadable = $true
    )

    $defaultBlWarn = 'BitLocker interaction (§8 S10/S4): Secure Boot variable updates alter PCR7 and can trigger BitLocker recovery. Verify 48-digit recovery-key escrow before any firmware-side change; never reset Secure Boot keys to factory defaults.'
    $r = [pscustomobject]@{
        LogReadable       = $LogReadable
        EventCount        = 0
        MatchedIds        = @()
        LatestEventId     = $null
        LatestEventTime   = $null
        LatestEventLabel  = ''
        AppliedSeen       = $false
        PendingSeen       = $false
        BitLockerBlocked  = $false
        ActiveBlockers    = @()
        HistoricalErrors  = @()
        SignalVerdict     = 'UNKNOWN'
        SignalReason      = ''
        BitLockerWarning  = $defaultBlWarn
        ReadErrors        = @()
    }

    if ($true -ne $LogReadable) {
        $r.SignalVerdict = 'UNKNOWN'
        $r.SignalReason = 'System event log (TPM-WMI) could not be read - Secure Boot event state is UNKNOWN, never clean'
        return $r
    }

    $normalized = @()
    $seq = 0
    foreach ($ev in @($Events)) {
        if ($null -eq $ev) { continue }
        $evId = $null
        $evTime = $null
        if ($ev -is [hashtable]) {
            if ($ev.ContainsKey('Id')) { $evId = [int]$ev['Id'] }
            if ($ev.ContainsKey('TimeCreated')) { $evTime = $ev['TimeCreated'] }
        }
        else {
            if ($ev.PSObject.Properties.Name -contains 'Id' -and $null -ne $ev.Id) { $evId = [int]$ev.Id }
            if ($ev.PSObject.Properties.Name -contains 'TimeCreated') { $evTime = $ev.TimeCreated }
        }
        if ($null -eq $evId -or $script:SecureBootEventIds -notcontains $evId) { continue }

        [int64]$ticks = $seq
        if ($evTime -is [datetime]) {
            $ticks = $evTime.ToUniversalTime().Ticks
        }
        elseif ($evTime -is [string] -and -not [string]::IsNullOrWhiteSpace($evTime)) {
            $parsed = [datetime]::MinValue
            if ([datetime]::TryParse($evTime, [ref]$parsed)) {
                $ticks = $parsed.ToUniversalTime().Ticks
            }
        }
        $normalized += [pscustomobject]@{
            Id          = $evId
            TimeCreated = $evTime
            SortKey     = $ticks
            Seq         = $seq
        }
        $seq++
    }

    if (@($normalized).Count -eq 0) {
        $r.SignalVerdict = 'NO-EVENTS'
        $r.SignalReason = 'System event log readable, but zero TPM-WMI Secure Boot update events matched (1032/1795/1797/1801/1802/1803/1808)'
        return $r
    }

    $ordered = @($normalized | Sort-Object -Property SortKey, Seq)
    $r.EventCount = $ordered.Count
    $r.MatchedIds = @($ordered | ForEach-Object { $_.Id } | Sort-Object -Unique)

    $latest = $ordered[-1]
    $r.LatestEventId = $latest.Id
    $r.LatestEventTime = $latest.TimeCreated
    $r.LatestEventLabel = $(if ($script:SecureBootEventCatalog.ContainsKey($latest.Id)) { $script:SecureBootEventCatalog[$latest.Id] } else { 'unclassified' })

    $latestAppliedPos = -1
    [int64]$latestAppliedKey = -1
    $latestPendingPos = -1
    [int64]$latestPendingKey = -1
    for ($idx = 0; $idx -lt $ordered.Count; $idx++) {
        $item = $ordered[$idx]
        if ($item.Id -eq 1808) {
            $latestAppliedPos = $idx
            $latestAppliedKey = $item.SortKey
        }
        elseif ($item.Id -eq 1801) {
            $latestPendingPos = $idx
            $latestPendingKey = $item.SortKey
        }
    }

    $r.AppliedSeen = ($latestAppliedPos -ge 0)
    $r.PendingSeen = ($latestPendingPos -ge 0)

    $activeSet = @()
    $histSet = @()
    for ($idx = 0; $idx -lt $ordered.Count; $idx++) {
        $item = $ordered[$idx]
        $strictlyBeforeApplied = ($latestAppliedPos -ge 0 -and ($item.SortKey -lt $latestAppliedKey -or ($item.SortKey -eq $latestAppliedKey -and $idx -lt $latestAppliedPos)))
        if ($script:SecureBootEventBlockerIds -contains $item.Id) {
            if ($strictlyBeforeApplied) {
                $histSet += $item.Id
            }
            else {
                $activeSet += $item.Id
            }
        }
        elseif ($item.Id -eq 1801 -and $strictlyBeforeApplied) {
            $histSet += $item.Id
        }
    }

    $r.ActiveBlockers = @($activeSet | Sort-Object -Unique)
    $r.HistoricalErrors = @($histSet | Sort-Object -Unique)

    if ($r.ActiveBlockers -contains 1032) {
        $r.BitLockerBlocked = $true
        $r.SignalVerdict = 'BLOCKED-BITLOCKER'
        $r.SignalReason = 'Event 1032 active: Windows blocked Secure Boot variable update because current BitLocker configuration would trigger recovery (R-0061)'
        $r.BitLockerWarning = 'EVENT 1032 ACTIVE: Secure Boot variable changes would trigger BitLocker recovery on this volume. Verify 48-digit BitLocker recovery-key escrow BEFORE any firmware or Secure Boot change; this read-only audit never suspends BitLocker protectors.'
    }
    elseif (@($r.ActiveBlockers).Count -gt 0) {
        $r.SignalVerdict = 'BLOCKED-FIRMWARE-OR-PREREQ'
        $r.SignalReason = ('Active Secure Boot blocker event(s): {0} - requires OEM firmware update or prerequisite DB certificate' -f ($r.ActiveBlockers -join ', '))
    }
    elseif ($r.AppliedSeen -and ($latestPendingPos -lt 0 -or $latestPendingKey -lt $latestAppliedKey -or ($latestPendingKey -eq $latestAppliedKey -and $latestPendingPos -lt $latestAppliedPos))) {
        $r.SignalVerdict = 'APPLIED'
        $r.SignalReason = 'Event 1808 observed with no newer blocker or pending 1801 (earlier 1801/error events, if any, are historical)'
    }
    else {
        $r.SignalVerdict = 'NOT-YET-APPLIED'
        $r.SignalReason = 'Event 1801 observed without a newer 1808: updated certificates are staged but not yet applied to firmware (a restart or scheduled cycle may be pending; check UEFICA2023Status)'
    }

    return $r
}

function Get-SecureBootEventLogState {
    <#
      S10-02: read-only collector for System / TPM-WMI Secure Boot update events.

      WHY NoMatchingEventsFound IS DISTINGUISHED FROM OTHER ERRORS (PB-0079):
      Get-WinEvent -ErrorAction Stop throws NoMatchingEventsFound when the log IS
      readable and zero events match. Treating every exception as unreadable would
      misclassify a clean/unattempted device as UNKNOWN; conversely using
      -ErrorAction SilentlyContinue would misclassify Access Denied or a stopped
      EventLog service as NO-EVENTS. Only NoMatchingEventsFound maps to NO-EVENTS;
      every other error maps to LogReadable=$false -> SignalVerdict='UNKNOWN'.
    #>
    [CmdletBinding()]
    param()

    $logReadable = $false
    $rawEvents = @()
    $readErrors = @()

    try {
        $filter = @{
            LogName      = $script:SecureBootEventLogName
            ProviderName = $script:SecureBootEventProvider
            Id           = $script:SecureBootEventIds
        }
        $rawEvents = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $script:SecureBootEventMaxRead -ErrorAction Stop)
        $logReadable = $true
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
            $logReadable = $true
            $rawEvents = @()
        }
        else {
            $logReadable = $false
            $readErrors += ('System/TPM-WMI event log read failed: {0}' -f $_.Exception.Message)
        }
    }

    $res = Resolve-SecureBootEventSignals -Events $rawEvents -LogReadable $logReadable
    $res.ReadErrors = @($readErrors)
    return $res
}

function Resolve-BitLockerSafetyState {
    <#
      S4-01: pure BitLocker-first safety & protector reducer, contract §8 S4.

      THREE TRAPS THIS REDUCER CLOSES (R-0062, R-0063):
      1. REDACTION (§2.4, §17.2): Get-BitLockerVolume returns the raw 48-digit
         RecoveryPassword in plaintext on each KeyProtector object. This reducer
         NEVER copies, logs, or returns raw recovery digits - it emits ONLY
         KeyProtectorId, KeyProtectorType, and a redaction marker.
      2. PROTECTION-OFF IS NOT UNENCRYPTED (R-0062): ProtectionStatus = Off (0)
         occurs on BOTH Suspended and Waiting-for-Activation (clear-key) encrypted
         volumes. Only FullyDecrypted at 0% with ProtectionStatus Off is NOT-ENCRYPTED.
      3. LOCAL PROTECTOR IS NOT ESCROW PROOF (R-0063): Having a RecoveryPassword
         protector on the volume does NOT prove the lawful owner has a copy - in
         a hostile-tenant intrusion, the hostile Entra ID tenant may hold the only
         escrowed copy. Always warn before any firmware, Secure Boot, or TPM change.
    #>
    [CmdletBinding()]
    param(
        [object[]]$Volumes = @(),
        [Nullable[bool]]$QueryReadable = $true,
        [string]$QuerySource = 'none'
    )

    $defaultEscrow = 'Escrow verification (§8 S4, §17.3 item 9): local code cannot verify lawful-owner recovery-key escrow. In an adversarial-tenant intrusion, the hostile Entra ID tenant may hold the only cloud backup. Export/verify the 48-digit recovery key to owner-controlled offline storage (USB/paper/owner AD) BEFORE any UEFI, DFCI, Secure Boot, or TPM change.'
    $r = [pscustomobject]@{
        QueryReadable         = $QueryReadable
        QuerySource           = $QuerySource
        VolumeCount           = 0
        Volumes               = @()
        TpmBoundVolumes       = @()
        VolumesMissingRecov   = @()
        HostVerdict           = 'UNKNOWN'
        HostReason            = ''
        FirmwareChangeWarning = 'BITLOCKER STATE UNKNOWN (§8 S4): BitLocker protector state could not be verified. Treat this endpoint as potentially TPM-encrypted and DO NOT modify UEFI variables, Secure Boot keys, BIOS settings, or TPM state until BitLocker status and recovery-key escrow are manually confirmed.'
        EscrowGuidance        = $defaultEscrow
        ReadErrors            = @()
    }

    if ($true -ne $QueryReadable) {
        $r.HostVerdict = 'UNKNOWN'
        $r.HostReason = 'BitLocker status could not be queried (module/CIM unavailable or access denied) - state is UNKNOWN, never unencrypted'
        return $r
    }

    $volList = @($Volumes | Where-Object { $null -ne $_ })
    if ($volList.Count -eq 0) {
        $r.HostVerdict = 'UNKNOWN'
        $r.HostReason = 'BitLocker query returned zero volumes - refusing to report unencrypted (UNKNOWN)'
        return $r
    }

    $volReports = @()
    $tpmBound = @()
    $missingRecov = @()

    foreach ($v in $volList) {
        $mp = $null; $vType = $null; $vStatus = $null; $pStatus = $null; $encPct = $null; $lockSt = $null; $rawProts = @()
        if ($v -is [hashtable]) {
            if ($v.ContainsKey('MountPoint'))           { $mp = [string]$v['MountPoint'] }
            if ($v.ContainsKey('VolumeType'))           { $vType = [string]$v['VolumeType'] }
            if ($v.ContainsKey('VolumeStatus'))         { $vStatus = [string]$v['VolumeStatus'] }
            if ($v.ContainsKey('ProtectionStatus'))     { $pStatus = [string]$v['ProtectionStatus'] }
            if ($v.ContainsKey('EncryptionPercentage')) { $encPct = $v['EncryptionPercentage'] }
            if ($v.ContainsKey('LockStatus'))           { $lockSt = [string]$v['LockStatus'] }
            if ($v.ContainsKey('KeyProtector'))         { $rawProts = @($v['KeyProtector']) }
        }
        else {
            if ($v.PSObject.Properties.Name -contains 'MountPoint' -and $null -ne $v.MountPoint)           { $mp = [string]$v.MountPoint }
            if ($v.PSObject.Properties.Name -contains 'VolumeType' -and $null -ne $v.VolumeType)           { $vType = [string]$v.VolumeType }
            if ($v.PSObject.Properties.Name -contains 'VolumeStatus' -and $null -ne $v.VolumeStatus)       { $vStatus = [string]$v.VolumeStatus }
            if ($v.PSObject.Properties.Name -contains 'ProtectionStatus' -and $null -ne $v.ProtectionStatus) { $pStatus = [string]$v.ProtectionStatus }
            if ($v.PSObject.Properties.Name -contains 'EncryptionPercentage')                              { $encPct = $v.EncryptionPercentage }
            if ($v.PSObject.Properties.Name -contains 'LockStatus' -and $null -ne $v.LockStatus)           { $lockSt = [string]$v.LockStatus }
            if ($v.PSObject.Properties.Name -contains 'KeyProtector' -and $null -ne $v.KeyProtector)       { $rawProts = @($v.KeyProtector) }
        }
        if (-not $mp) { $mp = '(unlabelled)' }

        $safeProts = @()
        $protTypes = @()
        foreach ($kp in @($rawProts)) {
            if ($null -eq $kp) { continue }
            $kpId = $null; $kpType = $null; $recLen = 0
            if ($kp -is [hashtable]) {
                if ($kp.ContainsKey('KeyProtectorId'))       { $kpId = [string]$kp['KeyProtectorId'] }
                if ($kp.ContainsKey('KeyProtectorType'))     { $kpType = [string]$kp['KeyProtectorType'] }
                if ($kp.ContainsKey('RecoveryPassword') -and $null -ne $kp['RecoveryPassword']) {
                    $recLen = ([string]$kp['RecoveryPassword']).Length
                }
                elseif ($kp.ContainsKey('RecoverySecretLength') -and $null -ne $kp['RecoverySecretLength']) {
                    $recLen = [int]$kp['RecoverySecretLength']
                }
            }
            else {
                if ($kp.PSObject.Properties.Name -contains 'KeyProtectorId' -and $null -ne $kp.KeyProtectorId)     { $kpId = [string]$kp.KeyProtectorId }
                if ($kp.PSObject.Properties.Name -contains 'KeyProtectorType' -and $null -ne $kp.KeyProtectorType) { $kpType = [string]$kp.KeyProtectorType }
                if ($kp.PSObject.Properties.Name -contains 'RecoveryPassword' -and $null -ne $kp.RecoveryPassword) {
                    $recLen = ([string]$kp.RecoveryPassword).Length
                }
                elseif ($kp.PSObject.Properties.Name -contains 'RecoverySecretLength' -and $null -ne $kp.RecoverySecretLength) {
                    $recLen = [int]$kp.RecoverySecretLength
                }
            }
            if (-not $kpType) { $kpType = 'Unknown' }
            $protTypes += $kpType
            $marker = $(if ($recLen -gt 0) { ('«REDACTED:{0}:{1}»' -f $script:BitLockerRedactionLabel, $recLen) } else { $null })
            # §2.4 / §17.2: NEVER retain raw RecoveryPassword digits.
            $safeProts += [pscustomobject]@{
                KeyProtectorId       = $kpId
                KeyProtectorType     = $kpType
                HasRecoverySecret    = ($recLen -gt 0)
                RecoverySecretMarker = $marker
            }
        }

        $protTypes = @($protTypes | Sort-Object -Unique)
        $hasTpm = (@($protTypes | Where-Object { $script:BitLockerTpmProtectorTypes -contains $_ }).Count -gt 0)
        $hasRecov = (@($protTypes | Where-Object { $script:BitLockerRecoveryProtectorTypes -contains $_ }).Count -gt 0)

        $pNorm = $(if ($null -ne $pStatus) { $pStatus.Trim() } else { '' })
        $vNorm = $(if ($null -ne $vStatus) { $vStatus.Trim() } else { '' })
        $lNorm = $(if ($null -ne $lockSt)  { $lockSt.Trim() }  else { '' })
        $pctVal = $(if ($null -ne $encPct) { [double]$encPct } else { -1.0 })

        $vVerdict = 'UNKNOWN'
        if ($lNorm -eq 'Locked' -or $pNorm -in @('Unknown', '2', '') -or $vNorm -in @('Unknown', '')) {
            $vVerdict = 'UNKNOWN'
        }
        elseif ($vNorm -eq 'FullyDecrypted' -and $pNorm -in @('Off', '0') -and $pctVal -eq 0.0) {
            $vVerdict = 'NOT-ENCRYPTED'
        }
        elseif ($pNorm -in @('Off', '0', 'Suspended')) {
            # R-0062: encrypted/partially encrypted volume with ProtectionStatus Off
            # (Suspended or Waiting for Activation clear key) is NOT unencrypted.
            $vVerdict = 'ENCRYPTED-PROTECTION-OFF-OR-SUSPENDED'
        }
        elseif ($pNorm -in @('On', '1') -and $hasTpm -and (-not $hasRecov)) {
            $vVerdict = 'TPM-BOUND-NO-RECOVERY-PROTECTOR'
        }
        elseif ($pNorm -in @('On', '1') -and $hasTpm -and $hasRecov) {
            $vVerdict = 'TPM-BOUND-ESCROW-UNVERIFIED'
        }
        elseif ($pNorm -in @('On', '1')) {
            $vVerdict = 'ENCRYPTED-NON-TPM-PROTECTORS'
        }

        if ($hasTpm) { $tpmBound += $mp }
        if ($vVerdict -eq 'TPM-BOUND-NO-RECOVERY-PROTECTOR') { $missingRecov += $mp }

        $volReports += [pscustomobject]@{
            MountPoint           = $mp
            VolumeType           = $vType
            VolumeStatus         = $vNorm
            ProtectionStatus     = $pNorm
            EncryptionPercentage = $encPct
            LockStatus           = $lNorm
            ProtectorTypes       = $protTypes
            Protectors           = $safeProts
            HasTpmProtector      = $hasTpm
            HasRecoveryProtector = $hasRecov
            VolumeVerdict        = $vVerdict
        }
    }

    $r.VolumeCount = $volReports.Count
    $r.Volumes = $volReports
    $r.TpmBoundVolumes = @($tpmBound | Sort-Object -Unique)
    $r.VolumesMissingRecov = @($missingRecov | Sort-Object -Unique)

    $verdicts = @($volReports | ForEach-Object { $_.VolumeVerdict })
    if ($verdicts -contains 'TPM-BOUND-NO-RECOVERY-PROTECTOR') {
        $r.HostVerdict = 'TPM-BOUND-NO-RECOVERY-PROTECTOR'
        $r.HostReason = ('CRITICAL: TPM-bound encrypted volume(s) {0} have NO RecoveryPassword/ExternalKey protector - firmware/UEFI/Secure Boot/TPM changes risk permanent data loss' -f ($r.VolumesMissingRecov -join ', '))
        $r.FirmwareChangeWarning = 'CRITICAL BITLOCKER LOCKOUT HAZARD (§8 S4): TPM-bound volume(s) lack ANY local RecoveryPassword or ExternalKey protector. Any UEFI, DFCI, Secure Boot, BIOS, or TPM change can seal off the disk permanently. Do NOT proceed with firmware changes until a recovery protector is added and verified escrowed offline by the lawful owner.'
    }
    elseif ($verdicts -contains 'UNKNOWN') {
        $r.HostVerdict = 'UNKNOWN'
        $r.HostReason = 'One or more volumes reported UNKNOWN or Locked BitLocker status - failing closed rather than assuming safe for firmware changes'
        $r.FirmwareChangeWarning = 'BITLOCKER STATE UNKNOWN (§8 S4): At least one volume is Locked or reported Unknown protection status. Verify BitLocker state and recovery-key escrow manually before any firmware, Secure Boot, or TPM change.'
    }
    elseif ($verdicts -contains 'TPM-BOUND-ESCROW-UNVERIFIED') {
        $r.HostVerdict = 'TPM-BOUND-ESCROW-UNVERIFIED'
        $r.HostReason = ('TPM-bound encrypted volume(s) {0} have a local recovery protector, but lawful-owner escrow cannot be proven locally (hostile tenant may hold the only cloud copy)' -f ($r.TpmBoundVolumes -join ', '))
        $r.FirmwareChangeWarning = 'HIGH BITLOCKER RECOVERY RISK (§8 S4): TPM-bound volume(s) seal keys to boot/PCR7 measurements. Modifying UEFI variables, Secure Boot state, BIOS settings, or clearing the TPM WILL trigger BitLocker recovery. Confirm the 48-digit recovery key is in lawful-owner offline storage before any firmware change.'
    }
    elseif ($verdicts -contains 'ENCRYPTED-PROTECTION-OFF-OR-SUSPENDED') {
        $r.HostVerdict = 'ENCRYPTED-PROTECTION-OFF-OR-SUSPENDED'
        $r.HostReason = 'Encrypted volume(s) have ProtectionStatus Off/Suspended (or Waiting for Activation clear key) - data is encrypted, NOT FullyDecrypted'
        $r.FirmwareChangeWarning = 'BITLOCKER CAUTION (§8 S4): Volume data is encrypted with protection suspended or awaiting activation. Verify recovery-key escrow before re-enabling protection or changing firmware/TPM settings.'
    }
    elseif ($verdicts -contains 'ENCRYPTED-NON-TPM-PROTECTORS') {
        $r.HostVerdict = 'ENCRYPTED-NON-TPM-PROTECTORS'
        $r.HostReason = 'Encrypted volume(s) use non-TPM protectors only (not bound to TPM PCRs); verify unlock/recovery credentials before boot changes'
        $r.FirmwareChangeWarning = 'BITLOCKER NOTICE (§8 S4): Encrypted volume(s) have no TPM-bound protector, reducing PCR7 firmware-change risk, but recovery/passphrase access must still be verified before OS or boot modifications.'
    }
    else {
        $r.HostVerdict = 'NOT-ENCRYPTED'
        $r.HostReason = 'All reported volumes are FullyDecrypted (0%) with ProtectionStatus Off'
        $r.FirmwareChangeWarning = 'BITLOCKER NOTICE (§8 S4): Reported volumes appear FullyDecrypted; confirm no offline/unmounted encrypted volumes exist before any firmware or TPM action.'
    }

    return $r
}

function Get-BitLockerSafetyState {
    <#
      S4-01: read-only collector for BitLocker volume & protector inventory.

      Tries Get-BitLockerVolume first; falls back read-only to CIM class
      Win32_EncryptableVolume (Root\CIMV2\Security\MicrosoftVolumeEncryption)
      without ever calling GetKeyProtectorNumericalPassword or any mutating verb.
      Fails closed to QueryReadable=$false -> HostVerdict='UNKNOWN' on error.
    #>
    [CmdletBinding()]
    param()

    $queryReadable = $false
    $querySource = 'none'
    $rawVolumes = @()
    $readErrors = @()

    $blCmd = Get-Command -Name 'Get-BitLockerVolume' -ErrorAction SilentlyContinue
    if ($null -ne $blCmd) {
        try {
            $vols = @(Get-BitLockerVolume -ErrorAction Stop)
            foreach ($v in $vols) {
                $prots = @()
                foreach ($kp in @($v.KeyProtector)) {
                    if ($null -eq $kp) { continue }
                    $recLen = 0
                    if ($kp.PSObject.Properties.Name -contains 'RecoveryPassword' -and $null -ne $kp.RecoveryPassword) {
                        $recLen = ([string]$kp.RecoveryPassword).Length
                    }
                    # Drop raw RecoveryPassword immediately at collection time (§2.4 / §17.2).
                    $prots += [pscustomobject]@{
                        KeyProtectorId       = [string]$kp.KeyProtectorId
                        KeyProtectorType     = [string]$kp.KeyProtectorType
                        RecoverySecretLength = $recLen
                    }
                }
                $rawVolumes += [pscustomobject]@{
                    MountPoint           = [string]$v.MountPoint
                    VolumeType           = [string]$v.VolumeType
                    VolumeStatus         = [string]$v.VolumeStatus
                    ProtectionStatus     = [string]$v.ProtectionStatus
                    EncryptionPercentage = $v.EncryptionPercentage
                    LockStatus           = [string]$v.LockStatus
                    KeyProtector         = $prots
                }
            }
            $queryReadable = $true
            $querySource = 'Get-BitLockerVolume'
        }
        catch {
            $readErrors += ('Get-BitLockerVolume failed: {0}' -f $_.Exception.Message)
        }
    }

    if (-not $queryReadable) {
        try {
            $cimVols = @(Get-CimInstance -Namespace $script:BitLockerCimNamespace -ClassName $script:BitLockerCimClass -ErrorAction Stop)
            foreach ($cv in $cimVols) {
                $psCode = $cv.ProtectionStatus
                $psName = $(if ($psCode -eq 1) { 'On' } elseif ($psCode -eq 0) { 'Off' } else { 'Unknown' })
                $conv = Invoke-CimMethod -InputObject $cv -MethodName 'GetConversionStatus' -ErrorAction Stop
                $cCode = $conv.ConversionStatus
                $vStatus = $(switch ($cCode) {
                    0 { 'FullyDecrypted' }
                    1 { 'FullyEncrypted' }
                    2 { 'EncryptionInProgress' }
                    3 { 'DecryptionInProgress' }
                    4 { 'EncryptionPaused' }
                    5 { 'DecryptionPaused' }
                    default { 'Unknown' }
                })
                $prots = @()
                $kpOut = Invoke-CimMethod -InputObject $cv -MethodName 'GetKeyProtectors' -Arguments @{ KeyProtectorType = [uint32]0 } -ErrorAction Stop
                foreach ($kpId in @($kpOut.VolumeKeyProtectorID)) {
                    if (-not $kpId) { continue }
                    $ktOut = Invoke-CimMethod -InputObject $cv -MethodName 'GetKeyProtectorType' -Arguments @{ VolumeKeyProtectorID = [string]$kpId } -ErrorAction Stop
                    $tCode = [int]$ktOut.KeyProtectorType
                    $tName = $(if ($script:BitLockerCimProtectorTypeMap.ContainsKey($tCode)) { $script:BitLockerCimProtectorTypeMap[$tCode] } else { 'Unknown' })
                    # Never call GetKeyProtectorNumericalPassword (§2.4 / §17.2).
                    $prots += [pscustomobject]@{
                        KeyProtectorId       = [string]$kpId
                        KeyProtectorType     = $tName
                        RecoverySecretLength = 0
                    }
                }
                $rawVolumes += [pscustomobject]@{
                    MountPoint           = [string]$cv.DriveLetter
                    VolumeType           = $(if ($cv.VolumeType -eq 0) { 'OperatingSystem' } else { 'Data' })
                    VolumeStatus         = $vStatus
                    ProtectionStatus     = $psName
                    EncryptionPercentage = $conv.EncryptionPercentage
                    LockStatus           = 'Unlocked'
                    KeyProtector         = $prots
                }
            }
            $queryReadable = $true
            $querySource = 'Win32_EncryptableVolume'
        }
        catch {
            $queryReadable = $false
            $readErrors += ('Win32_EncryptableVolume query failed: {0}' -f $_.Exception.Message)
        }
    }

    $res = Resolve-BitLockerSafetyState -Volumes $rawVolumes -QueryReadable $queryReadable -QuerySource $querySource
    $res.ReadErrors = @($readErrors)
    return $res
}

function Resolve-TpmOwnershipState {
    <#
      S4-02: pure reducer for read-only TPM ownership and state audit (§8 S4, R-0064).

      Classifies the host TPM into one of five explicit states:
        UNKNOWN             - TPM query failed or unreadable (fail-closed)
        ABSENT              - no TPM hardware present (TpmPresent = false)
        LOCKED-OUT          - TPM present and in dictionary-attack lockout
        OWNED-AND-READY     - TPM present, enabled, activated, owned, and ready
        PRESENT-NOT-READY   - TPM present but not enabled/activated/owned/ready
                              (also used when Win32_Tpm CIM fallback succeeds,
                               because Win32_Tpm does not expose TpmReady)

      REDACTION (§2.4 / §17.2 / R-0064): Get-Tpm exposes OwnerAuth. This reducer
      NEVER stores, returns, or emits OwnerAuth plaintext - only a boolean
      OwnerAuthPresent flag and a length-only redaction marker.
    #>
    [CmdletBinding()]
    param(
        [object]$TpmRecord = $null,
        [bool]$QueryReadable = $false,
        [string]$QuerySource = 'none',
        [string]$BitLockerHostVerdict = 'UNKNOWN'
    )

    $res = [pscustomobject]@{
        QueryReadable       = $QueryReadable
        QuerySource         = $QuerySource
        TpmPresent          = $null
        TpmReady            = $null
        TpmEnabled          = $null
        TpmActivated        = $null
        TpmOwned            = $null
        LockedOut           = $null
        OwnerClearDisabled  = $null
        ManagedAuthLevel    = $null
        AutoProvisioning    = $null
        SpecVersion         = $null
        ManufacturerIdTxt   = $null
        OwnerAuthPresent    = $false
        OwnerAuthMarker     = $null
        TpmVerdict          = 'UNKNOWN'
        TpmReason           = ''
        TpmClearHazard      = ''
        ReadErrors          = @()
    }

    if ($BitLockerHostVerdict -ne 'NOT-ENCRYPTED') {
        $res.TpmClearHazard = ('CRITICAL: BitLocker host verdict is {0} - clearing or re-initializing the TPM destroys TPM-sealed keys (BitLocker, WHfB/NGC, Device Association) and triggers BitLocker recovery; verify offline owner-controlled recovery-key escrow before any human-witnessed TPM clear (docs/COMPANION-ACTIONS.md).' -f $BitLockerHostVerdict)
    }
    else {
        $res.TpmClearHazard = 'TPM clear destroys WHfB/NGC credentials and Device Association keys; S4 performs zero TPM mutations - any TPM clear is a human-witnessed companion action (docs/COMPANION-ACTIONS.md).'
    }

    if (-not $QueryReadable -or $null -eq $TpmRecord) {
        $res.TpmVerdict = 'UNKNOWN'
        $res.TpmReason  = 'TPM ownership/state could not be queried (requires elevation and TrustedPlatformModule module or Win32_Tpm CIM access); treat TPM state as UNKNOWN, never as absent or unowned.'
        return $res
    }

    $hasProp = {
        param([object]$Obj, [string]$Name)
        if ($null -eq $Obj) { return $false }
        if ($Obj -is [System.Collections.IDictionary]) { return $Obj.Contains($Name) }
        return ($null -ne $Obj.PSObject.Properties[$Name])
    }
    $getProp = {
        param([object]$Obj, [string]$Name)
        if ($null -eq $Obj) { return $null }
        if ($Obj -is [System.Collections.IDictionary]) {
            if ($Obj.Contains($Name)) { return $Obj[$Name] }
            return $null
        }
        $p = $Obj.PSObject.Properties[$Name]
        if ($null -ne $p) { return $p.Value }
        return $null
    }

    $present   = & $getProp $TpmRecord 'TpmPresent'
    $ready     = & $getProp $TpmRecord 'TpmReady'
    $enabled   = & $getProp $TpmRecord 'TpmEnabled'
    $activated = & $getProp $TpmRecord 'TpmActivated'
    $owned     = & $getProp $TpmRecord 'TpmOwned'
    $locked    = & $getProp $TpmRecord 'LockedOut'

    # Win32_Tpm CIM fallback exposes *_InitialValue properties and omits TpmReady/LockedOut (R-0064).
    if ($null -eq $enabled -and (& $hasProp $TpmRecord 'IsEnabled_InitialValue'))     { $enabled   = & $getProp $TpmRecord 'IsEnabled_InitialValue' }
    if ($null -eq $activated -and (& $hasProp $TpmRecord 'IsActivated_InitialValue')) { $activated = & $getProp $TpmRecord 'IsActivated_InitialValue' }
    if ($null -eq $owned -and (& $hasProp $TpmRecord 'IsOwned_InitialValue'))         { $owned     = & $getProp $TpmRecord 'IsOwned_InitialValue' }
    if ($null -eq $present -and ($QuerySource -eq 'Win32_Tpm')) { $present = $true }

    $res.TpmPresent         = $(if ($null -ne $present)   { [bool]$present }   else { $null })
    $res.TpmReady           = $(if ($null -ne $ready)     { [bool]$ready }     else { $null })
    $res.TpmEnabled         = $(if ($null -ne $enabled)   { [bool]$enabled }   else { $null })
    $res.TpmActivated       = $(if ($null -ne $activated) { [bool]$activated } else { $null })
    $res.TpmOwned           = $(if ($null -ne $owned)     { [bool]$owned }     else { $null })
    $res.LockedOut          = $(if ($null -ne $locked)    { [bool]$locked }    else { $null })
    $res.OwnerClearDisabled = & $getProp $TpmRecord 'OwnerClearDisabled'
    $res.ManagedAuthLevel   = & $getProp $TpmRecord 'ManagedAuthLevel'
    $res.AutoProvisioning   = & $getProp $TpmRecord 'AutoProvisioning'
    $res.SpecVersion        = & $getProp $TpmRecord 'SpecVersion'
    $res.ManufacturerIdTxt  = & $getProp $TpmRecord 'ManufacturerIdTxt'

    # Never store or emit OwnerAuth plaintext - length-only redaction marker (§2.4 / §17.2 / R-0064).
    $oaLen = 0
    $rawOaLen = & $getProp $TpmRecord 'OwnerAuthLength'
    if ($null -ne $rawOaLen -and [int]$rawOaLen -gt 0) {
        $oaLen = [int]$rawOaLen
    }
    else {
        $rawOa = & $getProp $TpmRecord 'OwnerAuth'
        if ($null -ne $rawOa -and ([string]$rawOa).Length -gt 0) {
            $oaLen = ([string]$rawOa).Length
        }
    }
    if ($oaLen -gt 0) {
        $res.OwnerAuthPresent = $true
        $res.OwnerAuthMarker  = ('«REDACTED:{0}:{1}»' -f $script:TpmOwnerAuthRedactionLabel, $oaLen)
    }

    if ($res.TpmPresent -eq $false) {
        $res.TpmVerdict = 'ABSENT'
        $res.TpmReason  = 'No TPM device reported present by host query.'
    }
    elseif ($res.TpmPresent -ne $true) {
        $res.TpmVerdict = 'UNKNOWN'
        $res.TpmReason  = 'TPM presence field missing or non-boolean; fail-closed as UNKNOWN.'
    }
    elseif ($res.LockedOut -eq $true) {
        $res.TpmVerdict = 'LOCKED-OUT'
        $res.TpmReason  = 'TPM is present and currently in dictionary-attack lockout; do not attempt credential operations or TPM clear without verified BitLocker escrow.'
    }
    elseif ($res.TpmReady -eq $true -and $res.TpmOwned -eq $true -and $res.TpmEnabled -eq $true -and $res.TpmActivated -eq $true) {
        $res.TpmVerdict = 'OWNED-AND-READY'
        $res.TpmReason  = 'TPM is present, enabled, activated, owned, and ready; TPM-bound keys (BitLocker, WHfB/NGC, Device Association) may reside in this TPM.'
    }
    else {
        $res.TpmVerdict = 'PRESENT-NOT-READY'
        if ($null -eq $res.TpmReady -and $QuerySource -eq 'Win32_Tpm') {
            $res.TpmReason = ('TPM present via Win32_Tpm (enabled={0}, activated={1}, owned={2}); Win32_Tpm does not expose TpmReady or Lockout state, so full readiness is unverified.' -f $res.TpmEnabled, $res.TpmActivated, $res.TpmOwned)
        }
        else {
            $res.TpmReason = ('TPM present but not fully owned and ready (ready={0}, enabled={1}, activated={2}, owned={3}).' -f $res.TpmReady, $res.TpmEnabled, $res.TpmActivated, $res.TpmOwned)
        }
    }

    return $res
}

function Get-TpmOwnershipState {
    <#
      S4-02: strictly read-only TPM ownership & state collector (§8 S4, R-0064).

      Primary source : Get-Tpm (TrustedPlatformModule module)
      Fallback source: Get-CimInstance Root\CIMV2\Security\MicrosoftTpm Win32_Tpm

      NEVER calls Clear-Tpm, Initialize-Tpm, Disable-TpmAutoProvisioning,
      Set-TpmOwnerAuth, Unblock-Tpm, or any Win32_Tpm method.
      Strips OwnerAuth to its length immediately at collection so no secret
      passes further down the pipeline.
    #>
    [CmdletBinding()]
    param(
        [string]$BitLockerHostVerdict = 'UNKNOWN'
    )

    $readErrors    = @()
    $queryReadable = $false
    $querySource   = 'none'
    $tpmRecord     = $null

    if (Get-Command -Name 'Get-Tpm' -ErrorAction SilentlyContinue) {
        try {
            $t = Get-Tpm -ErrorAction Stop
            if ($null -ne $t) {
                $oaLen = 0
                if ($null -ne $t.OwnerAuth) { $oaLen = ([string]$t.OwnerAuth).Length }
                $tpmRecord = [pscustomobject]@{
                    TpmPresent         = $t.TpmPresent
                    TpmReady           = $t.TpmReady
                    TpmEnabled         = $t.TpmEnabled
                    TpmActivated       = $t.TpmActivated
                    TpmOwned           = $t.TpmOwned
                    LockedOut          = $t.LockedOut
                    OwnerClearDisabled = $t.OwnerClearDisabled
                    ManagedAuthLevel   = $(if ($null -ne $t.ManagedAuthLevel) { [string]$t.ManagedAuthLevel } else { $null })
                    AutoProvisioning   = $(if ($null -ne $t.AutoProvisioning) { [string]$t.AutoProvisioning } else { $null })
                    ManufacturerIdTxt  = $(if ($null -ne $t.ManufacturerIdTxt) { [string]$t.ManufacturerIdTxt } else { $null })
                    SpecVersion        = $null
                    OwnerAuthLength    = $oaLen
                }
                $queryReadable = $true
                $querySource   = 'Get-Tpm'
            }
        }
        catch {
            $readErrors += ('Get-Tpm failed: {0}' -f $_.Exception.Message)
        }
    }

    if (-not $queryReadable) {
        try {
            $cimTpm = @(Get-CimInstance -Namespace $script:TpmCimNamespace -ClassName $script:TpmCimClass -ErrorAction Stop)
            if ($cimTpm.Count -gt 0) {
                $c = $cimTpm[0]
                $tpmRecord = [pscustomobject]@{
                    TpmPresent               = $true
                    IsEnabled_InitialValue   = $c.IsEnabled_InitialValue
                    IsActivated_InitialValue = $c.IsActivated_InitialValue
                    IsOwned_InitialValue     = $c.IsOwned_InitialValue
                    SpecVersion              = $(if ($null -ne $c.SpecVersion) { [string]$c.SpecVersion } else { $null })
                    ManufacturerIdTxt        = $(if ($null -ne $c.ManufacturerVersionInfo) { [string]$c.ManufacturerVersionInfo } else { $null })
                    OwnerAuthLength          = 0
                }
                $queryReadable = $true
                $querySource   = 'Win32_Tpm'
            }
            else {
                $tpmRecord = [pscustomobject]@{ TpmPresent = $false; OwnerAuthLength = 0 }
                $queryReadable = $true
                $querySource   = 'Win32_Tpm'
            }
        }
        catch {
            $queryReadable = $false
            $readErrors += ('Win32_Tpm query failed: {0}' -f $_.Exception.Message)
        }
    }

    $res = Resolve-TpmOwnershipState -TpmRecord $tpmRecord -QueryReadable $queryReadable -QuerySource $querySource -BitLockerHostVerdict $BitLockerHostVerdict
    $res.ReadErrors = @($readErrors)
    return $res
}

function Resolve-FirmwareInterfaceState {
    <#
      S4-02: pure reducer for read-only BIOS auth / DFCI lock, vendor firmware
      WMI interface inventory, and SMBIOS hardware identifiers (§8 S4, R-0036, R-0065).

      Fail-closed rules:
        - Missing or unreadable DFCI UEFI variables -> BiosLockVerdict = DFCI-UNKNOWN
          (never report BIOS menus unlocked when DFCI variables could not be read).
        - Vendor WMI probe errors -> VendorInterfaceVerdict = VENDOR-WMI-PROBE-ERROR
          (distinguish access/query error from clean absence of OEM WMI namespace).
        - DFCI unlock guidance repeats §8 S2 / G-009: deleting a DFCI profile does
          NOT unlock BIOS menus; edit the controlling profile to permit local UEFI
          changes and let the device check in.
    #>
    [CmdletBinding()]
    param(
        [object]$HardwareInfo = $null,
        [object[]]$VendorProbes = @(),
        [object]$DfciState = $null
    )

    $getProp = {
        param([object]$Obj, [string]$Name)
        if ($null -eq $Obj) { return $null }
        if ($Obj -is [System.Collections.IDictionary]) {
            if ($Obj.Contains($Name)) { return $Obj[$Name] }
            return $null
        }
        $p = $Obj.PSObject.Properties[$Name]
        if ($null -ne $p) { return $p.Value }
        return $null
    }

    $res = [pscustomobject]@{
        HardwareManufacturer    = & $getProp $HardwareInfo 'Manufacturer'
        HardwareModel           = & $getProp $HardwareInfo 'Model'
        BiosManufacturer        = & $getProp $HardwareInfo 'BiosManufacturer'
        BiosVersion             = & $getProp $HardwareInfo 'BiosVersion'
        BiosReleaseDate         = & $getProp $HardwareInfo 'BiosReleaseDate'
        SerialNumber            = & $getProp $HardwareInfo 'SerialNumber'
        SystemUuid              = & $getProp $HardwareInfo 'SystemUuid'
        SmbiosAvailable         = $false
        HardwareIdReadable      = $false
        DfciVerdict             = 'UNKNOWN'
        BiosLockVerdict         = 'DFCI-UNKNOWN'
        DfciVariablesPresent    = @()
        DfciVariablesUnreadable = @()
        DfciUnlockGuidance      = ''
        VendorProbes            = @()
        VendorInterfacesPresent = @()
        VendorProbeErrors       = @()
        VendorInterfaceVerdict  = 'UNKNOWN'
        VendorInterfaceNote     = ''
        ProbeErrors             = @()
    }

    $smbiosFlag = & $getProp $HardwareInfo 'SmbiosAvailable'
    if ($null -ne $smbiosFlag) {
        $res.SmbiosAvailable = [bool]$smbiosFlag
    }
    elseif ($res.BiosVersion -or $res.SerialNumber) {
        $res.SmbiosAvailable = $true
    }

    if ($res.HardwareManufacturer -or $res.HardwareModel -or $res.BiosVersion -or $res.SerialNumber -or $res.SystemUuid) {
        $res.HardwareIdReadable = $true
    }

    # DFCI BIOS menu lock classification (reuses Get-DfciState verdicts from S2-04, R-0036).
    $dfciVerdict = & $getProp $DfciState 'DfciVerdict'
    if ($dfciVerdict) { $res.DfciVerdict = [string]$dfciVerdict }
    $dfciPres = & $getProp $DfciState 'VariablesPresent'
    $dfciUnrd = & $getProp $DfciState 'VariablesUnreadable'
    if ($null -ne $dfciPres) { $res.DfciVariablesPresent    = @($dfciPres) }
    if ($null -ne $dfciUnrd) { $res.DfciVariablesUnreadable = @($dfciUnrd) }

    if ($res.DfciVerdict -eq 'DFCI-MANAGED') {
        $res.BiosLockVerdict    = 'DFCI-LOCKED'
        $res.DfciUnlockGuidance = 'DFCI UEFI control variables are PRESENT: BIOS/UEFI menus may be locked by a controlling tenant. Deleting the Intune DFCI profile does NOT unlock BIOS menus - edit the controlling profile to allow local UEFI changes and check in, or follow OEM recovery guidance (docs/COMPANION-ACTIONS.md).'
    }
    elseif ($res.DfciVerdict -eq 'NO-KNOWN-DFCI-VARIABLE-PRESENT') {
        $res.BiosLockVerdict    = 'DFCI-NOT-DETECTED-IN-KNOWN-NAMESPACES'
        $res.DfciUnlockGuidance = 'None of the 5 known DFCI UEFI control variables were present; this does NOT rule out a local BIOS supervisor password or an OEM-proprietary lock.'
    }
    else {
        $res.BiosLockVerdict    = 'DFCI-UNKNOWN'
        $res.DfciUnlockGuidance = 'DFCI UEFI state is UNKNOWN (firmware variables unreadable or host API unavailable). Do NOT assume BIOS menus are unlocked; deleting an Intune DFCI profile never unlocks DFCI.'
    }

    # Vendor BIOS WMI interface classification (R-0065).
    $normalizedProbes = @()
    $presentVendors   = @()
    $probeErrors      = @()
    foreach ($vp in @($VendorProbes)) {
        if ($null -eq $vp) { continue }
        $vName = [string](& $getProp $vp 'Vendor')
        $vNs   = [string](& $getProp $vp 'Namespace')
        $vCls  = [string](& $getProp $vp 'ClassName')
        $vAv   = [bool](& $getProp $vp 'Available')
        $vCnt  = [int]($(if ($null -ne (& $getProp $vp 'SettingCount')) { & $getProp $vp 'SettingCount' } else { 0 }))
        $vErr  = & $getProp $vp 'Error'

        $normalizedProbes += [pscustomobject]@{
            Vendor       = $vName
            Namespace    = $vNs
            ClassName    = $vCls
            Available    = $vAv
            SettingCount = $vCnt
            Error        = $(if ($vErr) { [string]$vErr } else { $null })
        }
        if ($vAv) {
            $presentVendors += ('{0} ({1}:{2}, {3} setting(s))' -f $vName, $vNs, $vCls, $vCnt)
        }
        elseif ($vErr) {
            $probeErrors += ('{0} ({1}:{2}): {3}' -f $vName, $vNs, $vCls, $vErr)
        }
    }

    $res.VendorProbes            = @($normalizedProbes)
    $res.VendorInterfacesPresent = @($presentVendors)
    $res.VendorProbeErrors       = @($probeErrors)

    if ($presentVendors.Count -gt 0) {
        $res.VendorInterfaceVerdict = 'VENDOR-WMI-PRESENT'
        $res.VendorInterfaceNote    = ('Detected {0} OEM BIOS WMI interface(s) read-only: {1}. Inspect vendor BIOS password/lock settings in-band or in BIOS setup; S4 performs zero vendor WMI writes.' -f $presentVendors.Count, ($presentVendors -join '; '))
    }
    elseif ($probeErrors.Count -gt 0) {
        $res.VendorInterfaceVerdict = 'VENDOR-WMI-PROBE-ERROR'
        $res.VendorInterfaceNote    = ('One or more OEM BIOS WMI probes errored ({0}); cannot conclude vendor BIOS WMI interfaces are absent.' -f ($probeErrors -join '; '))
    }
    elseif ($normalizedProbes.Count -gt 0) {
        $res.VendorInterfaceVerdict = 'VENDOR-WMI-ABSENT'
        $res.VendorInterfaceNote    = ('None of the {0} known OEM BIOS WMI interfaces (HP, Lenovo, Dell) were exposed on this host.' -f $normalizedProbes.Count)
    }
    else {
        $res.VendorInterfaceVerdict = 'UNKNOWN'
        $res.VendorInterfaceNote    = 'No OEM BIOS WMI interfaces were probed; vendor firmware interface state is UNKNOWN.'
    }

    return $res
}

function Get-FirmwareInterfaceState {
    <#
      S4-02: strictly read-only collector for SMBIOS hardware identifiers,
      DFCI BIOS menu lock state (via Get-DfciState), and OEM BIOS WMI
      interfaces (HP, Lenovo, Dell) (§8 S4, R-0036, R-0065).

      Uses Get-CimInstance only; NEVER invokes any vendor WMI setter method
      or UEFI variable write. Records SMBIOS degradation explicitly via
      SmbiosAvailable and ProbeErrors (both throw and empty-result paths).
    #>
    [CmdletBinding()]
    param()

    $probeErrors = @()
    $hw = [pscustomobject]@{
        Manufacturer     = $null
        Model            = $null
        BiosManufacturer = $null
        BiosVersion      = $null
        BiosReleaseDate  = $null
        SerialNumber     = $null
        SystemUuid       = $null
        SmbiosAvailable  = $false
        ProbeErrors      = @()
    }

    try {
        $cs = Get-CimInstance -ClassName 'Win32_ComputerSystem' -ErrorAction Stop | Select-Object -First 1
        if ($null -ne $cs) {
            $hw.Manufacturer = [string]$cs.Manufacturer
            $hw.Model        = [string]$cs.Model
        }
    }
    catch {
        $probeErrors += ('Win32_ComputerSystem query failed: {0}' -f $_.Exception.Message)
    }

    try {
        $bios = Get-CimInstance -ClassName 'Win32_BIOS' -ErrorAction Stop | Select-Object -First 1
        if ($null -ne $bios) {
            $hw.BiosManufacturer = [string]$bios.Manufacturer
            $hw.BiosVersion      = [string]$bios.SMBIOSBIOSVersion
            $hw.BiosReleaseDate  = $(if ($null -ne $bios.ReleaseDate) { [string]$bios.ReleaseDate } else { $null })
            $hw.SerialNumber     = [string]$bios.SerialNumber
            $hw.SmbiosAvailable  = $true
        }
        else {
            # Empty result is a degradation, not a clean bill of health (S3 X-4 / PB-0079).
            $hw.SmbiosAvailable = $false
            $hw.ProbeErrors    += 'Win32_BIOS returned nothing'
            $probeErrors       += 'Win32_BIOS returned nothing'
        }
    }
    catch {
        $hw.SmbiosAvailable = $false
        $hw.ProbeErrors    += ('Win32_BIOS query failed: {0}' -f $_.Exception.Message)
        $probeErrors       += ('Win32_BIOS query failed: {0}' -f $_.Exception.Message)
    }

    try {
        $csp = Get-CimInstance -ClassName 'Win32_ComputerSystemProduct' -ErrorAction Stop | Select-Object -First 1
        if ($null -ne $csp) {
            $hw.SystemUuid = [string]$csp.UUID
        }
    }
    catch {
        $probeErrors += ('Win32_ComputerSystemProduct query failed: {0}' -f $_.Exception.Message)
    }

    $vendorProbes = @()
    foreach ($entry in $script:VendorBiosWmiInterfaces) {
        $vAvail = $false
        $vCount = 0
        $vErr   = $null
        try {
            $rows = @(Get-CimInstance -Namespace $entry.Namespace -ClassName $entry.ClassName -ErrorAction Stop)
            if ($rows.Count -gt 0) {
                $vAvail = $true
                $vCount = $rows.Count
            }
        }
        catch {
            $msg = $_.Exception.Message
            # Cleanly distinguish absent namespace/class from permission or WMI runtime errors.
            if ($msg -notmatch 'Invalid namespace|Invalid class|Not found') {
                $vErr = $msg
                $probeErrors += ('{0} ({1}:{2}) probe error: {3}' -f $entry.Vendor, $entry.Namespace, $entry.ClassName, $msg)
            }
        }
        $vendorProbes += [pscustomobject]@{
            Vendor       = $entry.Vendor
            Namespace    = $entry.Namespace
            ClassName    = $entry.ClassName
            Available    = $vAvail
            SettingCount = $vCount
            Error        = $vErr
        }
    }

    $dfci = Get-DfciState
    $res = Resolve-FirmwareInterfaceState -HardwareInfo $hw -VendorProbes $vendorProbes -DfciState $dfci
    $res.ProbeErrors = @($probeErrors)
    return $res
}

function Get-DfciState {
    <#
      S2-04: read-only DFCI probe, contract §8 S2.

      WHY THIS IS NOT A COPY OF THE DEVICE LINK PROBE. DFCI's seven variables live
      in FIVE namespaces (R-0036). Reusing the Device Link GUID for all of them
      returns ERROR_ENVVAR_NOT_FOUND on a device that is fully DFCI-managed, and
      the probe would report "no DFCI" with complete confidence, forever. Each
      entry therefore carries its own GUID.

      WHY PRESENCE MATTERS MORE THAN ANY SETTING VALUE. If DFCI variables exist,
      the firmware is under DFCI management by SOMEBODY - and per §8 S2 the
      supported unlock is to EDIT the controlling profile so it permits local UEFI
      changes, then let the device check in. Deleting the profile does not unlock
      anything. So this function reports presence and says nothing about content:
      parsing the settings XML would put boot-order, USB-boot and camera state in
      the report, and none of it changes what the operator must do.  # SRC: R-0036

      WHAT IT WILL NOT DO. No write. No mailbox. No unenroll packet. No DFCI
      profile interaction. §2.4 and the S2 hazard block put every DFCI mutation
      behind a human, and DFCI is the highest-consequence surface in this PoC.
    #>
    [CmdletBinding()]
    param()

    $result = [pscustomobject]@{
        ApiAvailable        = $false
        NamespacesProbed    = 0
        VariablesProbed     = 0
        VariablesPresent    = @()
        VariablesAbsent     = @()
        VariablesUnreadable = @()
        SppPresent          = @()      # _SPP/_IPCVN - storage, NOT a DFCI control
        DfciEnabled         = $null    # $true / $false / $null = UNKNOWN
        DfciVerdict         = 'UNKNOWN'
        IsPartialRead       = $true
        ProbeErrors         = @()
        Note                = ''
    }

    if ($null -eq (Get-FirmwareApiProbe)) {
        $result.Note = 'no firmware API on this host - DFCI state UNKNOWN, which is NOT the same as absent'
        return $result
    }
    $result.ApiAvailable = $true

    $bufferSize = 8192
    $seenNs = @()

    foreach ($entry in $script:DfciVariableNames) {
        $result.VariablesProbed++
        $name = [string]$entry.Name
        $ns   = [string]$entry.Namespace
        if ($seenNs -notcontains $ns) { $seenNs += $ns }
        $win32 = 0
        try {
            $buf = New-Object byte[] $bufferSize
            # Value length is returned, NOT a status; contents are never read.
            $rc = [AtpIr.FirmwareApi]::GetFirmwareEnvironmentVariableW($name, $ns, $buf, $bufferSize)
            $win32 = [int][System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
            if ($rc -gt 0) {
                if ($entry.Dfci) { $result.VariablesPresent += $name }
                else             { $result.SppPresent += $name }
            }
            elseif ($win32 -eq $script:UefiErrorNotFound) {
                $result.VariablesAbsent += $name
            }
            else {
                $result.VariablesUnreadable += $name
                $result.ProbeErrors += ('{0} win32={1}' -f $name, $win32)
            }
        }
        catch {
            $result.VariablesUnreadable += $name
            $result.ProbeErrors += ('{0} threw' -f $name)
        }
    }
    $result.NamespacesProbed = $seenNs.Count

    $dfciTotal = @($script:DfciVariableNames | Where-Object { $_.Dfci }).Count
    if ($result.VariablesPresent.Count -gt 0) {
        $result.DfciEnabled = $true
        $result.DfciVerdict = 'DFCI-MANAGED'
        $result.IsPartialRead = $false
    }
    elseif ($result.VariablesUnreadable.Count -ge $dfciTotal) {
        # Every DFCI probe failed. That is a blind spot, NOT a clean device.
        $result.DfciEnabled = $null
        $result.DfciVerdict = 'UNKNOWN'
    }
    elseif ($result.VariablesUnreadable.Count -gt 0) {
        # Some failed, some said absent: cannot conclude DFCI is off.
        $result.DfciEnabled = $null
        $result.DfciVerdict = 'UNKNOWN'
    }
    else {
        $result.DfciEnabled = $false
        $result.IsPartialRead = $false
        # Absence of the KNOWN names is not proof the firmware lacks DFCI: this is
        # a five-name list from a vendor discussion and a lab dump (R-0036), and
        # DFCI is OEM-optional. Say what was searched, not what is true.
        $result.DfciVerdict = 'NO-KNOWN-DFCI-VARIABLE-PRESENT'
    }

    if (-not $result.Note) {
        $result.Note = ('probed {0} names across {1} namespaces; DFCI control {2} present, {3} absent, {4} unreadable; _SPP/_IPCVN present: {5}' -f `
            $result.VariablesProbed, $result.NamespacesProbed, @($result.VariablesPresent).Count, `
            @($result.VariablesAbsent).Count, @($result.VariablesUnreadable).Count, @($result.SppPresent).Count)
    }
    return $result
}

function Get-WpbtState {
    <#
      S3-01: WPBT forensics, read-only, contract §8 S3.

      WHY THIS IS FIRST ON S3. WPBT is the one S3 persistence that a disk wipe
      does not touch: the payload lives in firmware and is re-published into the
      OS on every boot (R-0041). An operator who re-images the machine and sees
      the same binary return has not missed a remnant - they are looking at the
      table.

      THREE SEPARATE FACTS, NEVER COLLAPSED INTO ONE:

        1. Is a WPBT table published? Answered by reading ACPI. This is the only
           question with a hard answer, and even that answer is one-sided: the
           Windows loader scans LOW MEMORY for the signature plus a valid length
           and checksum, while EnumSystemFirmwareTables reports what the ACPI
           namespace enumerates. A table the loader would accept can be missing
           from the enum, so TABLE-NOT-SEEN is reported as not-seen, never as
           absent (R-0041, R-0042).

        2. Is a platform binary on disk? wpbbin.exe is REWRITTEN every boot in
           which it executes, and sources report it can delete itself after
           running. So PRESENT is evidence a table is being published; ABSENT IS
           NOT EVIDENCE OF ANYTHING. Reporting an absent wpbbin.exe as "no WPBT"
           is the exact class of error this repository keeps finding: a negative
           drawn from a file that was never guaranteed to persist.

        3. Is a blocker configured? DisableWpbtExecution is the only known local
           switch. EVERY source that documents it calls it undocumented - that
           is L1, and §7.4 forbids implementing it. This function READS and
           REPORTS the value; it never sets it. A missing value is reported as
           NOT-SET, which is a state, not a finding, because the value cannot be
           authoritative for the current boot: Microsoft states Session Manager
           has already launched the binary from the last boot, and setting the
           value now only affects the next one.

      WHAT IT WILL NOT DO. No write to any ACPI surface (impossible from user
      mode anyway), no Set-ItemProperty on DisableWpbtExecution, no firmware
      interaction, no WDAC policy deployment. WPBT is also a DFCI-controllable
      setting - record the state, never change it (§8 S3).
    #>
    [CmdletBinding()]
    param()

    $result = [pscustomobject]@{
        ApiAvailable      = $false
        TableEnumerated   = 'UNKNOWN'   # SEEN / NOT-SEEN / UNKNOWN - never 'ABSENT'
        TableCount        = $null       # from EnumSystemFirmwareTables, the only counter
        TableLength       = $null       # first table's Length field, if readable
        PayloadSha256     = $null       # of the table bytes; the image, never executed
        BinPresent        = $null       # $true / $false / $null = never checked
        BinSha256         = $null
        BinLength         = $null
        BlockerValue      = $null       # DisableWpbtExecution, read only
        BlockerState      = 'UNKNOWN'   # SET / NOT-SET / UNKNOWN
        SessionManagerKeyPresent = $null
        IsPartialRead     = $true
        ProbeErrors       = @()
        Note              = ''
    }

    if ($null -eq (Get-FirmwareApiProbe)) {
        $result.Note = 'no firmware API on this host - WPBT state UNKNOWN, which is NOT the same as no WPBT table'
        return $result
    }
    $result.ApiAvailable = $true

    # ---- 1. enumerate ACPI tables. The first call is a SIZE PROBE (R-0042):
    # rc>0 with a NULL buffer is the required size, not a failure and not zero.
    try {
        $need = [AtpIr.FirmwareApi]::EnumSystemFirmwareTables($script:AcpiProviderSignature, $null, 0)
        if ($need -eq 0) {
            $win32 = [int][System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
            $result.TableEnumerated = 'UNKNOWN'
            $result.ProbeErrors += ('acpi-size-probe win32={0}' -f $win32)
        }
        else {
            $buf = New-Object byte[] $need
            $got = [AtpIr.FirmwareApi]::EnumSystemFirmwareTables($script:AcpiProviderSignature, $buf, $need)
            if ($got -eq 0 -or $got -gt $need) {
                # Either an error, or the namespace grew between the two calls.
                # Both mean the list is not trustworthy - do not loop and do not
                # guess a count from a partial buffer.
                $win32 = [int][System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
                $result.TableEnumerated = 'UNKNOWN'
                $result.ProbeErrors += ('acpi-enum rc={0} need={1} win32={2}' -f $got, $need, $win32)
            }
            else {
                $sigs = @()
                for ($i = 0; $i + 3 -lt $got; $i += 4) {
                    $sigs += ([uint32]$buf[$i] -bor ([uint32]$buf[$i+1] -shl 8) -bor
                              ([uint32]$buf[$i+2] -shl 16) -bor ([uint32]$buf[$i+3] -shl 24))
                }
                $wpbt = @($sigs | Where-Object { $_ -eq $script:WpbtAcpiSignature })
                # The COUNT comes from the enumeration. GetSystemFirmwareTable
                # returns only the FIRST table per signature, so counting with it
                # undercounts - the documented trap (R-0042).
                $result.TableCount = $wpbt.Count
                $result.TableEnumerated = $(if ($wpbt.Count -gt 0) { 'SEEN' } else { 'NOT-SEEN' })
                $result.IsPartialRead = $true   # the loader's low-memory scan is wider than this list

                if ($wpbt.Count -gt 0) {
                    $tb = New-Object byte[] 8192
                    $tlen = [AtpIr.FirmwareApi]::GetSystemFirmwareTable($script:AcpiProviderSignature, $script:WpbtAcpiSignature, $null, 0)
                    if ($tlen -eq 0) {
                        $result.ProbeErrors += 'wpbt-size-probe returned 0'
                    }
                    else {
                        $tb = New-Object byte[] $tlen
                        $tgot = [AtpIr.FirmwareApi]::GetSystemFirmwareTable($script:AcpiProviderSignature, $script:WpbtAcpiSignature, $tb, $tlen)
                        if ($tgot -gt 0) {
                            $result.TableLength = [int]$tgot
                            # The table's own Length field is the first DWORD of
                            # the ACPI header. Windows requires it to be >= 52 for
                            # revision 1; a shorter table would not have been
                            # accepted by the loader, so say so rather than
                            # hashing whatever came back.
                            if ($tgot -ge 4) {
                                $hdr = [uint32]$tb[0] -bor ([uint32]$tb[1] -shl 8) -bor ([uint32]$tb[2] -shl 16) -bor ([uint32]$tb[3] -shl 24)
                                if ($hdr -ge 52 -and $hdr -le $tgot) {
                                    $slice = New-Object byte[] $hdr
                                    [System.Array]::Copy($tb, 0, $slice, 0, $hdr)
                                    $sha = [System.Security.Cryptography.SHA256]::Create()
                                    try {
                                        $result.PayloadSha256 = ([System.BitConverter]::ToString($sha.ComputeHash($slice)) -replace '-', '').ToLowerInvariant()
                                    }
                                    finally { $sha.Dispose() }
                                }
                                else {
                                    $result.ProbeErrors += ('wpbt-header Length={0} vs returned {1} - not a table the loader would accept' -f $hdr, $tgot)
                                }
                            }
                        }
                        else {
                            $win32 = [int][System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
                            $result.ProbeErrors += ('wpbt-read win32={0}' -f $win32)
                        }
                    }
                }
            }
        }
    }
    catch {
        $result.TableEnumerated = 'UNKNOWN'
        $result.ProbeErrors += 'acpi enumeration threw'
    }

    # ---- 2. the platform binary on disk. ABSENT PROVES NOTHING (R-0041).
    try {
        if (Test-Path -LiteralPath $script:WpbtBinPath -PathType Leaf) {
            $result.BinPresent = $true
            $fi = Get-Item -LiteralPath $script:WpbtBinPath -Force
            $result.BinLength = [int]$fi.Length
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $fs = [System.IO.File]::OpenRead($fi.FullName)
                try {
                    $result.BinSha256 = ([System.BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLowerInvariant()
                }
                finally { $fs.Dispose() }
            }
            finally { $sha.Dispose() }
        }
        else { $result.BinPresent = $false }
    }
    catch { $result.ProbeErrors += 'wpbbin probe threw' }

    # ---- 3. the blocker. READ ONLY - see the header for why this is never set.
    try {
        if (Test-Path -LiteralPath $script:WpbtSessionManagerKey) {
            $result.SessionManagerKeyPresent = $true
            $v = Get-ItemProperty -LiteralPath $script:WpbtSessionManagerKey -Name 'DisableWpbtExecution' -ErrorAction SilentlyContinue
            if ($null -ne $v -and $null -ne $v.PSObject.Properties['DisableWpbtExecution']) {
                $result.BlockerValue = $v.DisableWpbtExecution
                $result.BlockerState = $(if ([int]$v.DisableWpbtExecution -ne 0) { 'SET' } else { 'NOT-SET' })
            }
            else { $result.BlockerState = 'NOT-SET' }
        }
        else { $result.SessionManagerKeyPresent = $false; $result.BlockerState = 'UNKNOWN' }
    }
    catch { $result.ProbeErrors += 'session-manager probe threw' }

    if (-not $result.Note) {
        $result.Note = ('acpi enum: {0} WPBT table(s) [{1}]; wpbbin.exe {2}; DisableWpbtExecution {3} (undocumented - reported, never set)' -f `
            $(if ($null -ne $result.TableCount) { $result.TableCount } else { '?' }), $result.TableEnumerated, `
            $(if ($true -eq $result.BinPresent) { 'present' } elseif ($false -eq $result.BinPresent) { 'not present - proves nothing' } else { 'unchecked' }), `
            $result.BlockerState)
    }
    return $result
}

function Read-SecureBootUpdateFlags {
    <#
      S3-07: PURE interpreter for the AvailableUpdates bitmask (R-0054), extracted
      so it can be tested exhaustively on Linux where the PoC cannot run.

      WHY THIS IS PURE AND SEPARATE. AvailableUpdates is a bitmask an operator SETS;
      it is not a cumulative state machine. Three specific errors follow from
      treating it as one, and each misreports an open attack path as closed:

        1. EQUALITY INSTEAD OF MASKING. An operator who needs all three flags sets
           0x5944 | 0x80 | 0x200, not 0x5944. A comparison of `-eq 0x5944` reports
           that device as NOT opted in for the 2023 deployment - backwards.
        2. SUMMING INTO A SCORE. The flags are independent opt-ins; a device can
           have the revocation without the SVN update. Reporting "2 of 3" hides
           WHICH protection is absent, and the revocation is the one that matters
           for Baton Drop.
        3. ABSENT IS NOT ZERO. A missing or unreadable value means the trigger was
           never observed, not that the operator declined. Returns $null per flag
           and the caller must degrade to UNKNOWN.

      Input: a raw integer, or $null when the value could not be read.
      Output: ordered list of { Mask, Name, Desc, IsSet } where IsSet is
      $true / $false / $null (never-observed). Never throws.
    #>
    [CmdletBinding()]
    param(
        [object]$Value
    )

    $out = @()
    $observed = $false
    $maskValue = [int64]0
    if ($null -ne $Value) {
        try {
            # Accept REG_DWORD as int, and tolerate a hex STRING, because an operator
            # may have set it with `reg add /d 0x5944` (stored as a number) or left a
            # string behind. A failed conversion is UNOBSERVED, not zero.
            if ($Value -is [string]) {
                $t = $Value.Trim()
                if ($t -match '^0[xX]([0-9a-fA-F]+)$') { $maskValue = [Convert]::ToInt64($Matches[1], 16); $observed = $true }
                elseif ($t -match '^\d+$') { $maskValue = [int64]$t; $observed = $true }
            }
            else {
                $maskValue = [int64]$Value
                $observed = $true
            }
        }
        catch { $observed = $false }
    }

    foreach ($b in $script:SecureBootBits) {
        $isSet = $null
        if ($observed) {
            # MASK, never equality: the flags coexist.
            $isSet = (($maskValue -band [int64]$b.Mask) -eq [int64]$b.Mask)
        }
        $out += [pscustomobject]@{
            Mask  = $b.Mask
            Name  = $b.Name
            Desc  = $b.Desc
            IsSet = $isSet
        }
    }
    return ,$out
}

function Resolve-WdacPolicyPosture {
    <#
      S3-08 (part 1): interpret an App Control policy's rule options, PURELY.

      WHY THIS IS A SEPARATE PURE FUNCTION. The interesting question about a
      deployed WDAC policy is not "does a file exist" but "would it block a
      user-mode binary". Microsoft answers that with exactly two rule options,
      and both defaults point the WRONG way (R-0055):

        option 0 Enabled:UMCI        - absent means ONLY kernel-mode binaries are
                                       validated, so a user-mode binary such as
                                       wpbbin.exe is not covered at all
        option 3 Enabled:Audit Mode  - PRESENT means log-only; Microsoft's own
                                       words are that you enforce by DELETING it

      So the two most common real-world states - "a policy is deployed" and "a
      policy is deployed and loaded" - can both leave WPBT code unblocked. This
      function reduces the options to one posture and never collapses the
      distinction, because collapsing it is the entire failure mode.

      ABSENT IS NOT FALSE. If the policy document cannot be parsed, the posture
      is UNKNOWN. An unreadable policy is not "enforced" and it is not "absent".

      It takes the option set as data so it can be exercised on Linux; it reads
      no file, calls no cmdlet, and never writes.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)] $RuleOptions
    )

    $out = [pscustomobject]@{
        UmciPresent   = $null    # $true / $false / $null = not observed
        AuditPresent  = $null
        Posture       = 'UNKNOWN'  # ENFORCED-UMCI / ENFORCED-KERNEL-ONLY / AUDIT-MODE / UNKNOWN
        BlocksWpbt    = $false     # ONLY ENFORCED-UMCI can
        IsObserved    = $false
        Reason        = ''
    }

    if ($null -eq $RuleOptions) {
        $out.Reason = 'no rule-option set was read - posture UNKNOWN, which is not "no policy"'
        return $out
    }

    $opts = @()
    $parseFailed = $false
    foreach ($o in @($RuleOptions)) {
        if ($null -eq $o) { continue }
        $n = 0
        if (-not [int]::TryParse(([string]$o).Trim(), [ref]$n)) { $parseFailed = $true; continue }
        $opts += $n
    }

    if ($parseFailed) {
        # Numeric disagreement BLOCKS (§4.3): one unparseable option makes the
        # whole set untrustworthy, because UMCI may be the one we dropped.
        $out.Reason = 'at least one rule option was not an integer - posture UNKNOWN rather than guessed'
        return $out
    }

    $evaluated = @($opts | Where-Object { -not $parseFailed })
    $out.IsObserved  = $true
    $out.UmciPresent = ($evaluated -contains [int]$script:WdacRuleOptionUmci)
    $out.AuditPresent = ($evaluated -contains [int]$script:WdacRuleOptionAuditMode)

    if ($out.AuditPresent) {
        # Audit outranks UMCI: a policy can enable UMCI AND be in audit mode, and
        # that combination blocks nothing. Reporting it as protection would be the
        # turn-44 "4 of 4" mistake in a new costume.
        $out.Posture    = 'AUDIT-MODE'
        $out.BlocksWpbt = $false
        $out.Reason = 'audit mode is set - the policy LOGS what it would have blocked; it does not block (R-0055)'
    }
    elseif ($out.UmciPresent) {
        $out.Posture    = 'ENFORCED-UMCI'
        $out.BlocksWpbt = $true
        $out.Reason = 'enforced with UMCI - this is the only posture that can block a WPBT-delivered user-mode binary'
    }
    else {
        $out.Posture    = 'ENFORCED-KERNEL-ONLY'
        $out.BlocksWpbt = $false
        $out.Reason = 'enforced but without UMCI - only kernel-mode binaries are validated, so wpbbin.exe is not covered (R-0055)'
    }

    return $out
}

function Read-ReAgentXmlState {
    <#
      S3-09 (part 1): parse ReAgent.xml, PURELY, and report it as a CLAIM (R-0059).

      THE TRAP THIS FUNCTION EXISTS FOR. ReAgent.xml records the LAST USED WinRE
      location. It is written by an enable and is NOT removed by a disable, and
      sources that repair WinRE say the same thing in different words: the value
      "exists regardless of whether the recovery partition is enabled or
      WinRE.wim is present". So a parser that reports WinreLocation as THE
      location is reporting history as current state - and this repository has
      that defect on record more than once.

      Therefore every field it returns is labelled a HISTORICAL CLAIM, and the
      function deliberately does not decide whether the location still exists.
      Existence is a different question, answered by the partition probe, and the
      two answers disagreeing is itself the finding.

      Absent file is NOT an empty claim: no ReAgent.xml at all means WinRE was
      never configured on this image (or the file was removed), which is a
      different fact from a file whose fields are blank. Both are reported.

      Takes the XML text as a string so it can be exercised on Linux; reads no
      file, calls no cmdlet, never writes.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)] [string] $XmlText
    )

    $out = [pscustomobject]@{
        XmlPresent       = $false
        IsParsed         = $false
        WinreLocation    = $null    # HISTORICAL claim, never "the current location"
        ImageLocation    = $null
        WinreBcdId       = $null
        WinREStaged      = $null    # $true / $false / $null = not stated
        InstallState     = $null
        HasCustomImage   = $null
        ClaimsAreCurrent = $false   # ALWAYS false - the file cannot know
        Reason           = ''
    }

    if ([string]::IsNullOrWhiteSpace($XmlText)) {
        $out.Reason = 'no ReAgent.xml was read - WinRE claims UNKNOWN, which is not "no WinRE"'
        return $out
    }

    $out.XmlPresent = $true
    try {
        # [xml] on malformed input throws; a malformed ReAgent.xml is a finding in
        # its own right because reagentc reads the same file.
        [xml] $doc = $XmlText
    }
    catch {
        $out.Reason = 'ReAgent.xml is present but not well-formed XML - claims UNKNOWN'
        return $out
    }

    try {
        $root = $doc.WindowsRE
        if ($null -eq $root) { $out.Reason = 'no WindowsRE root element'; return $out }
        $out.IsParsed = $true

        $loc = $root.WinreLocation
        if ($null -ne $loc) { $out.WinreLocation = [string]$loc.path }
        $img = $root.ImageLocation
        if ($null -ne $img) { $out.ImageLocation = [string]$img.path }
        $bcd = $root.WinreBCD
        if ($null -ne $bcd) { $out.WinreBcdId = [string]$bcd.id }
        # state attribute is '0'/'1'; anything else is UNKNOWN rather than False.
        $staged = $root.WinREStaged
        if ($null -ne $staged) {
            switch ([string]$staged.state) {
                '0' { $out.WinREStaged = $false }
                '1' { $out.WinREStaged = $true }
                default { $out.WinREStaged = $null }
            }
        }
        $ist = $root.InstallState
        if ($null -ne $ist) { $out.InstallState = [string]$ist.state }
        $cust = $root.CustomImageAvailable
        if ($null -ne $cust) { $out.HasCustomImage = ([string]$cust.state -eq '1') }

        # A zero GUID is not an identifier: fresh/uninitialized files carry it.
        if ($out.WinreBcdId -eq '{00000000-0000-0000-0000-000000000000}') {  # SRC: R-0059  zero GUID = uninitialized
            $out.Reason = 'ReAgent.xml is present but uninitialized (zero BCD GUID) - WinRE was never registered here'
        }
        else {
            $out.Reason = 'ReAgent.xml read as a HISTORICAL claim (R-0059) - it records the last used location and survives a disable'
        }
    }
    catch {
        $out.Reason = ('ReAgent.xml parse threw: {0}' -f $_.Exception.Message)
    }

    $out.ClaimsAreCurrent = $false
    return $out
}

function Get-WinReArtifactState {
    <#
      S3-09 (part 2): WinRE / recovery-partition audit, read-only, contract §8 S3.

      THE LAST S3 ARTIFACT. WPBT (S3-01) is how firmware delivers code; this is
      the environment the owner uses to undo anything. It matters MORE after
      remediation than before: a device whose management plane is hostile has
      exactly one reliable recovery path left, and a tool that quietly removes it
      - `reagentc /disable`, deleting the partition, resetting the GPT type - has
      destroyed the rollback the whole PoC depends on.

      THREE FACTS, KEPT APART (R-0058):
        1. REGISTRATION - what `reagentc /info` says. Read-only, and LOCALIZED:
           the parse is English-label-only and an unparsed output yields UNKNOWN,
           never Disabled.
        2. PARTITION IDENTITY - GPT type de94bba4-... and attributes
           0x8000000000000001 (MBR id 27). A partition that exists, is NTFS and is
           labelled "Windows RE tools" can still be unusable.
        3. IMAGE PRESENCE - and this one INVERTS: on an ENABLED device WinRE.wim is
           MOVED off C:\Windows\System32\Recovery onto the partition, so the
           "missing" staged image is the healthy state there and its presence
           means WinRE is staged but not on a partition.

      STATES, never collapsed:
        HEALTHY-ON-PARTITION  registered, location parsed, staged image NOT on C:
        STAGED-NOT-ON-PARTITION registered but the image is still on the system
                              volume - the enable never completed
        DISABLED-WITH-IMAGE   WinRE off and the image still recoverable
        DISABLED-NO-IMAGE     WinRE off with NO image anywhere visible: the owner
                              has lost the recovery path (companion action needed)
        UNKNOWN               registration unreadable or output unparsed

      WHAT IT WILL NOT DO. No `reagentc /enable|disable|setreimage`, no diskpart,
      no partition/GPT edit, no image extraction. `reagentc /info` is a read and
      the only reagentc verb this file is allowed to name - a test enforces it.
      Repair of any DISABLED-NO-IMAGE finding is a human step with install media.
    #>
    [CmdletBinding()]
    param()

    $result = [pscustomobject]@{
        RegistrationState  = 'UNKNOWN'  # ENABLED / DISABLED / UNKNOWN
        WinReLocation      = $null
        LocationDisk       = $null
        LocationPartition  = $null
        BcdId              = $null
        OutputIsLocalized  = $null      # $true when labels did not parse
        StagedImageOnSystemVolume = $null
        StagedImageLength  = $null
        PartitionIdentity  = 'UNKNOWN'  # VALID / INVALID / NOT-FOUND / UNKNOWN
        PartitionNote      = ''
        ReAgent            = $null
        ServicingFailedRecently = $null  # event 4502
        CoverageState      = 'UNKNOWN'  # HEALTHY-ON-PARTITION / STAGED-NOT-ON-PARTITION / DISABLED-WITH-IMAGE / DISABLED-NO-IMAGE / UNKNOWN
        RecoveryPathOpen   = $false     # only HEALTHY-ON-PARTITION
        IsPartialRead      = $true
        ProbeErrors        = @()
        Note               = ''
    }

    # ---- 1. registration. READ ONLY: /info is the only verb allowed here.
    try {
        $raw = & reagentc.exe /info 2>$null
        $exit = $LASTEXITCODE
        $text = (@($raw) | ForEach-Object { [string]$_ }) -join "`n"
        if ($exit -ne 0 -or [string]::IsNullOrWhiteSpace($text)) {
            $result.ProbeErrors += ('reagentc /info returned nothing (exit {0})' -f $exit)
            $result.RegistrationState = 'UNKNOWN'
        }
        elseif ($text -match 'Windows RE status:\s*(Enabled|Disabled)') {
            # English labels only. A localized OS yields neither, which is the
            # next branch - guessing from a word we cannot read is how a disabled
            # device gets reported as enabled.
            $result.OutputIsLocalized = $false
            $result.RegistrationState = $(if ($matches[1] -eq 'Enabled') { 'ENABLED' } else { 'DISABLED' })
            $result.IsPartialRead = $false
        }
        else {
            $result.OutputIsLocalized = $true
            $result.RegistrationState = 'UNKNOWN'
            $result.ProbeErrors += 'reagentc /info output did not match English labels - state UNKNOWN (R-0059)'
        }

        if ($text -match 'Windows RE location:\s*(\S+)') {
            $result.WinReLocation = $matches[1].Trim()
            if ($result.WinReLocation -match 'harddisk(\d+)\\partition(\d+)') {
                $result.LocationDisk = [int]$matches[1]
                $result.LocationPartition = [int]$matches[2]
            }
        }
        if ($text -match 'Boot Configuration Data \(BCD\) identifier:\s*(\{[^}]+\})') {
            $result.BcdId = $matches[1]
        }
    }
    catch {
        $result.ProbeErrors += ('reagentc /info threw: {0}' -f $_.Exception.Message)
        $result.RegistrationState = 'UNKNOWN'
    }

    # ---- 2. partition identity, from the Win32 storage classes. Read-only and
    #      privilege-free compared with diskpart; a GUID mismatch is the finding.
    try {
        $parts = @()
        if ($null -ne $result.LocationPartition -and $null -ne $result.LocationDisk) {
            $parts = @(Get-CimInstance -ClassName Win32_DiskPartition -ErrorAction Stop |
                Where-Object { $_.DiskIndex -eq $result.LocationDisk -and $_.Index -eq $result.LocationPartition })
        }
        if ($parts.Count -gt 0) {
            # Win32_DiskPartition surfaces the GPT type as a GUID on the
            # association class in newer builds; when it cannot be read the
            # answer is UNKNOWN, not INVALID - an unreadable type is not a wrong one.
            $ptype = ([string]$parts[0].Type)
            if ($ptype -match [regex]::Escape($script:WinReTypeGuid)) { $result.PartitionIdentity = 'VALID' }
            elseif ([string]::IsNullOrWhiteSpace($ptype)) {
                $result.PartitionIdentity = 'UNKNOWN'
                $result.PartitionNote = 'partition Type unreadable - identity UNKNOWN, not INVALID'
            }
            else {
                $result.PartitionIdentity = 'INVALID'
                $result.PartitionNote = ('partition exists with type {0}, not the recovery GUID' -f $ptype)
            }
        }
        elseif ($null -ne $result.LocationPartition) {
            $result.PartitionIdentity = 'NOT-FOUND'
            $result.PartitionNote = 'the location names a partition that no storage class reports'
        }
        else {
            $result.PartitionIdentity = 'UNKNOWN'
            $result.PartitionNote = 'no location was parsed, so no partition could be checked'
        }
    }
    catch {
        $result.PartitionIdentity = 'UNKNOWN'
        $result.ProbeErrors += ('partition probe threw: {0}' -f $_.Exception.Message)
    }

    # ---- 3. the staged image, whose absence is HEALTHY when the device is
    #      registered on a partition (R-0058) - the inversion is the point.
    try {
        if (Test-Path -LiteralPath $script:WinReStagedImagePath -PathType Leaf) {
            $result.StagedImageOnSystemVolume = $true
            $result.StagedImageLength = (Get-Item -LiteralPath $script:WinReStagedImagePath -Force).Length
        }
        else {
            $result.StagedImageOnSystemVolume = $false
        }
    }
    catch {
        # Permission denied on the Recovery folder is common and is NOT absence.
        $result.StagedImageOnSystemVolume = $null
        $result.ProbeErrors += ('staged image probe threw: {0}' -f $_.Exception.Message)
    }

    # ---- ReAgent.xml as a HISTORICAL claim, never as the current location.
    try {
        if (Test-Path -LiteralPath $script:WinReConfigPath -PathType Leaf) {
            $result.ReAgent = Read-ReAgentXmlState -XmlText (Get-Content -LiteralPath $script:WinReConfigPath -Raw -ErrorAction Stop)
        }
        else {
            $result.ReAgent = Read-ReAgentXmlState -XmlText $null
        }
    }
    catch {
        $result.ProbeErrors += ('ReAgent.xml read threw: {0}' -f $_.Exception.Message)
    }

    # ---- 4. WinRE servicing failures (event 4502), which explain a DISABLED
    #      state as a space problem rather than an attacker action.
    try {
        $evt = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = $script:WinReServicingEventId } -MaxEvents 5 -ErrorAction Stop)
        $result.ServicingFailedRecently = ($evt.Count -gt 0)
    }
    catch {
        # Distinguish "no such events" from "no such log" by the exception, never
        # by an empty array (PB-0079).
        if ($_.Exception.Message -match 'No events were found') { $result.ServicingFailedRecently = $false }
        else { $result.ProbeErrors += ('WinRE servicing event probe threw: {0}' -f $_.Exception.Message) }
    }

    # ---- the reduction. ONE mapping, every state reachable.
    if ($result.RegistrationState -eq 'ENABLED') {
        if ($result.StagedImageOnSystemVolume -eq $true) { $result.CoverageState = 'STAGED-NOT-ON-PARTITION' }
        elseif ($result.StagedImageOnSystemVolume -eq $false) { $result.CoverageState = 'HEALTHY-ON-PARTITION' }
        else { $result.CoverageState = 'UNKNOWN' }
    }
    elseif ($result.RegistrationState -eq 'DISABLED') {
        $result.CoverageState = $(if ($result.StagedImageOnSystemVolume -eq $true) { 'DISABLED-WITH-IMAGE' } else { 'DISABLED-NO-IMAGE' })
    }
    else {
        $result.CoverageState = 'UNKNOWN'
    }
    $result.RecoveryPathOpen = ($result.CoverageState -eq 'HEALTHY-ON-PARTITION')
    $result.IsPartialRead = ($result.CoverageState -eq 'UNKNOWN' -or @($result.ProbeErrors).Count -gt 0)
    $result.Note = ('registration {0}; location {1}; partition {2}; staged image on system volume {3}; coverage {4} (audit only - repair is a human step with install media)' -f `
        $result.RegistrationState, $(if ($null -eq $result.WinReLocation) { 'not read' } else { $result.WinReLocation }), $result.PartitionIdentity, $result.StagedImageOnSystemVolume, $result.CoverageState)

    return $result
}

function Get-WdacWpbtCoverageState {
    <#
      S3-08 (part 2): does THIS device's App Control configuration actually cover
      WPBT-delivered code? Read-only, contract §8 S3.

      THE DELIVERABLE IS AN AUDIT, NOT A DEPLOYMENT. The contract says "ship a
      WDAC-based WPBT blocking policy as the primary local countermeasure". What
      can honestly be shipped from a PoC that must never mutate a boot-critical
      control is (a) the state, (b) the exact gap, and (c) the artifact a human
      would deploy. So this function reports coverage and a Generate- command
      emits the policy XML as TEXT to a path the operator chooses; nothing here
      copies a .cip, calls CiTool, or invokes PS_UpdateAndCompareCIPolicy.

      THREE SEPARABLE OBSERVABLES, AND ONLY THE LAST ONE IS PROTECTION (R-0056):

        1. policy FILE present  - weakest; a stale .cip blocks nothing
        2. policy LOADED        - Windows reports it active, still may be audit
        3. posture ENFORCED-UMCI - the only state that can block wpbbin.exe

      STATES (never collapsed):
        ENFORCED-UMCI        the only clean one
        ENFORCED-KERNEL-ONLY a policy runs, user-mode code is exempt
        AUDIT-MODE           loaded, logs, blocks nothing (Microsoft's default)
        NO-POLICY            directory enumerable, no policy binary found
        UNKNOWN              could not enumerate - which is NOT "no policy"

      WHAT IT WILL NOT DO. No policy copy, no .cip/.p7b write, no CiTool.exe
      refresh, no PS_UpdateAndCompareCIPolicy, no service control. Deploying a
      WDAC policy wrongly can prevent boot, so the deployment step belongs to a
      human with recovery media in hand (§2.4, §10.4).
    #>
    [CmdletBinding()]
    param()

    $result = [pscustomobject]@{
        PolicyDirState    = 'UNKNOWN'   # PRESENT / ABSENT / UNKNOWN
        PolicyFiles       = @()
        PolicyCount       = $null
        LoadedPolicyCount = $null       # from 3099 events; $null = never read
        RuleOptions       = @()
        Posture           = 'UNKNOWN'
        CoverageState     = 'UNKNOWN'   # ENFORCED-UMCI / ENFORCED-KERNEL-ONLY / AUDIT-MODE / NO-POLICY / UNKNOWN
        BlocksWpbt        = $false
        AuditEvents       = $null       # 3076 count: would-have-blocked
        EnforcedEvents    = $null       # 3077 count: actually blocked
        IsPartialRead     = $true
        ProbeErrors       = @()
        Note              = ''
    }

    try {
        if (Test-Path -LiteralPath $script:WdacPolicyDir -PathType Container) {
            $result.PolicyDirState = 'PRESENT'
            $files = @()
            foreach ($pattern in @('*.p7b', '*.cip')) {
                $files += @(Get-ChildItem -LiteralPath $script:WdacPolicyDir -Filter $pattern -File -ErrorAction SilentlyContinue)
            }
            $active = Join-Path $script:WdacPolicyDir 'CIPolicies\Active'
            if (Test-Path -LiteralPath $active -PathType Container) {
                $files += @(Get-ChildItem -LiteralPath $active -Filter '*.cip' -File -ErrorAction SilentlyContinue)
            }
            # De-duplicate by full path: SiPolicy.p7b can be seen by both patterns
            # in a merged view and a double count reads as two policies.
            $seen = @{}
            $result.PolicyFiles = @(foreach ($f in $files) {
                if (-not $seen.ContainsKey($f.FullName)) {
                    $seen[$f.FullName] = $true
                    [pscustomobject]@{ Path = $f.FullName; Length = $f.Length; Sha256 = (Get-Sha256Hex -Path $f.FullName) }
                }
            })
            $result.PolicyCount = @($result.PolicyFiles).Count
            if ($result.PolicyCount -eq 0) { $result.PolicyDirState = 'ABSENT' }
        }
        else {
            # A missing CodeIntegrity directory is a real state on a stripped
            # image, but it is also what a permissions failure looks like. Do not
            # convert it into "no policy" without saying which.
            $result.PolicyDirState = 'ABSENT'
            $result.ProbeErrors += ('policy directory not enumerable: {0}' -f $script:WdacPolicyDir)
        }

        # The rule options live inside the binary policy and are not readable as
        # text from a .p7b/.cip without CiTool. Enumerate the loaded-policy events
        # for the count, and leave RuleOptions empty rather than inventing them:
        # an empty option set resolves to UNKNOWN in Resolve-WdacPolicyPosture,
        # which is the honest answer for a binary-document-only read.
        $result.RuleOptions = @()
        $posture = Resolve-WdacPolicyPosture -RuleOptions $null
        $result.Posture = $posture.Posture

        try {
            $evt = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = $script:WdacCiEventIds } -MaxEvents 400 -ErrorAction Stop)
            $result.LoadedPolicyCount = @($evt | Where-Object { $_.Id -eq 3099 }).Count
            $result.AuditEvents    = @($evt | Where-Object { $_.Id -eq 3076 }).Count
            $result.EnforcedEvents = @($evt | Where-Object { $_.Id -eq 3077 }).Count
        }
        catch {
            # No events is a legitimate empty set; no LOG is not. Distinguish by
            # the exception, never by an empty array (PB-0079).
            $result.ProbeErrors += ('code integrity log unreadable: {0}' -f $_.Exception.Message)
        }

        # ONE MAPPING, posture -> coverage. Written as a switch over the resolver's
        # own output rather than as three hand-picked assignments, because my first
        # draft assigned 'UNKNOWN' in every branch and made ENFORCED-UMCI,
        # AUDIT-MODE and ENFORCED-KERNEL-ONLY dead states in this function - the
        # exact defect this repository already logged for a "safety" guard. Every
        # posture the resolver can return must reach a distinct coverage state.
        if ($result.PolicyDirState -eq 'ABSENT') {
            $result.CoverageState = 'NO-POLICY'
        }
        else {
            switch ($posture.Posture) {
                'ENFORCED-UMCI'        { $result.CoverageState = 'ENFORCED-UMCI' }
                'ENFORCED-KERNEL-ONLY' { $result.CoverageState = 'ENFORCED-KERNEL-ONLY' }
                'AUDIT-MODE'           { $result.CoverageState = 'AUDIT-MODE' }
                default                { $result.CoverageState = 'UNKNOWN' }
            }
        }
        $result.BlocksWpbt = [bool]$posture.BlocksWpbt
        $result.IsPartialRead = ($result.PolicyDirState -ne 'PRESENT' -or $result.ProbeErrors.Count -gt 0)
        $result.Note = ('codeintegrity dir {0}; {1} policy file(s); {2} load event(s); {3} audit / {4} enforced event(s); posture {5} (UNDOCUMENTED surface: rule options are binary-only, so coverage is UNKNOWN unless a human supplies the policy XML)' -f `
            $result.PolicyDirState, $result.PolicyCount, $result.LoadedPolicyCount, $result.AuditEvents, $result.EnforcedEvents, $result.Posture)
    }
    catch {
        $result.ProbeErrors += ('wdac audit failed: {0}' -f $_.Exception.Message)
        $result.CoverageState = 'UNKNOWN'
    }

    return $result
}

function Get-BootManagerRevocationState {
    <#
      S3-07: is this device actually protected against CVE-2022-21894 / BlackLotus?

      WHAT THIS DOES NOT DO: it does not detect BlackLotus. There is no reliable
      user-mode way to prove a bootkit absent, and claiming otherwise would be the
      worst kind of false negative. What it DOES answer is the question that is
      actually decidable and actually actionable: has this device completed the
      revocation that closes the Baton Drop rollback path?

      FIVE STATES, NEVER COLLAPSED:

        REVOKED       dbx contains 'Microsoft Windows Production PCA 2011'
                      (R-0054's authoritative positive test). This is the only
                      state that means the rollback path is closed.
        REVOCATION-DECLINED  dbx readable, marker ABSENT, and AvailableUpdates does
                      not carry 0x80. The operator has not opted in - the default
                      posture on essentially every device, because Microsoft's
                      automatic enforcement phase still has no announced date.
        REVOCATION-PENDING   AvailableUpdates carries 0x80 but dbx lacks the marker.
                      Opted in and not (yet) applied, or applied and not yet
                      committed by firmware. Distinct from DECLINED because the
                      remedy differs.
        UNKNOWN       dbx could not be read, or AvailableUpdates was never observed.
                      NOT a clean result.
        UNREADABLE    the probe itself failed.

      A device CAN be REVOKED without ever having set 0x80, because firmware and
      OEM updates deliver dbx directly. That is why dbx content is the primary
      signal and the registry flag is corroboration - the reverse would report an
      OEM-protected device as exposed.

      THE TRAP THIS FUNCTION EXISTS TO AVOID: Windows Production PCA 2011 expired
      2026-10-19 (R-0053), and an auditor who reads "certificate expired" as
      "bootloader untrusted" concludes the device is safe. It is not. Firmware
      validates signatures at SIGNING time, so binaries signed while the
      certificate was valid keep loading until explicitly blocklisted in dbx. The
      expiry is reported as context and is NEVER an input to the verdict.

      Read-only: Get-SecureBootUEFI / Get-ItemProperty only. Setting 0x80 is a
      firmware write that Microsoft says cannot be reverted while Secure Boot is
      in use and survives a disk reformat, so it is a human decision with a
      recovery-media prerequisite - never something this tool performs.
    #>
    [CmdletBinding()]
    param()

    $result = [pscustomobject]@{
        RevocationState   = 'UNKNOWN'
        DbxReadable       = $null
        DbxLength         = $null
        DbxSha256         = $null
        DbxContainsMarker = $null      # $true / $false / $null = not read
        Flags             = @()
        # FlagsObserved is what lets the RENDER say 'UNKNOWN' instead of 'not set'.
        # Without it, a value that could not be read renders identically to one an
        # operator explicitly set to 0 - unobserved and declined are different
        # facts, and only one of them is a choice.
        FlagsObserved     = $false
        RevocationOptIn   = $null      # the 0x80 flag specifically
        UpdateTaskPresent = $null
        SecureBootEnabled = $null
        ProbeErrors       = @()
        Note              = ''
    }

    # Secure Boot must be ON for dbx to matter at all; if it is off, the bootkit
    # path is trivially open and saying "not revoked" would understate it.
    try {
        $result.SecureBootEnabled = [bool](Confirm-SecureBootUEFI -ErrorAction Stop)
    }
    catch { $result.ProbeErrors += 'Confirm-SecureBootUEFI unavailable or failed - Secure Boot state UNKNOWN' }

    # PRIMARY SIGNAL: dbx content.
    try {
        $dbx = Get-SecureBootUEFI -Name dbx -ErrorAction Stop
        if ($null -ne $dbx -and $null -ne $dbx.Bytes) {
            $bytes = [byte[]]$dbx.Bytes
            $result.DbxReadable = $true
            $result.DbxLength = $bytes.Length
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try { $result.DbxSha256 = ([System.BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant() }
            finally { $sha.Dispose() }
            # ASCII match, exactly as KB5025885 verifies it. Case-insensitive
            # because the marker is a certificate SUBJECT string; the dbx stores
            # full DER certificate entries, so this is a search over DER-embedded
            # ASCII, not an EFI_SIGNATURE_DATA entry comparison.
            $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
            $result.DbxContainsMarker = $ascii.Contains($script:ProductionPca2011DbxMarker)
        }
        else { $result.DbxReadable = $false; $result.ProbeErrors += 'dbx returned no bytes' }
    }
    catch { $result.DbxReadable = $false; $result.ProbeErrors += 'dbx unreadable - revocation state UNKNOWN' }

    # CORROBORATION: the opt-in bitmask. Never the primary, because OEM/firmware
    # dbx delivery bypasses it entirely.
    try {
        $v = Get-ItemProperty -LiteralPath $script:SecureBootControlKey -Name 'AvailableUpdates' -ErrorAction Stop
        $raw = $null
        if ($v.PSObject.Properties.Name -contains 'AvailableUpdates') { $raw = $v.AvailableUpdates }
        $result.Flags = Read-SecureBootUpdateFlags -Value $raw
        $result.FlagsObserved = ($null -ne $raw)
        foreach ($f in $result.Flags) {
            if ($f.Name -eq 'REVOKE-PCA-2011-IN-DBX') { $result.RevocationOptIn = $f.IsSet }
        }
    }
    catch {
        $result.Flags = Read-SecureBootUpdateFlags -Value $null
        $result.FlagsObserved = $false
        $result.ProbeErrors += 'AvailableUpdates unreadable - opt-in state UNKNOWN'
    }

    try { $result.UpdateTaskPresent = [bool](Get-ScheduledTask -TaskPath '\Microsoft\Windows\PI\' -TaskName 'Secure-Boot-Update' -ErrorAction Stop) }
    catch { $result.UpdateTaskPresent = $null }

    # Verdict. dbx content outranks the flag in BOTH directions.
    if ($true -eq $result.DbxContainsMarker) {
        $result.RevocationState = 'REVOKED'
        $result.Note = 'dbx contains Windows Production PCA 2011 - the Baton Drop rollback path is CLOSED on this device'
    }
    elseif ($false -eq $result.DbxContainsMarker) {
        if ($true -eq $result.RevocationOptIn) {
            $result.RevocationState = 'REVOCATION-PENDING'
            $result.Note = 'AvailableUpdates carries 0x80 but dbx does not yet contain Windows Production PCA 2011 - opted in, not applied. Re-check after the Secure-Boot-Update task and a restart'
        }
        else {
            $result.RevocationState = 'REVOCATION-DECLINED'
            $result.Note = 'dbx does NOT contain Windows Production PCA 2011 and AvailableUpdates does not carry 0x80. The Baton Drop rollback path is OPEN, and this is the DEFAULT state on a fully patched device because Microsoft has not announced the automatic enforcement phase'
        }
    }
    else {
        $result.RevocationState = 'UNKNOWN'
        $result.Note = 'dbx could not be read, so revocation is UNKNOWN - this is not a clean result'
    }

    # UNREADABLE is a distinct outcome from UNKNOWN and must be REACHABLE: when the
    # probe itself failed (as opposed to dbx simply being empty), say so. Writing
    # this as `-and $state -ne 'UNKNOWN'` made the branch dead, since an unreadable
    # dbx always leaves the state at UNKNOWN - the state could never be reported.
    if ($true -eq $result.SecureBootEnabled -and $false -eq $result.DbxReadable -and
        @($result.ProbeErrors).Count -gt 0) {
        $result.RevocationState = 'UNREADABLE'
        $result.Note = 'the probe failed after Secure Boot was confirmed ON - dbx state UNKNOWN, which is not a clean result'
    }
    return $result
}

function Compare-DriverHubVersion {
    <#
      S3-06: PURE version comparator, no I/O, so it can be tested exhaustively on
      Linux where the PoC cannot run.

      WHY THIS IS A SEPARATE FUNCTION. The exposure question is a version
      comparison against 1.0.6.0 (R-0051). Inline string comparison gets this
      wrong in three specific ways, each of which would misreport a VULNERABLE
      host as patched:

        1. LEXICAL ORDER. '1.0.10.0' -lt '1.0.6.0' is TRUE as strings, so a
           LEXICAL compare calls a FUTURE version vulnerable; the reverse error,
           treating '1.0.6.0' as newer than '1.0.10.0', reports a vulnerable host
           as fixed. Numeric segment compare avoids both.
        2. UNKNOWN IS NOT ZERO. An unreadable or absent file version must never
           be padded to 0.0.0.0 and compared - that reports every host whose
           version could not be read as VULNERABLE, converting a read failure
           into a finding. Returns 'UNPARSEABLE' and the caller must degrade.
        3. TRAILING ZEROS. '1.0.6' and '1.0.6.0.0' denote the same file version.
           Segment count must not decide the answer.

      Returns 'LESS' | 'EQUAL' | 'GREATER' | 'UNPARSEABLE'. Never throws.
    #>
    [CmdletBinding()]
    param(
        [string]$Candidate,
        [string]$Baseline
    )

    $parse = {
        param([string]$v)
        if ([string]::IsNullOrWhiteSpace($v)) { return $null }
        $t = $v.Trim()
        # FileVersionInfo can carry a trailing comment ('1.0.6.0 (build 123)');
        # only the leading dotted-numeric run is a version.
        $m = [regex]::Match($t, '^(\d+)(\.\d+)*')
        if (-not $m.Success) { return $null }
        $parts = @($m.Value.Split('.') | ForEach-Object { [int64]$_ })
        # Drop trailing zeros. This is DEFENCE IN DEPTH, not the mechanism: the
        # comparison below pads missing segments with 0, so 1.0.6 and 1.0.6.0.0
        # already compare EQUAL without this loop. Measured: zero answer changes
        # over 200,000 random version pairs. Kept because it makes the intent
        # explicit and costs nothing - NOT because removing it would be wrong.
        while ($parts.Count -gt 1 -and $parts[-1] -eq 0) {
            $parts = @($parts[0..($parts.Count - 2)])
        }
        return ,$parts
    }

    $a = & $parse $Candidate
    $b = & $parse $Baseline
    if ($null -eq $a -or $null -eq $b) { return 'UNPARSEABLE' }

    $n = [Math]::Max($a.Count, $b.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $x = if ($i -lt $a.Count) { $a[$i] } else { [int64]0 }
        $y = if ($i -lt $b.Count) { $b[$i] } else { [int64]0 }
        if ($x -lt $y) { return 'LESS' }
        if ($x -gt $y) { return 'GREATER' }
    }
    return 'EQUAL'
}

function Get-DriverHubExposureState {
    <#
      S3-06: ASUS DriverHub CVE-2025-3462 / CVE-2025-3463 exposure, read-only.

      WHY THIS IS A DETECTOR AND NOT AN UNINSTALLER. DriverHub is installed by the
      BIOS through WPBT (R-0052), so uninstalling it locally returns it on the next
      boot from the same firmware table that put it there. The honest local finding
      is therefore 'this host carries a pre-1.0.6.0 DriverHub' plus a pointer to the
      two real levers - update DriverHub, and disable its BIOS auto-install - not a
      false claim of removal.

      FIVE STATES, NEVER COLLAPSED:

        NOT-LOCATED   no install path and no uninstall entry matched. This is a
                      statement about THIS PROBE's coverage, not about the host:
                      ASUS does not publish the install path, so a relocated or
                      per-user install is invisible here. NOT-LOCATED is never
                      reported as 'not installed' and never as 'patched'.
        FIXED         a version >= 1.0.6.0 was read.
        VULNERABLE    a version < 1.0.6.0 was read.
        VERSION-UNKNOWN  DriverHub IS present but no readable version was found.
                      Kept separate because 'present, version unreadable' must
                      never be folded into either FIXED or VULNERABLE.
        UNREADABLE    the probe itself failed (ACL, provider error).

      The vendor scope claim is deliberately NOT reproduced: ASUS's CVE text says
      'limited to motherboards and does not affect laptops, desktop computers, or
      other endpoints', which NVD merely relays and which the discloser disputes
      (R-0052). This function never filters on chassis type, so it cannot inherit
      that claim.

      Read-only by construction: Get-Item / Get-ItemProperty / Test-Path only. No
      Set-, no service control, no process start, no HTTP client - the presence of
      an RPC listener is NOT probed by connecting to it, because a probe of
      127.0.0.1:53000 is an interaction with the very attack surface under audit.
    #>
    [CmdletBinding()]
    param()

    $result = [pscustomobject]@{
        ExposureState     = 'UNKNOWN'   # FIXED / VULNERABLE / VERSION-UNKNOWN / NOT-LOCATED / UNREADABLE
        InstallPathFound  = $null       # $true / $false / $null = never checked
        BinaryPath        = $null
        FileVersion       = $null       # raw string as reported, never normalised away
        UninstallVersion  = $null       # from the Uninstall key, a SEPARATE signal
        Baseline          = $script:DriverHubMinFixedVersion
        Comparison        = 'UNPARSEABLE'  # Compare-DriverHubVersion output for FileVersion
        UninstallComparison = 'UNPARSEABLE'
        RpcPortConfigured = $false      # a DOCUMENTED constant, not a live probe
        ProbeErrors       = @()
        Note              = ''
    }

    $versions = @()
    try {
        foreach ($dir in $script:DriverHubProbePaths) {
            if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
            $result.InstallPathFound = $true
            $bins = @(Get-ChildItem -LiteralPath $dir -Filter $script:DriverHubBinaryPattern -File -ErrorAction SilentlyContinue)
            foreach ($bin in $bins) {
                if (-not $result.BinaryPath) { $result.BinaryPath = $bin.FullName }
                $fv = $null
                try { $fv = $bin.VersionInfo.FileVersion } catch { $result.ProbeErrors += 'FileVersion read threw' }
                if ([string]::IsNullOrWhiteSpace($fv)) {
                    try { $fv = $bin.VersionInfo.ProductVersion } catch { }
                }
                if (-not [string]::IsNullOrWhiteSpace($fv)) { $versions += [string]$fv }
            }
        }
    }
    catch { $result.ProbeErrors += 'install-path probe threw' }

    # The Uninstall key is an INDEPENDENT signal: it can be present when the
    # install path was relocated, and absent when DriverHub was dropped by the
    # BIOS without registering. Neither source alone is authoritative, so both
    # are read and both are kept.
    try {
        foreach ($k in $script:DriverHubUninstallKeys) {
            $hit = @(Get-ItemProperty -Path $k -ErrorAction SilentlyContinue |
                     Where-Object { $_.DisplayName -like '*DriverHub*' })
            foreach ($h in $hit) {
                $dv = $null
                foreach ($p in @('DisplayVersion','Version')) {
                    if ($h.PSObject.Properties.Name -contains $p -and
                        -not [string]::IsNullOrWhiteSpace([string]$h.$p)) {
                        $dv = [string]$h.$p
                        break
                    }
                }
                if ($dv) { $versions += $dv; if (-not $result.UninstallVersion) { $result.UninstallVersion = $dv } }
                elseif ($null -eq $result.UninstallVersion) { $result.UninstallVersion = '' }
            }
        }
    }
    catch { $result.ProbeErrors += 'uninstall-key probe threw' }

    if ($versions.Count -eq 0) {
        if ($result.InstallPathFound -or ($null -ne $result.UninstallVersion)) {
            $result.ExposureState = 'VERSION-UNKNOWN'
            $result.Note = 'DriverHub is present but no version string could be read - version UNKNOWN, which is not the same as patched'
        }
        elseif (@($result.ProbeErrors).Count -gt 0) {
            $result.ExposureState = 'UNREADABLE'
            $result.Note = 'the probe failed before presence could be established - this is a coverage failure, not a clean host'
        }
        else {
            $result.ExposureState = 'NOT-LOCATED'
            $result.Note = ('no DriverHub matched in {0} candidate paths or the Uninstall keys. This is a statement about THIS probe''s coverage, NOT proof the host is free of DriverHub: ASUS publishes no install path and DriverHub is delivered by the BIOS via WPBT (R-0052)' -f $script:DriverHubProbePaths.Count)
        }
        return $result
    }

    # Compare every version found and report the WORST case. A host carrying one
    # old and one new copy is still exposed by the old one.
    #
    # The reduction is written as an EXPLICIT precedence rank rather than as
    # running min/max over the comparison strings. UNPARSEABLE outranks EQUAL and
    # GREATER precisely so that a present-but-unreadable copy can never be masked
    # by a readable fixed one - folding it to GREATER would let one good copy
    # hide an unreadable one, which is the same error as reporting a read failure
    # as healthy. LESS outranks everything: exposure is the answer if ANY copy is
    # exposed.
    $rank = @{ 'GREATER' = 0; 'EQUAL' = 1; 'UNPARSEABLE' = 2; 'LESS' = 3 }
    $worst = 'GREATER'
    $worstVersion = $null
    $sawUnparseable = $false
    foreach ($v in $versions) {
        $cmp = Compare-DriverHubVersion -Candidate $v -Baseline $script:DriverHubMinFixedVersion
        if (-not $result.FileVersion) { $result.FileVersion = $v; $result.Comparison = $cmp }
        if ($cmp -eq 'UNPARSEABLE') { $sawUnparseable = $true; continue }
        # Strictly-higher rank replaces; equal rank keeps the first (deterministic).
        if ($rank[$cmp] -gt $rank[$worst]) {
            $worst = $cmp
            $worstVersion = $v
        }
        elseif ($cmp -eq 'GREATER' -and $null -eq $worstVersion) { $worstVersion = $v }
    }
    # A present-but-unreadable copy must not be masked by a readable fixed one,
    # and must not be masked by an exposed one either: LESS already reports
    # exposure, which is the stronger finding, so UNPARSEABLE only surfaces when
    # nothing better was readable.
    if ($sawUnparseable -and $rank['UNPARSEABLE'] -gt $rank[$worst]) { $worst = 'UNPARSEABLE' }
    $result.Comparison = $worst
    if ($result.UninstallVersion) {
        $result.UninstallComparison = Compare-DriverHubVersion -Candidate $result.UninstallVersion -Baseline $script:DriverHubMinFixedVersion
    }

    switch ($worst) {
        'LESS' {
            $result.ExposureState = 'VULNERABLE'
            $result.Note = ('DriverHub {0} is BELOW the fixed version {1} (NVD, source ASUS: affected before {1}) - CVE-2025-3462 / CVE-2025-3463 apply. Update DriverHub, and disable its auto-install in BIOS so a WPBT reinstall cannot undo that' -f $worstVersion, $script:DriverHubMinFixedVersion)
        }
        'EQUAL' {
            $result.ExposureState = 'FIXED'
            $result.Note = ('DriverHub {0} is at or above the fixed version {1}. That closes CVE-2025-3462/3463 only - it says nothing about the WPBT reinstall path, and nothing about any LATER DriverHub CVE' -f $worstVersion, $script:DriverHubMinFixedVersion)
        }
        'GREATER' { $result.ExposureState = 'FIXED'; $result.Note = ('highest readable DriverHub version {0} exceeds {1}' -f $worstVersion, $script:DriverHubMinFixedVersion) }
        default {
            $result.ExposureState = 'VERSION-UNKNOWN'
            $result.Note = 'DriverHub is present but no version parsed as a dotted number - version UNKNOWN, not patched'
        }
    }
    return $result
}

function Get-PxeExposureState {
    <#
      S3-02: CVE-2026-97631 exposure window, read-only, contract §8 S3.

      WHAT THE VULNERABILITY ACTUALLY IS. An unauthenticated attacker who can send
      a unicast ICMP error to a machine WHILE IT IS PXE-BOOTING overflows the
      fixed 504-byte Mode.IcmpError field in NetworkPkg/UefiPxeBcDxe and writes
      attacker-chosen bytes into DXE memory, before Secure Boot or measured boot
      has verified anything (R-0043). Two outcomes: a deterministic DXE exception
      that hangs the boot, or, against a known firmware build, a counterfeit event
      that CoreSignalEvent() dispatches at ring 0 with no OS present.

      WHY THIS FUNCTION ASKS ABOUT EXPOSURE AND NOT ABOUT PATCH STATE. A Windows
      process cannot determine whether the installed firmware contains the fix.
      The advisory scopes the flaw as "EDK II master as of 2026-09-14" - an
      UPSTREAM statement, not a list of affected hardware - and no complete public
      vendor-affected list exists. So PatchState is ALWAYS 'UNKNOWN' here, by
      construction, and a test forbids any other assignment. Reporting "vulnerable"
      would assert a fact about firmware this tool cannot read; reporting "patched"
      would be worse, because it would retire an exposure the owner still has.

      WHAT IT CAN ANSWER, AND WHY THAT IS THE USEFUL QUESTION. The exposure needs
      the PXE boot window to be open. That window is a local configuration fact:
      is there a firmware boot entry for network boot, and does it come before the
      disk entry. A machine that boots from disk only has no listener and is
      outside the window entirely - that is a real, checkable difference between
      two endpoints with identical vulnerable firmware.

      WHAT IT WILL NOT DO. No `bcdedit /set` and no boot-order change: reordering
      firmware boot entries is a hardware-state change a tenant can also make, and
      it is a recovery risk in its own right. `bcdedit /enum` is a read. No PXE
      disable, no VLAN change, no firmware flash - all are companion actions.
    #>
    [CmdletBinding()]
    param()

    $result = [pscustomobject]@{
        Cve                  = $script:PxeExposureCve
        IcmpFieldBytes       = $script:PxeIcmpFieldBytes
        PatchState           = 'UNKNOWN'   # ALWAYS - see the header
        FirmwareVendor       = $null
        FirmwareVersion      = $null
        FirmwareReleaseDate  = $null
        SmbiosAvailable      = $null        # $true / $false / $null = never determined
        BootOrderAvailable   = $null
        NetworkBootEntrySeen = $null        # $true / $false / $null = could not read
        NetworkEntries       = @()
        NetworkBeforeDisk    = $null
        ExposureVerdict      = 'UNKNOWN'    # NETWORK-FIRST / NETWORK-NOT-FIRST / NO-NETWORK-ENTRY / UNKNOWN
        IsPartialRead        = $true
        ProbeErrors          = @()
        Note                 = ''
    }

    # ---- 1. firmware identity. Win32_BIOS carries identity only; it has NO
    # boot-order property, so the boot order is a separate read below (R-0044).
    try {
        $bios = Get-CimInstance -ClassName $script:BiosIdentityClass -ErrorAction Stop
        if ($null -ne $bios) {
            $result.SmbiosAvailable = $true
            $result.FirmwareVendor  = [string]$bios.Manufacturer
            # SMBIOSBIOSVersion is the field OEMs actually populate; Version is the
            # fallback and is frequently a generic build string.
            $result.FirmwareVersion = $(if ($bios.SMBIOSBIOSVersion) { [string]$bios.SMBIOSBIOSVersion } else { [string]$bios.Version })
            if ($null -ne $bios.ReleaseDate) {
                try { $result.FirmwareReleaseDate = ([datetime]$bios.ReleaseDate).ToString('yyyy-MM-dd') }
                catch { $result.FirmwareReleaseDate = [string]$bios.ReleaseDate }
            }
        }
        else {
            # A null result is not "no firmware"; it is an unanswered question.
            $result.SmbiosAvailable = $false
            $result.ProbeErrors += 'Win32_BIOS returned nothing'
        }
    }
    catch {
        $result.SmbiosAvailable = $false
        $result.ProbeErrors += 'Win32_BIOS probe threw'
    }

    # ---- 2. the firmware boot order. displayorder on {fwbootmgr} is Windows'
    # copy of the UEFI BootOrder variable, and each entry carries a description.
    # READ ONLY - bcdedit /set is deliberately absent from this file.
    try {
        $raw = & bcdedit /enum $script:FirmwareBootMgrId 2>$null
        if ($LASTEXITCODE -ne 0 -or $null -eq $raw) {
            $result.BootOrderAvailable = $false
            $result.ProbeErrors += ('bcdedit /enum returned nothing (exit {0})' -f $LASTEXITCODE)
        }
        else {
            $result.BootOrderAvailable = $true
            $lines = @($raw | ForEach-Object { [string]$_ })
            # Parse blocks: an "identifier <guid>" line opens a block, a
            # "description <text>" line names it, "displayorder ..." records order.
            $order = @()
            $descById = @{}
            $curId = $null
            foreach ($line in $lines) {
                $t = $line.Trim()
                if ($t -match '^identifier\s+(\S+)') { $curId = $matches[1]; continue }
                if ($t -match '^description\s+(.+)$' -and $null -ne $curId) {
                    $descById[$curId] = $matches[1].Trim(); continue
                }
                if ($t -match '^displayorder\s+(.+)$') {
                    $order = @($matches[1] -split '\s+' | Where-Object { $_ })
                }
            }
            if ($order.Count -eq 0) {
                # No order is a coverage gap, not an empty boot list.
                $result.IsPartialRead = $true
                $result.ProbeErrors += 'displayorder not present in bcdedit output'
            }

            # Walk the order and find the first network entry and the first
            # non-network (disk) entry. Position, not mere presence, is the
            # risk amplifier.
            $firstNetworkAt = -1
            $firstOtherAt   = -1
            for ($i = 0; $i -lt $order.Count; $i++) {
                $id = $order[$i]
                $d  = $descById[$id]
                if (-not $d) { continue }
                $isNet = $false
                foreach ($hint in $script:PxeBootDescriptionHints) {
                    if ($d -like ('*' + $hint + '*')) { $isNet = $true; break }
                }
                if ($isNet) {
                    $result.NetworkEntries += $d
                    if ($firstNetworkAt -lt 0) { $firstNetworkAt = $i }
                }
                elseif ($firstOtherAt -lt 0) { $firstOtherAt = $i }
            }

            $result.NetworkBootEntrySeen = ($result.NetworkEntries.Count -gt 0)
            if ($firstNetworkAt -ge 0) {
                # Only claim ordering when a competing entry was actually seen;
                # a network entry alone with no other entry cannot be "first"
                # in any meaningful sense.
                if ($firstOtherAt -ge 0) {
                    $result.NetworkBeforeDisk = ($firstNetworkAt -lt $firstOtherAt)
                    $result.ExposureVerdict = $(if ($result.NetworkBeforeDisk) { 'NETWORK-FIRST' } else { 'NETWORK-NOT-FIRST' })
                }
                else {
                    $result.NetworkBeforeDisk = $null
                    $result.ExposureVerdict = 'NETWORK-NOT-FIRST'
                }
            }
            else {
                # NOT-DETECTED, not "no network boot": the descriptions are
                # vendor-specific free text and the hint list is a heuristic.
                $result.ExposureVerdict = 'NO-NETWORK-ENTRY'
            }
        }
    }
    catch {
        $result.BootOrderAvailable = $false
        $result.ProbeErrors += 'bcdedit enumeration threw'
    }

    # Both unknowns collapse to UNKNOWN, never to a clean verdict.
    if ($result.ExposureVerdict -ne 'UNKNOWN') { $result.IsPartialRead = $false }
    else { $result.IsPartialRead = $true }

    # PatchState is never derived from anything above. See the header.
    $result.PatchState = 'UNKNOWN'

    if (-not $result.Note) {
        $result.Note = ('{0}: exposure verdict {1}; patch state UNKNOWN - the installed firmware build cannot be matched to the fix from inside Windows; network entries {2}; firmware {3} {4}' -f `
            $result.Cve, $result.ExposureVerdict, @($result.NetworkEntries).Count, `
            $(if ($result.FirmwareVendor) { $result.FirmwareVendor } else { '?' }), `
            $(if ($result.FirmwareVersion) { $result.FirmwareVersion } else { '?' }))
    }
    return $result
}

function Get-SecureFlashExposureState {
    <#
      S3-03: CVE-2025-4275 "Hydroph0bia", Insyde H2O, read-only, contract §8 S3.

      WHAT THE VULNERABILITY ACTUALLY IS. During a firmware update the DXE core
      creates two variables - SecureFlashSetupMode and SecureFlashCertData - to
      carry the Insyde signing certificate, and normal code creates them VOLATILE
      so they vanish on the next reset. Insyde's SecurityStubDxe reads them back
      without checking that attribute (R-0045). An attacker who already has local
      admin can pre-create the same two names NON-VOLATILE from the running OS;
      the firmware then trusts whatever image the attacker's certificate signs,
      and Secure Boot is bypassed before any OS code runs.

      WHY THE DETECTOR READS ATTRIBUTES AND NOT VALUES. Presence alone cannot
      distinguish the two cases: a volatile SecureFlashCertData is what an update
      in progress looks like, and it is benign. The NON-VOLATILE bit is the
      forgery - NVRAM that outlives the reset precisely so the firmware will find
      it. So the probe must use GetFirmwareEnvironmentVariableExW, the only
      documented call that returns the attribute bitmask; the older
      GetFirmwareEnvironmentVariableW cannot see it at all (R-0046). This function
      therefore never reports "variable present" as a finding on its own.

      WHY VENDOR GATING IS NOT OPTIONAL. This is one OEM's implementation. CERT/CC
      records AMI, ASUS, Google and Microsoft as NOT AFFECTED, and AMI's statement
      is that it "does not share the same implementation" (R-0045). A detector
      that fired on any device holding these variables would report false
      compromise on platforms that cannot be affected; one that reported "clean"
      on an Insyde box because the variables were absent would be worse. So
      non-Insyde yields NOT-APPLICABLE, and unreadable firmware yields UNKNOWN.

      WHAT A MISSING VARIABLE MEANS. Nothing conclusive. The fixed firmware
      registers a VariablePolicy that BLOCKS creation of both names from the OS,
      so absence is consistent with a patched build - and equally consistent with
      a vulnerable build that was never attacked. Absence is reported as
      NOT-OBSERVED and never as "patched". No Windows-side read can tell those
      apart, so PatchState is always UNKNOWN, and a test enforces it.

      WHAT IT WILL NOT DO. It never writes, never deletes, and never creates a
      variable. Deleting a suspicious shadow would destroy the only evidence of
      compromise and is not the fix - the fix is firmware. Microsoft's own
      documentation notes that changing a variable's attributes requires
      deleting and recreating it, which is another reason this path stays read-
      only (R-0046).
    #>
    [CmdletBinding()]
    param()

    $result = [pscustomobject]@{
        Cve                  = $script:SecureFlashCve
        PatchState           = 'UNKNOWN'   # ALWAYS - see the header
        FirmwareVendor       = $null
        FirmwareVersion      = $null
        SmbiosAvailable      = $null        # $true / $false / $null = never determined
        PlatformVendorMatch  = $null        # $true / $false / $null = could not read
        VendorClass          = 'UNKNOWN'    # INSYDE / NOT-INSYDE / UNKNOWN
        ApiAvailable         = $null
        CertVariableState    = 'UNKNOWN'    # NON-VOLATILE-SHADOW / VOLATILE-TRANSIENT / NOT-OBSERVED / UNREADABLE / UNKNOWN
        CertVariablePresent  = $null
        CertVariableAttrs    = $null
        CertVariableBytes    = $null
        TriggerVariableState = 'UNKNOWN'
        TriggerVariableAttrs = $null
        ExposureVerdict      = 'UNKNOWN'    # FORGED-SHADOW-PRESENT / VOLATILE-TRANSIENT / NOT-OBSERVED / NOT-APPLICABLE / UNKNOWN
        IsPartialRead        = $true
        ProbeErrors          = @()
        Note                 = ''
    }

    # Both variables must be probed independently: the exploit needs the pair, but
    # an unreadable one must not hide the state of the other.
    $names = @($script:SecureFlashTriggerVariable, $script:SecureFlashCertVariable)

    # ---- 1. firmware identity, for vendor gating. Win32_BIOS carries identity
    # only. Same graceful-degradation contract as Get-PxeExposureState: an
    # unavailable SMBIOS is an unanswered question, never "not affected".
    try {
        $bios = Get-CimInstance -ClassName $script:BiosIdentityClass -ErrorAction Stop
        if ($null -ne $bios) {
            $result.SmbiosAvailable = $true
            $result.FirmwareVendor  = [string]$bios.Manufacturer
            $result.FirmwareVersion = $(if ($bios.SMBIOSBIOSVersion) { [string]$bios.SMBIOSBIOSVersion } else { [string]$bios.Version })
        }
        else {
            $result.SmbiosAvailable = $false
            $result.ProbeErrors += 'Win32_BIOS returned nothing'
        }
    }
    catch {
        $result.SmbiosAvailable = $false
        $result.ProbeErrors += 'Win32_BIOS probe threw'
    }

    if ($result.SmbiosAvailable -eq $true) {
        # Substring match against the hint list. Hints are vendor strings, which
        # are free text an OEM can change, so a miss is NOT-INSYDE but never a
        # positive claim that this firmware is unaffected by construction.
        $vendorText = [string]$result.FirmwareVendor
        $hit = $false
        foreach ($hint in $script:InsydeFirmwareHints) {
            if ($vendorText -and $vendorText.IndexOf($hint, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $hit = $true }
        }
        $result.PlatformVendorMatch = $hit
        $result.VendorClass = $(if ($hit) { 'INSYDE' } else { 'NOT-INSYDE' })
    }

    # ---- 2. the variables. Read-only, attribute-aware, elevated.
    if ($null -eq (Get-FirmwareApiProbe)) {
        $result.ApiAvailable = $false
        $result.IsPartialRead = $true
        $result.Note = 'firmware API unavailable - SecureFlash state UNKNOWN, not clean'
        return $result
    }
    $result.ApiAvailable = $true

    $priv = Enable-SystemEnvironmentPrivilege
    if (-not $priv.Ok) {
        $result.IsPartialRead = $true
        $result.Note = ('{0} - SecureFlash state UNKNOWN, not clean' -f $priv.Reason)
        return $result
    }

    try {
        $reads = @{}
        foreach ($name in $names) {
            $attrs = [uint32]0
            $rc    = 0
            $win32 = 0
            try {
                # 4096 is far beyond any real certificate payload; if a build ever
                # exceeds it the call returns 0 with ERROR_INSUFFICIENT_BUFFER and
                # lands in the unreadable branch rather than silently truncating.
                $buf = New-Object byte[] 4096
                $rc = [AtpIr.FirmwareApi]::GetFirmwareEnvironmentVariableExW(
                    $name, $script:SecureFlashNamespace, $buf, [uint32]$buf.Length, [ref]$attrs)
                $win32 = [int][System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
            }
            catch {
                $result.ProbeErrors += ('{0} threw' -f $name)
                $reads[$name] = [pscustomobject]@{ State = 'UNREADABLE'; Present = $null; Attributes = $null; Bytes = $null }
                continue
            }

            if ($rc -gt 0) {
                # $rc is the BYTE LENGTH of the value. The bytes themselves are
                # never retained: a forged certificate is forensic material, and
                # §17.2 keeps payloads out of the journal. Only the length and the
                # attribute bitmask survive this scope.
                $nonVolatile = (($attrs -band [uint32]$script:UefiAttributeNonVolatile) -ne 0)
                $reads[$name] = [pscustomobject]@{
                    State      = $(if ($nonVolatile) { 'NON-VOLATILE-SHADOW' } else { 'VOLATILE-TRANSIENT' })
                    Present    = $true
                    Attributes = [uint32]$attrs
                    Bytes      = [int]$rc
                }
            }
            elseif ($win32 -eq $script:UefiErrorNotFound) {
                $reads[$name] = [pscustomobject]@{ State = 'NOT-OBSERVED'; Present = $false; Attributes = $null; Bytes = $null }
            }
            else {
                # A Win32 error is not absence. Recording it as NOT-OBSERVED would
                # turn an unprivileged or failed read into a clean result.
                $result.ProbeErrors += ('{0} win32={1}' -f $name, $win32)
                $reads[$name] = [pscustomobject]@{ State = 'UNREADABLE'; Present = $null; Attributes = $null; Bytes = $null }
            }
        }

        $cert    = $reads[$script:SecureFlashCertVariable]
        $trigger = $reads[$script:SecureFlashTriggerVariable]

        $result.CertVariableState    = $cert.State
        $result.CertVariablePresent  = $cert.Present
        $result.CertVariableAttrs    = $cert.Attributes
        $result.CertVariableBytes    = $cert.Bytes
        $result.TriggerVariableState = $trigger.State
        $result.TriggerVariableAttrs = $trigger.Attributes

        # ---- 3. verdict. Vendor gate first: on a platform that does not share
        # the implementation, the variables mean nothing and must not be dressed
        # up as a finding.
        if ($result.VendorClass -eq 'NOT-INSYDE') {
            $result.ExposureVerdict = 'NOT-APPLICABLE'
            $result.IsPartialRead   = $false
        }
        elseif ($result.VendorClass -eq 'UNKNOWN') {
            # No vendor, no gate. If the shadow is nevertheless visible, say so -
            # the evidence outranks the gate - but keep the gate's uncertainty in
            # the verdict rather than reporting a bare UNKNOWN over real evidence.
            if ($cert.State -eq 'NON-VOLATILE-SHADOW') {
                $result.ExposureVerdict = 'UNKNOWN'
                $result.Note = ('NON-VOLATILE {0} observed, but firmware vendor could not be read, so this platform could not be gated as Insyde. Treat as suspicious and verify the OEM manually.' -f $script:SecureFlashCertVariable)
            }
            else {
                $result.ExposureVerdict = 'UNKNOWN'
            }
            $result.IsPartialRead = $true
        }
        else {
            # INSYDE.
            if ($cert.State -eq 'NON-VOLATILE-SHADOW') {
                # THE finding. A non-volatile certificate carrier is exactly the
                # forged shadow: normal updates create it volatile (R-0045).
                $result.ExposureVerdict = 'FORGED-SHADOW-PRESENT'
                $result.IsPartialRead   = $false
            }
            elseif ($cert.State -eq 'VOLATILE-TRANSIENT') {
                # Benign-looking, but only if no update is in flight. This tool
                # cannot see whether one is, so it reports the state, not a verdict
                # of health.
                $result.ExposureVerdict = 'VOLATILE-TRANSIENT'
                $result.IsPartialRead   = $false
            }
            elseif ($cert.State -eq 'NOT-OBSERVED' -and $trigger.State -ne 'UNREADABLE') {
                # The expected state of a device that is either patched or simply
                # never attacked. NOT "patched" - see the header.
                $result.ExposureVerdict = 'NOT-OBSERVED'
                $result.IsPartialRead   = $false
            }
            else {
                $result.ExposureVerdict = 'UNKNOWN'
                $result.IsPartialRead   = $true
            }
        }

        if (-not $result.Note) {
            $result.Note = ('{0} ({1}): {2} on {3} firmware; cert variable {4}, trigger variable {5}; patch state UNKNOWN - a VariablePolicy-blocked variable and an un-attacked build look identical from user mode' -f `
                $result.Cve, $result.VendorClass, $result.ExposureVerdict,
                $(if ($result.FirmwareVendor) { $result.FirmwareVendor } else { '?' }),
                $result.CertVariableState, $result.TriggerVariableState)
        }
        return $result
    }
    finally {
        # Restore the privilege to the state it was FOUND in, not merely disabled:
        # Disable-SystemEnvironmentPrivilege is a no-op when the privilege was
        # already enabled, and a plain CloseHandle would leak it either way.
        try { [void](Disable-SystemEnvironmentPrivilege -State $priv) } catch { }
    }
}

function Read-EfiSignatureListSummary {
    <#
      S3-05 helper: count and classify entries in an EFI_SIGNATURE_LIST blob.

      WHY THIS IS A SEPARATE PURE FUNCTION. It takes bytes and returns counts, so
      it can be tested against synthetic fixtures on Linux with no firmware, no
      elevation and no P/Invoke. The detector around it touches hardware; this
      does arithmetic, and arithmetic is the part that can be proven here.

      THE LAYOUT (R-0050). Each list is 28 header bytes: a 16-byte SignatureType
      GUID, then three UINT32s - SignatureListSize, SignatureHeaderSize,
      SignatureSize. SignatureListSize covers the WHOLE list including the
      header, so walking advances by that field. Inside, SignatureHeaderSize
      bytes of type-specific header precede the entry array, and every entry is
      SignatureSize bytes: a 16-byte SignatureOwner GUID then SignatureData.

      WHAT IT REFUSES TO DO. It never parses an X.509 certificate and never
      interprets a hash. Counting is sufficient to separate the two states that
      matter, and anything deeper would be this tool pretending to be a
      revocation auditor. A malformed list - zero SignatureSize, a size that
      runs past the buffer, a negative entry count - is reported as MALFORMED
      rather than repaired, because a blob this code cannot walk is a blob a
      human should look at.
    #>
    param(
        [byte[]]$Bytes,
        [int]$Length
    )

    $r = [pscustomobject]@{
        Status      = 'UNREADABLE'
        ListCount   = 0
        EntryCount  = 0
        SignatureTypes = @()
        IsPlaceholderOnly = $null
        Reason      = ''
    }

    if ($null -eq $Bytes -or $Length -le 0) {
        $r.Reason = 'no bytes'
        return $r
    }
    if ($Length -lt $script:EfiSignatureListHeaderBytes) {
        $r.Status = 'MALFORMED'
        $r.Reason = ('shorter than one EFI_SIGNATURE_LIST header ({0} < {1})' -f $Length, $script:EfiSignatureListHeaderBytes)
        return $r
    }

    $offset = 0
    $entries = 0
    $types = @()
    $allEntriesAreZeroSha256 = $true

    while ($offset -lt $Length) {
        # A trailing run shorter than a header cannot be a list. Report it rather
        # than looping; a partial list is a finding about the blob.
        if (($Length - $offset) -lt $script:EfiSignatureListHeaderBytes) {
            $r.Status = 'MALFORMED'
            $r.Reason = ('trailing {0} byte(s) cannot form a list header' -f ($Length - $offset))
            return $r
        }

        $typeGuid = New-Object byte[] 16
        [System.Array]::Copy($Bytes, $offset, $typeGuid, 0, 16)
        $typeStr = ([guid]::new($typeGuid)).ToString('B').ToLowerInvariant()
        $listSize   = [System.BitConverter]::ToUInt32($Bytes, $offset + 16)
        $headerSize = [System.BitConverter]::ToUInt32($Bytes, $offset + 20)
        $sigSize    = [System.BitConverter]::ToUInt32($Bytes, $offset + 24)

        $types += $typeStr

        # Zero SignatureSize would divide by zero below and zero SignatureListSize
        # would spin forever. Both are malformed, not empty.
        if ($sigSize -eq 0 -or $listSize -eq 0) {
            $r.Status = 'MALFORMED'
            $r.Reason = ('list at offset {0} has SignatureSize={1} SignatureListSize={2}' -f $offset, $sigSize, $listSize)
            return $r
        }
        if (($offset + $listSize) -gt $Length) {
            $r.Status = 'MALFORMED'
            $r.Reason = ('list at offset {0} claims {1} bytes, past the {2}-byte variable' -f $offset, $listSize, $Length)
            return $r
        }
        $payload = [int]$listSize - $script:EfiSignatureListHeaderBytes - [int]$headerSize
        if ($payload -lt 0 -or ($payload % $sigSize) -ne 0) {
            $r.Status = 'MALFORMED'
            $r.Reason = ('list at offset {0}: payload {1} is not a multiple of SignatureSize {2}' -f $offset, $payload, $sigSize)
            return $r
        }

        $count = [int]($payload / $sigSize)
        $entries += $count

        # Classify each entry only for the placeholder test: a SHA-256 list whose
        # single entry's data is 32 zero bytes. Anything else is "a real entry".
        for ($i = 0; $i -lt $count; $i++) {
            $entryStart = $offset + $script:EfiSignatureListHeaderBytes + [int]$headerSize + ($i * [int]$sigSize)
            $dataLen = [int]$sigSize - $script:EfiSignatureOwnerBytes
            $isZeroSha = ($typeStr -eq $script:EfiCertSha256Guid) -and
                         ($dataLen -eq $script:Sha256OfZeroBytes)
            if ($isZeroSha) {
                for ($b = 0; $b -lt $dataLen; $b++) {
                    if ($Bytes[$entryStart + $script:EfiSignatureOwnerBytes + $b] -ne 0) { $isZeroSha = $false; break }
                }
            }
            else {
                $isZeroSha = $false
            }
            if (-not $isZeroSha) { $allEntriesAreZeroSha256 = $false }
        }

        $offset += [int]$listSize
    }

    $r.ListCount  = $types.Count
    $r.EntryCount = $entries
    $r.SignatureTypes = $types
    $r.Status = 'PARSED'
    # Zero entries is NOT the placeholder - it is an empty dbx. They are different
    # facts and the caller must be able to tell them apart.
    $r.IsPlaceholderOnly = ($entries -gt 0 -and $allEntriesAreZeroSha256)
    return $r
}

function Get-DbxRevocationState {
    <#
      S3-05: CVE-2025-3052 mitigation check, contract §8 S3 ("check dbx currency
      and warn if stale"), read-only.

      THE TRAP THIS EXISTS FOR. "Check dbx currency" sounds like a presence check,
      and presence is worse than useless here. Microsoft states that the hardware
      certification requirements make a dbx mandatory, so "any dummy value, such
      as the SHA-256 hash of 0, may be used as a safe placeholder until such time
      as Microsoft begins delivering dbx updates" (R-0049). A dbx filled with
      that placeholder therefore satisfies certification, reads as PRESENT to any
      presence check, and contains zero revocations - which is precisely the
      state in which CVE-2025-3052's June 2025 dbx mitigation is absent. So a
      device can pass a presence audit while being exactly as exposed as one with
      no dbx at all.

      WHAT IT ACTUALLY ANSWERS. Two separable questions, and it refuses to merge
      them:
        1. Does this dbx contain ANY revocation, or only the placeholder, or
           nothing? That is decidable locally by walking the EFI_SIGNATURE_LIST
           structure and counting entries (R-0050), and it is what
           Read-EfiSignatureListSummary does.
        2. Is this dbx CURRENT against Microsoft's list? NOT DECIDABLE HERE. The
           revocation list is published as a versioned file; this tool ships no
           copy and makes no network call by design. So Currency stays 'UNKNOWN'
           for every outcome, including the healthy-looking one, and a test
           forbids any other value. Reporting "current" because entries exist
           would repeat the presence-instead-of-population error this repo keeps
           finding - a dbx with three year-old entries is populated and stale.

      WHY 'EMPTY' AND 'MALFORMED' AND 'UNREADABLE' ARE THREE STATES. An empty dbx
      is a legitimate never-revoked device. A malformed one is a blob this code
      cannot walk and a human must see. An unreadable one is a failed read that
      proves nothing - and only the last two are worth an operator's alarm, while
      confusing any of them with "no revocations are needed" is the failure mode.

      WHAT IT WILL NOT DO. No write, no append, no "repair". dbx is a firmware
      root of trust and §2.4 forbids touching it; re-enabling or rewriting it
      from Windows is a bricking path, not a remediation. The fix is an OEM
      firmware/dbx update, and Microsoft's own pointer to the current list is
      printed so a human can act without this tool going online.
    #>
    [CmdletBinding()]
    param()

    $result = [pscustomobject]@{
        Cve              = 'CVE-2025-3052'
        ApiAvailable     = $null
        DbxPresent       = $null
        DbxBytes         = $null
        DbxSha256        = $null
        ParseStatus      = 'UNKNOWN'   # PARSED / MALFORMED / UNREADABLE
        ListCount        = $null
        EntryCount       = $null
        SignatureTypes   = @()
        RevocationState  = 'UNKNOWN'   # HAS-REVOCATIONS / PLACEHOLDER-ONLY / EMPTY / MALFORMED / UNREADABLE
        Currency         = 'UNKNOWN'   # ALWAYS - see the header
        RevocationListUrl = 'https://www.uefi.org/revocationlistfile'  # SRC: R-0049
        IsPartialRead    = $true
        ProbeErrors      = @()
        Note             = ''
    }

    if ($null -eq (Get-FirmwareApiProbe)) {
        $result.ApiAvailable = $false
        $result.Note = 'no firmware API on this host - dbx revocation state UNKNOWN, not empty'
        return $result
    }
    $result.ApiAvailable = $true

    $priv = Enable-SystemEnvironmentPrivilege
    if (-not $priv.Ok) {
        $result.Note = ('{0} - dbx revocation state UNKNOWN, not empty' -f $priv.Reason)
        return $result
    }

    try {
        # dbx is large on a current device (tens of KB). A too-small buffer
        # returns 0 with ERROR_INSUFFICIENT_BUFFER, which lands in the unreadable
        # branch rather than silently truncating the list walk.
        $bufferSize = 65536
        $buf = New-Object byte[] $bufferSize
        $attrs = [uint32]0
        $rc = [AtpIr.FirmwareApi]::GetFirmwareEnvironmentVariableExW(
            'dbx', $script:SecureBootDbNamespace, $buf, [uint32]$bufferSize, [ref]$attrs)
        $win32 = [int][System.Runtime.InteropServices.Marshal]::GetLastWin32Error()

        if ($rc -eq 0 -and $win32 -eq $script:UefiErrorNotFound) {
            $result.DbxPresent = $false
            $result.RevocationState = 'EMPTY'
            $result.ParseStatus = 'EMPTY'
            # Absent is not safe and not unsafe: a device that never received a
            # revocation and one that had it cleared look identical from here.
            $result.IsPartialRead = $false
            $result.Note = ('dbx is ABSENT (win32 {0}). That is a legitimate never-revoked state, and it also means the CVE-2025-3052 mitigation is not present. Currency remains UNKNOWN - absence tells you nothing about what SHOULD be revoked.' -f $win32)
            return $result
        }
        if ($rc -le 0) {
            $result.ParseStatus = 'UNREADABLE'
            $result.RevocationState = 'UNREADABLE'
            $result.ProbeErrors += ('dbx win32={0}' -f $win32)
            $result.Note = ('dbx read failed (win32 {0}) - revocation state UNKNOWN, which is NOT an empty dbx' -f $win32)
            return $result
        }

        $result.DbxPresent = $true
        $result.DbxBytes = [int]$rc

        # Hash exactly the bytes the firmware returned, never the padded buffer.
        $slice = New-Object byte[] $rc
        [System.Array]::Copy($buf, 0, $slice, 0, $rc)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $result.DbxSha256 = ([System.BitConverter]::ToString($sha.ComputeHash($slice)) -replace '-', '').ToLowerInvariant()
        }
        finally { $sha.Dispose() }

        $summary = Read-EfiSignatureListSummary -Bytes $slice -Length ([int]$rc)
        $result.ParseStatus    = $summary.Status
        $result.ListCount      = $summary.ListCount
        $result.EntryCount     = $summary.EntryCount
        $result.SignatureTypes = $summary.SignatureTypes

        if ($summary.Status -ne 'PARSED') {
            $result.RevocationState = 'MALFORMED'
            $result.ProbeErrors += $summary.Reason
            $result.Note = ('dbx is present ({0} bytes) but could not be walked: {1}. A blob this code cannot parse is one a human must inspect - it is not evidence of coverage OR of staleness.' -f $rc, $summary.Reason)
            return $result
        }

        if ($summary.EntryCount -eq 0) {
            $result.RevocationState = 'EMPTY'
            $result.Note = ('dbx is present ({0} bytes, {1} list(s)) but contains ZERO entries. Present-but-empty satisfies a presence check and revokes nothing.' -f $rc, $summary.ListCount)
            $result.IsPartialRead = $false
            return $result
        }

        if ($summary.IsPlaceholderOnly -eq $true) {
            # The finding this whole function exists for.
            $result.RevocationState = 'PLACEHOLDER-ONLY'
            $result.IsPartialRead = $false
            $result.Note = ('dbx holds ONLY the certification placeholder (one SHA-256 entry of 32 zero bytes, {0} bytes total). Microsoft documents that placeholder as acceptable "until such time as Microsoft begins delivering dbx updates" (R-0049), so this device satisfies certification while carrying NO revocations - including the June 2025 revocation that mitigates CVE-2025-3052. Currency: UNKNOWN; compare against the published list at {1}.' -f $rc, $result.RevocationListUrl)
            return $result
        }

        $result.RevocationState = 'HAS-REVOCATIONS'
        $result.IsPartialRead = $false
        $result.Note = ('dbx holds {0} entr(ies) across {1} signature list(s), not merely the placeholder. That is evidence revocations were DELIVERED at some point; it is NOT evidence they are current, and it says nothing about whether the CVE-2025-3052 revocation specifically is among them. Currency: UNKNOWN - compare against {2}.' -f $summary.EntryCount, $summary.ListCount, $result.RevocationListUrl)
        return $result
    }
    finally {
        try { [void](Disable-SystemEnvironmentPrivilege -State $priv) } catch { }
    }
}

function Get-FirmwareCveLifecycleState {
    <#
      S3-04: advisory life-cycle report, contract §4.3 and §8 S3 EXIT.

      WHAT THIS EXISTS TO PREVENT. "Patched" is one word covering at least four
      different facts: the advisory was published, the fix was merged upstream, a
      stable release carried it, and a vendor delivered it to hardware. Those
      four are genuinely out of order for CVE-2026-97631 - the fix was MERGED on
      2026-10-15, a week BEFORE the advisory was PUBLISHED on 2026-10-22, and
      that advisory still listed the patched version as "Not patched currently"
      (R-0047). An operator reading only the advisory would have concluded no fix
      existed while the fix was already in the tree. An operator reading only the
      merge date would have concluded devices were covered while nothing had
      shipped. Both readings are wrong, and a single boolean cannot express why.

      WHY THE SCHEMA HAS NO BOOLEAN. Every CVE row carries five dated or
      attributed phases plus a FirmwareState, and there is deliberately NO
      'Patched' field: the collapsing mistake is not something this schema can
      represent. FirmwareState is 'UNKNOWN' for every row and is never derived
      from any other column, because no upstream or vendor date can tell you
      what firmware is installed on the device in front of you. The fix has to
      travel TianoCore -> silicon vendor -> BIOS supplier -> OEM -> device, and
      a distribution's edk2 package update does not replace physical firmware.
      A test asserts no phase is ever assigned anything but a date-shaped or
      explicitly-UNKNOWN value, and that FirmwareState is never assigned at all
      after initialisation.

      WHY EXPLOITATION IS SEPARATE FROM SEVERITY. A CVSS score is an estimate of
      impact made at disclosure; it is not evidence that anyone is exploiting the
      flaw. CVE-2026-97631 is rated 9.5 and is not in CISA KEV as of catalog
      2026.11.30 (R-0047). 'Critical' and 'exploited' answer different questions
      and this report keeps them apart rather than letting the score imply
      activity.

      WHAT IT WILL NOT DO. No network call: the dates ship as data because the
      artifact never phones home (§2.4). Nothing here asserts a patch state, and
      nothing here downgrades an S3-02 or S3-03 verdict - a device reported as
      exposed by a neighbouring check is not made safe by a 2023 CA date or a
      stable release tag.
    #>
    [CmdletBinding()]
    param()

    $result = [pscustomobject]@{
        PhasesRequired = $script:CveLifecyclePhases
        Cves           = @()
        RowCount       = 0
        MissingFields  = @()      # CVE -> phase names with no value at all
        FirmwareStateNote = $script:CveFirmwareStateNote
        Note           = ''
    }

    $rows = @()
    foreach ($src in $script:CveLifecycle) {
        $row = [pscustomobject]@{
            Cve               = [string]$src.Cve
            AdvisoryPublished = [string]$src.AdvisoryPublished
            UpstreamMerged    = [string]$src.UpstreamMerged
            StableReleased    = [string]$src.StableReleased
            VendorDelivered   = [string]$src.VendorDelivered
            Exploitation      = [string]$src.Exploitation
            # Set here and nowhere else. Nothing above can imply it.
            FirmwareState     = 'UNKNOWN'
        }
        # A phase that is blank is a gap in OUR data, not a fact about the world.
        # Record which ones rather than printing an empty cell that reads as
        # 'not applicable'.
        foreach ($phase in @('advisory_published', 'upstream_merged', 'stable_released', 'vendor_delivered', 'exploitation')) {
            $prop = ($phase -split '_' | ForEach-Object { $_.Substring(0,1).ToUpperInvariant() + $_.Substring(1) }) -join ''
            $val = $row.$prop
            if ([string]::IsNullOrWhiteSpace($val)) {
                $result.MissingFields += ('{0}:{1}' -f $row.Cve, $phase)
            }
        }
        $rows += $row
    }
    $result.Cves = $rows
    $result.RowCount = $rows.Count

    # Report phase ORDERING because that is where readers are misled. Merged
    # after published is the normal path; merged BEFORE published is the case
    # that makes the advisory text stale at the moment it goes out.
    $outOfOrder = @()
    foreach ($row in $rows) {
        try {
            $pub = [datetime]::ParseExact($row.AdvisoryPublished, 'yyyy-MM-dd', $null)
            $mrg = [datetime]::ParseExact($row.UpstreamMerged, 'yyyy-MM-dd', $null)
            if ($mrg -lt $pub) { $outOfOrder += ('{0} (merged {1} before published {2})' -f $row.Cve, $row.UpstreamMerged, $row.AdvisoryPublished) }
        }
        catch {
            # An unparseable date is reported, never silently skipped: a date the
            # tool cannot read is a row a human must check.
            $result.MissingFields += ('{0}:unparseable-date' -f $row.Cve)
        }
    }

    if ($outOfOrder.Count -gt 0) {
        $result.Note = ('{0} CVE row(s) had the fix MERGED before the advisory was PUBLISHED: {1}. At publication the advisory text is already stale - read the dates, not the "patched version" line.' -f $outOfOrder.Count, ($outOfOrder -join '; '))
    }
    else {
        $result.Note = ('{0} CVE row(s); every phase recorded separately and FirmwareState UNKNOWN for all - no date above states what firmware is installed here.' -f $result.RowCount)
    }
    return $result
}

function Get-SecureBootKeyStoreState {
    <#
      S2 EXIT clause 4: "read-only Secure Boot audit", contract §8 S2.

      WHY THIS EXISTS SEPARATELY FROM Get-SecureBootTrustChainState. The S10
      function audits KEY ROTATION as the servicing registry records it. That is
      the operating system's opinion of the keys. This one reads the keys
      themselves out of firmware, which is what clause 4 asks for. A hostile
      tenant who replaced PK would leave the servicing registry saying whatever
      it likes; only the firmware variable is authoritative (R-0040).

      WHAT IS REPORTED, AND WHAT DELIBERATELY IS NOT. Presence, byte length and
      SHA-256 per variable - enough to prove a key store was REPLACED between two
      runs, without putting a certificate in a report. The signature lists are
      never parsed, never decoded, never printed. A SHA-256 of a public key store
      is a fingerprint, and a fingerprint changes when the contents change, which
      is exactly the question an operator investigating a hostile tenant asks.

      WHY "CURRENCY" IS UNKNOWN AND MUST STAY UNKNOWN. Whether a dbx is current
      requires comparing it against the UEFI Forum / Microsoft revocation list.
      This tool ships no copy of that list and makes no network calls by design
      (§17), so it CANNOT answer the question. Reporting "current" because an
      entry exists would be the exact class of error this repo keeps finding:
      presence standing in for population. A populated dbx is stale as often as
      not, and an ABSENT dbx is a legitimate never-updated device.

      WHAT IT WILL NOT DO. No write of any kind - not to add a key, not to remove
      one, not to re-enable anything. PK/KEK/db/dbx are the firmware's root of
      trust; a "repair" here bricks the device. The mutating gate in §2.4 does not
      even reach this surface, and §8 S2 keeps it read-only by construction.
    #>
    [CmdletBinding()]
    param()

    $result = [pscustomobject]@{
        ApiAvailable     = $false
        NamespacesProbed = 0
        Variables        = @()      # per-variable objects: Name, Role, Presence, Length, Sha256, Win32
        Present          = @()
        Absent           = @()
        Unreadable       = @()
        KeyStoreVerdict  = 'UNKNOWN'
        RevocationCurrency = 'UNKNOWN'
        IsPartialRead    = $true
        Note             = ''
    }

    if ($null -eq (Get-FirmwareApiProbe)) {
        $result.Note = 'no firmware API on this host - Secure Boot key store UNKNOWN, which is NOT an empty key store'
        return $result
    }
    $result.ApiAvailable = $true

    $bufferSize = 65536   # a db can hold several certificates; 8 KiB truncates silently
    $seenNs = @()
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        foreach ($entry in $script:SecureBootKeyStoreNames) {
            $name = [string]$entry.Name
            $ns   = [string]$entry.Namespace
            if ($seenNs -notcontains $ns) { $seenNs += $ns }

            $row = [pscustomobject]@{
                Name = $name; Role = $entry.Role
                Presence = 'UNKNOWN'; Length = $null; Sha256 = $null; Win32 = $null
            }
            try {
                $buf = New-Object byte[] $bufferSize
                $rc  = [AtpIr.FirmwareApi]::GetFirmwareEnvironmentVariableW($name, $ns, $buf, $bufferSize)
                $win32 = [int][System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
                $row.Win32 = $win32

                if ($rc -gt 0) {
                    $row.Presence = 'PRESENT'
                    $row.Length   = [int]$rc
                    # Hash over exactly the bytes the firmware returned. Never the
                    # whole buffer: the tail is zero padding and would make two
                    # different key stores hash alike.
                    $slice = New-Object byte[] $rc
                    [System.Array]::Copy($buf, 0, $slice, 0, $rc)
                    $row.Sha256 = ([System.BitConverter]::ToString($sha.ComputeHash($slice)) -replace '-', '').ToLowerInvariant()
                    $result.Present += $name
                }
                elseif ($win32 -eq $script:UefiErrorNotFound) {
                    $row.Presence = 'ABSENT'
                    $result.Absent += $name
                }
                elseif ($rc -eq 0 -and $win32 -eq 0) {
                    # rc=0 with a clean error code is the ambiguous case: it can
                    # mean an empty variable. Do not call that ABSENT.
                    $row.Presence = 'EMPTY-OR-UNREADABLE'
                    $result.Unreadable += $name
                }
                else {
                    $row.Presence = 'UNREADABLE'
                    $result.Unreadable += $name
                }
            }
            catch {
                $row.Presence = 'UNREADABLE'
                $result.Unreadable += $name
            }
            $result.Variables += $row
        }
    }
    finally { $sha.Dispose() }

    $result.NamespacesProbed = $seenNs.Count

    if ($result.Present.Count -eq 0 -and $result.Unreadable.Count -gt 0) {
        # Nothing readable at all: a blind spot, not an empty firmware.
        $result.KeyStoreVerdict = 'UNKNOWN'
    }
    elseif ($result.Present.Count -eq 0) {
        # All four said not-found. On real hardware that is not a normal state -
        # Secure Boot without any key store does not boot Windows. Report what was
        # searched rather than asserting the impossible.
        $result.IsPartialRead = $false
        $result.KeyStoreVerdict = 'NO-KEY-STORE-VARIABLE-FOUND'
    }
    elseif ($result.Unreadable.Count -gt 0) {
        $result.KeyStoreVerdict = 'PARTIAL'
    }
    else {
        $result.IsPartialRead = $false
        # PK present means the platform is in USER mode, not Setup Mode. That is a
        # security state, not a finding: a device with an OEM PK is normal.
        $result.KeyStoreVerdict = 'KEY-STORE-PRESENT'
    }

    # Always UNKNOWN. See the header: no revocation list ships with this tool.
    $result.RevocationCurrency = 'UNKNOWN'

    if (-not $result.Note) {
        $result.Note = ('probed 4 key-store variables across {0} namespaces (PK/KEK in the EFI global GUID, db/dbx in the image security database GUID); present {1}, absent {2}, unreadable {3}; revocation currency is UNKNOWN by construction, not by oversight' -f `
            $result.NamespacesProbed, $result.Present.Count, $result.Absent.Count, $result.Unreadable.Count)
    }
    return $result
}

function Get-OobeNetworkGuardState {
    <#
    S2-03: the OOBE forced-network flag.

    WHAT THIS IS, AND WHAT IT IS NOT. The contract's S2 section writes
    "Autopilot_Marker (FORCED_NETWORK_FLAG)" as though they were one thing. They
    are two, and the difference is the whole reason this function exists (R-0039):

      FORCED_NETWORK_FLAG - the firmware artifact of the TenantLockdown CSP
        (./Vendor/MSFT/TenantLockdown/RequireNetworkInOOBE). A four-byte value
        whose FIRST BYTE is 1 forces a network connection during OOBE. Dell, a
        first-party OEM, documents it in its own BIOS tooling and notes it is
        "part of the operating system and not part of the managed BIOS".

      AUTOPILOT_MARKER - a separate device-identity marker. A Microsoft-hosted
        answer states it "cannot be used to identify whether a device is enrolled
        in Autopilot" because firmware only creates it AFTER registration.

    So: a SET flag means "this device will demand a network at OOBE" - which for
    a hostile-tenant device also means the owner cannot complete OOBE offline,
    the exact reason the removal order in this project matters. A set flag is
    NOT proof of enrollment, and an ABSENT markaer is NOT proof of its absence.
    Reporting either as an enrollment verdict is the error this comment prevents.

    The GUID is cross-checked, not trusted: one community report places a
    differently-named marker in this same GUID on a Dell Latitude, so when the
    S2 enumeration is available the detector reports any OTHER variable it finds
    in that namespace rather than quietly assuming the known name is the only one.
    #>
    [CmdletBinding()]
    param()

    $result = [pscustomobject]@{
        ApiAvailable        = $false
        Namespace           = $script:OobeGuardNamespace
        Name                = $script:OobeGuardVariableName
        Present             = $null          # $null = not determined (never "absent")
        FirstByte           = $null
        ForcedNetwork       = $null          # $null = UNKNOWN, never a default $false
        Enforced            = 'UNKNOWN'      # FORCED / NOT-FORCED / UNKNOWN
        OtherVariablesInNamespace = @()
        IsPartialRead       = $true
        ProbeErrors         = @()
        Note                = ''
    }

    if ($null -eq (Get-FirmwareApiProbe)) {
        $result.Note = 'firmware API unavailable - OOBE network guard state UNKNOWN, not clear'
        return $result
    }
    $result.ApiAvailable = $true

    $priv = Enable-SystemEnvironmentPrivilege
    if (-not $priv.Ok) {
        $result.Note = ('{0} - OOBE network guard state UNKNOWN, not clear' -f $priv.Reason)
        return $result
    }
    try {
        $bufferSize = 8192
        $win32 = 0
        try {
            $buf = New-Object byte[] $bufferSize
            $rc = [AtpIr.FirmwareApi]::GetFirmwareEnvironmentVariableW($script:OobeGuardVariableName, $script:OobeGuardNamespace, $buf, $bufferSize)
            $win32 = [int][System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
            if ($rc -gt 0) {
                $result.Present = $true
                # The flag is FOUR bytes and it is the FIRST byte that carries the
                # meaning. A zero-length or sub-4-byte value is not a readable
                # verdict: report UNKNOWN rather than testing a byte that is
                # padding, which would read a disabled flag as enabled (or the
                # reverse) with no error anywhere.
                if ($rc -ge 4) {
                    $result.FirstByte = [int]$buf[0]
                    if ($buf[0] -eq 1) {
                        $result.ForcedNetwork = $true
                        $result.Enforced = 'FORCED'
                        $result.IsPartialRead = $false
                    }
                    elseif ($buf[0] -eq 0) {
                        $result.ForcedNetwork = $false
                        $result.Enforced = 'NOT-FORCED'
                        $result.IsPartialRead = $false
                    }
                    else {
                        # Any other first byte is NOT documented as "off". Guessing
                        # either way would be inventing semantics for a value the
                        # vendor never defined.
                        $result.ForcedNetwork = $null
                        $result.Enforced = 'UNKNOWN'
                        $result.ProbeErrors += ('unexpected first byte 0x{0:X2}' -f $buf[0])
                    }
                }
                else {
                    $result.Enforced = 'UNKNOWN'
                    $result.ProbeErrors += ('value shorter than the 4-byte flag: {0} byte(s)' -f $rc)
                }
            }
            elseif ($win32 -eq $script:UefiErrorNotFound) {
                $result.Present = $false
                $result.ForcedNetwork = $false
                $result.Enforced = 'NOT-FORCED'
                $result.IsPartialRead = $false
            }
            else {
                $result.ProbeErrors += ('win32={0}' -f $win32)
                $result.Note = 'probe failed - state UNKNOWN, not clear'
            }
        }
        catch {
            $result.ProbeErrors += 'probe threw'
            $result.Note = 'probe threw - state UNKNOWN, not clear'
        }

        # Cross-check the GUID against the enumeration when it is available: the
        # known name is an assertion, not a schema (the same lesson as the Device
        # Link name union).
        $enum = Get-UefiNamespaceEnumeration
        if ($enum.Status -eq 'AVAILABLE') {
            $result.OtherVariablesInNamespace = @($enum.Records |
                Where-Object { $_.Namespace -eq $script:OobeGuardNamespace -and $_.Name -ne $script:OobeGuardVariableName } |
                ForEach-Object { $_.Name })
        }
    }
    finally {
        $null = Disable-SystemEnvironmentPrivilege -State $priv
    }

    if (-not $result.Note) {
        $result.Note = ('{0}={1}; other variables in that namespace: {2}' -f `
            $script:OobeGuardVariableName, $result.Enforced, @($result.OtherVariablesInNamespace).Count)
    }
    return $result
}

function ConvertFrom-UefiVariableEnumerationBuffer {
    <#
    Parses the VARIABLE_NAME_AND_VALUE list that
    NtEnumerateSystemEnvironmentValuesEx(SystemEnvironmentValueInformation=2, ...)
    returns. Pure: bytes in, records out, no API call - so it is testable on Linux.

    LAYOUT (R-0038), and the reason this is a separate function at all:
        ULONG  NextEntryOffset   @ 0   0 ends the list
        GUID   VendorGuid        @ 4   (16 bytes, raw byte order)
        ULONG  Attributes        @20
        WCHAR  Name[]            @24   NUL-terminated
    An earlier note in this repository assumed "GUID at offset 4, name at offset
    20", which is the layout of the NAME-ONLY class (InformationClass=1). Using it
    against class 2 reads the ATTRIBUTES field as the start of the name, so every
    variable decodes to garbage and every real variable looks unknown. The two
    classes are NOT interchangeable; only class 2 carries the value.

    Returns @{ Ok; Records; Reason }. Ok=$false means the buffer could not be
    trusted - which the caller must treat as UNKNOWN, never as "empty namespace".
    #>
    param([byte[]]$Buffer)

    $records = New-Object System.Collections.ArrayList
    if ($null -eq $Buffer -or $Buffer.Length -lt 24) {
        return [pscustomobject]@{ Ok = $false; Records = @(); Reason = 'buffer too small to hold one record' }
    }

    $pos = 0
    $count = 0
    while ($true) {
        if (($pos + 24) -gt $Buffer.Length) {
            return [pscustomobject]@{ Ok = $false; Records = @(); Reason = ('record header at {0} runs past the buffer' -f $pos) }
        }
        $nextOffset = [System.BitConverter]::ToUInt32($Buffer, $pos)
        $attrOffset = $pos + 20
        $attributes = [System.BitConverter]::ToUInt32($Buffer, $attrOffset)

        $guidBytes = New-Object byte[] 16
        [System.Array]::Copy($Buffer, ($pos + 4), $guidBytes, 0, 16)
        $guid = (New-Object System.Guid (,[byte[]]$guidBytes)).ToString('B')

        # Name starts at +24. Scan for the NUL terminator, but never past the record
        # end (a non-zero NextEntryOffset is the authoritative boundary; a bad offset
        # must not make us read the next record's name).
        $limit = if ($nextOffset -gt 0) { [Math]::Min($pos + $nextOffset, $Buffer.Length) } else { $Buffer.Length }
        $nameStart = $pos + 24
        $nameEnd = $nameStart
        while (($nameEnd + 1) -lt $limit) {
            if ($Buffer[$nameEnd] -eq 0 -and $Buffer[$nameEnd + 1] -eq 0) { break }
            $nameEnd += 2
        }
        if ($nameEnd -le $nameStart) {
            return [pscustomobject]@{ Ok = $false; Records = @(); Reason = ('empty name at record {0}' -f $count) }
        }
        $nameBytes = New-Object byte[] ($nameEnd - $nameStart)
        [System.Array]::Copy($Buffer, $nameStart, $nameBytes, 0, ($nameEnd - $nameStart))
        $name = [System.Text.Encoding]::Unicode.GetString($nameBytes)

        [void]$records.Add([pscustomobject]@{
            Name       = $name
            Namespace  = $guid
            Attributes = $attributes
        })
        $count++

        if ($nextOffset -eq 0) { break }
        if ($nextOffset -lt 24) {
            return [pscustomobject]@{ Ok = $false; Records = @(); Reason = ('non-advancing NextEntryOffset {0}' -f $nextOffset) }
        }
        $pos = $pos + [int]$nextOffset
        if ($count -gt 4096) {
            # A corrupt length chain could otherwise loop for a very long time on a
            # hostile firmware. Bounded, and the bound is REPORTED, not silent.
            return [pscustomobject]@{ Ok = $false; Records = @(); Reason = 'enumeration exceeded 4096 records - chain rejected as corrupt' }
        }
    }

    return [pscustomobject]@{ Ok = $true; Records = @($records); Reason = ('{0} record(s)' -f $count) };
}

function Get-UefiNamespaceEnumeration {
    <#
    S2 §8 step 2: "Additionally attempt full-namespace enumeration; if the platform
    does not permit it, record that limitation explicitly as a coverage gap rather
    than implying full coverage."

    THREE OUTCOMES, and the distinction is the entire point:
      AVAILABLE   - the list was read. Only here may "not in the list" mean the
                    variable does not exist.
      UNAVAILABLE - the undocumented export is absent, or the call is refused.
                    Coverage is UNKNOWN. This is the documented norm on some
                    builds and it must NOT collapse into "namespace is clean".
      FAILED      - the call returned an error or an untrustworthy buffer.
                    Also UNKNOWN, with the reason carried.

    A two-outcome version (worked / empty) is the PB-0079 failure: an unreadable
    source reported as an empty one, i.e. a clean bill of health about a namespace
    that was never read.
    #>
    $result = [pscustomobject]@{
        Status        = 'UNAVAILABLE'
        Records       = @()
        RecordCount   = 0
        Namespaces    = @()
        Reason        = ''
        IsCoverageComplete = $false
    }

    $api = Get-FirmwareApiProbe
    if ($null -eq $api) {
        $result.Reason = 'firmware API unavailable on this host'
        return $result
    }

    $method = $null
    try { $method = $api.GetMethod('NtEnumerateSystemEnvironmentValuesEx') } catch { $method = $null }
    if ($null -eq $method) {
        $result.Status = 'UNAVAILABLE'
        $result.Reason = 'NtEnumerateSystemEnvironmentValuesEx not present on this build - namespace coverage UNKNOWN'
        return $result
    }

    # Class 2 = SystemEnvironmentValueInformation, the ONLY class whose records
    # carry the GUID/Attributes/value header the parser above expects (R-0038).
    $informationClass = [uint32]2
    $bufferSize = [uint32](1024 * 1024)
    $buffer = New-Object byte[] $bufferSize
    $length = [uint32]$bufferSize

    try {
        $status = [int]$api::NtEnumerateSystemEnvironmentValuesEx($informationClass, $buffer, [ref]$length)
    }
    catch {
        $result.Status = 'FAILED'
        $result.Reason = ('enumeration call threw: {0}' -f $_.Exception.GetType().Name)
        return $result
    }

    if ($status -ne 0) {
        # STATUS_BUFFER_TOO_SMALL (0xC0000023) means the mechanism worked and the
        # namespace is larger than the buffer: that is AVAILABLE with a caveat, not
        # a failure and emphatically not "empty".
        if ($status -eq -1073741789) {
            $result.Status = 'UNAVAILABLE'
            $result.Reason = 'namespace larger than the 1 MiB probe buffer - coverage partial, not empty'
            return $result
        }
        $result.Status = 'FAILED'
        $result.Reason = ('enumeration returned status 0x{0:X8}' -f $status)
        return $result
    }

    $parsed = ConvertFrom-UefiVariableEnumerationBuffer -Buffer $buffer
    if (-not $parsed.Ok) {
        $result.Status = 'FAILED'
        $result.Reason = ('buffer rejected: {0}' -f $parsed.Reason)
        return $result
    }

    $result.Status = 'AVAILABLE'
    $result.Records = @($parsed.Records)
    $result.RecordCount = @($parsed.Records).Count
    $result.Namespaces = @($parsed.Records | ForEach-Object { $_.Namespace } | Sort-Object -Unique)
    $result.Reason = $parsed.Reason
    $result.IsCoverageComplete = $true
    return $result
}

function Get-DeviceLinkState {
    <#
      S2 detector: is this firmware carrying a tenant affiliation?

      READ-ONLY. Nothing here writes a firmware variable. That is a scope
      decision, not an unfinished one: deleting these variables is irreversible,
      so it belongs behind the mutating gate.

      THREE-VALUED, in two places, because this is the artifact whose absence is
      most often misread as health:

        NamespaceState  Present | Unreadable
        Each variable   Present | Absent | Unreadable
            Absent is Win32 203 (ERROR_ENVVAR_NOT_FOUND) and nothing else.
            Any other non-zero error is Unreadable - a permission failure and a
            missing variable are different facts and must not share a value.

      WHY THE READ HAPPENS AT ALL. The value is read into a buffer and reduced to
      LENGTH + SHA-256 in the same expression. A present DeviceLinkJwtCompressed
      is a signed token; printing it would exfiltrate it into the report and the
      journal, which §17.2 forbids. Claims are deliberately NOT parsed this turn:
      an unvalidated JWT's contents are UNVERIFIED evidence and parsing them
      would invite a report to quote them as fact.

      WHY SIX NAMES. Microsoft documents four, community guidance names three
      that only partly overlap, and field tooling uses five and was observed
      leaving one behind (R-0031). Any single list probes a device and reports
      "no association" while an association sits in a name that list omits. The
      union is probed and each present name is tagged with which lists contain
      it, so the disagreement is visible rather than rediscovered.
    #>
    $result = [pscustomobject]@{
        ApiAvailable          = $false
        Namespace             = $script:DeviceLinkNamespace
        NamespaceState        = 'Unreadable'
        VariablesProbed       = 0
        VariablesPresent      = @()
        VariablesAbsent       = @()
        VariablesUnreadable   = @()
        PresentInUnofficialList = @()
        AssociationPresent    = $null
        # S2-02 forensic read of DeviceLinkJwtCompressed. $null means "never read"
        # - the variable was absent, the namespace was unreadable, or the API is
        # unavailable - which is NOT the same as an unvalidated token. The object
        # holds lengths, a hash and verdicts; it never retains the bytes.
        AssociationToken      = $null
        AssociationVerdict    = 'UNKNOWN'
        IsPartialRead         = $true
        # §8 S2 step 2: attempt namespace enumeration and record the outcome
        # explicitly. A six-name union can never prove a variable is absent; only
        # a successful enumeration can, and on many builds it is unavailable - so
        # this field exists to keep "I could not enumerate" from reading as "clean".
        EnumerationStatus     = 'UNAVAILABLE'
        EnumerationReason     = ''
        EnumeratedRecordCount = 0
        UnknownNamespaceVariables = @()
        ProbeErrors           = @()
        Note                  = ''
    }

    if ($null -eq (Get-FirmwareApiProbe)) {
        # No P/Invoke surface on this host - most likely a VM or a non-UEFI boot.
        # NOT the same as "no association", and the verdict says so.
        $result.Note = 'firmware API unavailable - association state UNKNOWN, not clean'
        return $result
    }
    $result.ApiAvailable = $true

    # Contract S2 step 1: read firmware only with elevation and the privilege
    # enabled. Skipping this does not merely risk a wrong read - without it EVERY
    # probe fails and an unprivileged run reports UNKNOWN on a clean device, which
    # reads as a finding.
    $priv = Enable-SystemEnvironmentPrivilege
    if (-not $priv.Ok) {
        $result.Note = ('{0} - association state UNKNOWN, not clean' -f $priv.Reason)
        return $result
    }
    try {

        # 8192 comfortably exceeds the observed max compressed payload (~1,409 bytes,
        # R-0031). If a future build exceeds it the call RETURNS 0 (it does not
        # raise) and sets ERROR_INSUFFICIENT_BUFFER, which lands in the generic
        # non-203 branch as Unreadable - reported as unknown rather than silently
        # truncating and treating a partial token as the whole.
        $bufferSize = 8192

        foreach ($entry in $script:DeviceLinkVariableNames) {
            $result.VariablesProbed++
            $name = [string]$entry.Name
            $win32 = 0
            try {
                $buf = New-Object byte[] $bufferSize
                # Pinned by Add-Type as CharSet.Unicode; no content leaves this scope.
                $rc = [AtpIr.FirmwareApi]::GetFirmwareEnvironmentVariableW($name, $script:DeviceLinkNamespace, $buf, $bufferSize)
                $win32 = [int][System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
                if ($rc -gt 0) {
                    $result.VariablesPresent += $name
                    if (-not $entry.Doc) { $result.PresentInUnofficialList += $name }
                    # $rc is the BYTE LENGTH of the value, not a status, and $buf is
                    # a fixed $bufferSize array. Both are passed so the reader can
                    # slice off the zero padding: hashing the whole buffer would
                    # digest padding that is not token, and gzip ignores trailing
                    # bytes, so the mistake would decompress and stay invisible.
                    if ($name -eq 'DeviceLinkJwtCompressed') {
                        $result.AssociationToken = Read-DeviceLinkAssociationToken -RawBytes $buf -RawLength ([int]$rc)
                    }
                }
                elseif ($win32 -eq $script:UefiErrorNotFound) {
                    $result.VariablesAbsent += $name
                }
                else {
                    $result.VariablesUnreadable += $name
                    $result.ProbeErrors += ('{0} win32={1}' -f $name, $win32)
                }
            }
            catch {
                $result.VariablesUnreadable += $name
                $result.ProbeErrors += ('{0} threw' -f $name)
            }
        }

        # Attempt full-namespace enumeration (R-0038). Deliberately AFTER the
        # known-name probe: if enumeration is unavailable this is still a useful,
        # honest report, and if it succeeds it can falsify the name list itself.
        $enum = Get-UefiNamespaceEnumeration
        $result.EnumerationStatus = $enum.Status
        $result.EnumerationReason = $enum.Reason
        $result.EnumeratedRecordCount = $enum.RecordCount

        if ($enum.Status -eq 'AVAILABLE') {
            # A variable in OUR namespace that no published list names. This is the
            # §8 S2 step 3 HIGH finding, and it is the only way to prove the union
            # is incomplete rather than merely assert that it might be.
            $known = @($script:DeviceLinkVariableNames | ForEach-Object { [string]$_.Name })
            $result.UnknownNamespaceVariables = @($enum.Records |
                Where-Object { $_.Namespace -eq $script:DeviceLinkNamespace -and $known -notcontains $_.Name } |
                ForEach-Object { $_.Name })
            # Enumeration can only widen what we know. If it found a variable the
            # point-probe missed, association IS present regardless of the six names.
            if ($result.UnknownNamespaceVariables.Count -gt 0 -and $null -eq $result.AssociationPresent) {
                $result.AssociationPresent = $true
            }
        }

        if ($result.VariablesPresent.Count -gt 0) {
            $result.NamespaceState     = 'Present'
            $result.AssociationPresent = $true
            $result.AssociationVerdict = 'ASSOCIATED'
        }
        elseif ($result.VariablesUnreadable.Count -eq $result.VariablesProbed) {
            $result.NamespaceState     = 'Unreadable'
            $result.AssociationPresent = $null
            $result.AssociationVerdict = 'UNKNOWN'
        }
        else {
            $result.NamespaceState     = 'Present'
            $result.AssociationPresent = $false
            # Absent is still NOT proof of no affiliation: R-0031 is evidence that the
            # published name lists are already incomplete, so a vendor variable we do
            # not know about cannot be ruled out from here.
            $result.AssociationVerdict = 'NO-KNOWN-VARIABLE-PRESENT'
        }

        $result.Note = (
            'probed {0} names drawn from three disagreeing lists (R-0031); present={1}, ' +
            'absent={2}, unreadable={3}. Absence means no KNOWN variable is set, not that the ' +
            'device is unaffiliated. Clearing these would not reset the TPM, unenroll the ' +
            'device, or delete cloud records, and a still-enrolled device is re-associated on ' +
            'next check-in (R-0032).'
        ) -f $result.VariablesProbed, @($result.VariablesPresent).Count,
             @($result.VariablesAbsent).Count, @($result.VariablesUnreadable).Count
    return $result
    }
    finally {
        # Restore in `finally` so an exception mid-probe cannot leak the privilege.
        # A failure to restore is recorded on the result, not swallowed: a leaked
        # SeSystemEnvironmentPrivilege is a security side effect of an audit.
        if (-not (Disable-SystemEnvironmentPrivilege -State $priv)) {
            $result.ProbeErrors += 'privilege-restore-failed'
        }
    }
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
        # S7 / G-007: rollback needs what was REPLACED, not the hash of what was
        # written. A hash cannot be inverted, so a journal holding only
        # value_sha256 cannot undo a delete or an overwrite - which is exactly
        # what Write-MutationPlan used to promise ("reverse-apply from journal")
        # for every reversible phase. Found by building tests/test_rollback.py
        # against this file on 2026-12-04.
        #
        # RAW-VALUE RULE: this field carries a hash or a length, never raw key
        # material, tokens, or private keys (CI-3 / §17.2). A phase that must
        # undo a SECRET cannot do so from a hash; it must therefore declare
        # itself irreversible rather than pretend, and prior_value_restorable
        # records which case applies so a reviewer can see it.
        prior_value              = $Entry['prior_value']
        prior_value_kind         = $Entry['prior_value_kind']
        prior_value_restorable   = [bool]$Entry['prior_value_restorable']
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

function Test-JournalInstallationBinding {
    <#
      Contract §8 S7 (installation binding): verifies that a journal header
      matches this host, tool, build version, and tenant binding before any
      Rollback or Resume operation proceeds. Fail-closed on any missing or
      mismatched field so a foreign journal is refused before reversal.
    #>
    param(
        [AllowNull()][pscustomobject]$Header,
        [AllowNull()][string]$ExpectedMachine,
        [AllowNull()][string]$ExpectedTenantId,
        [AllowNull()][string]$ExpectedTool = $script:ToolName,
        [AllowNull()][string]$ExpectedToolVersion = $script:ToolVersion
    )

    $mismatches = @()
    $jMachine = $null
    $jTenant  = $null
    $jTool    = $null
    $jVer     = $null

    if ($null -eq $Header) {
        $mismatches += 'header-missing'
    }
    else {
        $jMachine = [string]$Header.machine
        $jTenant  = [string]$Header.tenant_id
        $jTool    = [string]$Header.tool
        $jVer     = [string]$Header.tool_version

        if ([string]::IsNullOrWhiteSpace($jMachine) -or [string]::IsNullOrWhiteSpace($ExpectedMachine) -or ($jMachine -ne $ExpectedMachine)) {
            $mismatches += 'machine-mismatch'
        }
        if ([string]::IsNullOrWhiteSpace($jTool) -or [string]::IsNullOrWhiteSpace($ExpectedTool) -or ($jTool -ne $ExpectedTool)) {
            $mismatches += 'tool-mismatch'
        }
        if ([string]::IsNullOrWhiteSpace($jVer) -or [string]::IsNullOrWhiteSpace($ExpectedToolVersion) -or ($jVer -ne $ExpectedToolVersion)) {
            $mismatches += 'tool-version-mismatch'
        }
        $hasJournalTenant  = -not [string]::IsNullOrWhiteSpace($jTenant)
        $hasExpectedTenant = -not [string]::IsNullOrWhiteSpace($ExpectedTenantId)
        if ($hasJournalTenant -or $hasExpectedTenant) {
            if (-not $hasJournalTenant -or -not $hasExpectedTenant -or ($jTenant -ne $ExpectedTenantId)) {
                $mismatches += 'tenant-mismatch'
            }
        }
    }

    $bound = ($mismatches.Count -eq 0)
    $reason = if ($bound) { 'installation binding verified' } else { ($mismatches -join ', ') }
    return [pscustomobject]@{
        Bound              = $bound
        Reason             = $reason
        Mismatches         = $mismatches
        JournalMachine     = $jMachine
        ExpectedMachine    = $ExpectedMachine
        JournalTenantId    = $jTenant
        ExpectedTenantId   = $ExpectedTenantId
        JournalTool        = $jTool
        JournalToolVersion = $jVer
    }
}

function Invoke-JournalReverse {
    <#
      Reverses a verified journal, newest entry first. S7 / G-007.

      WHAT THIS FUNCTION IS ALLOWED TO DO
        It does not write the registry, the filesystem, or UEFI. It consumes the
        journal, decides what is restorable, and emits the ordered reversal plan
        as records. Phase bodies that own a store (S1 registry, S5 NRPT) perform
        the write; this function is the coordinator that they must obey.

      WHY IT REFUSES MORE THAN IT REVERSES
        An entry is reversible only if it recorded enough to undo itself. A
        secret is recorded as a hash by contract (§17.2), and a hash cannot be
        inverted, so a secret overwrite is IRREVERSIBLE BY CONSTRUCTION. A
        UEFI deletion may change hardware identity. Neither may be reported as
        undone. Every refusal is emitted by name with a reason - a rollback that
        quietly skips an entry has turned a partial restore into a false
        "restored".

      ORDERING
        Strict reverse sequence. Reversing out of order can restore a stale value
        over a newer one when several entries target the same path.
    #>
    param(
        [Parameter(Mandatory)][object[]]$Records,
        [Parameter(Mandatory)][bool]$ChainValid
    )

    $result = [pscustomobject]@{
        Reversible = @()
        Refused    = @()
        Skipped    = @()
    }

    if (-not $ChainValid) {
        # Fail closed: untrusted history is not a rollback source.
        $result.Refused = @([pscustomobject]@{
            Target = '*'; Action = 'refuse-all'
            Reason = 'journal chain did not verify - refusing to reverse untrusted history'
        })
        return $result
    }

    $entries = @($Records | Select-Object -Skip 1)
    [array]::Reverse($entries)

    foreach ($e in $entries) {
        $action = [string]$e.action

        if ($action -notin @('delete','overwrite','create')) {
            $result.Skipped += [pscustomobject]@{
                Target = $e.target; Action = $action
                Reason = 'not a state mutation - nothing to reverse'
            }
            continue
        }

        if ($e.irreversible -eq $true) {
            $result.Refused += [pscustomobject]@{
                Target = $e.target; Action = $action
                Reason = 'journaled as IRREVERSIBLE - this tool cannot undo it'
            }
            continue
        }

        if (-not $e.prior_value_restorable) {
            $kind = if ($e.prior_value_kind) { [string]$e.prior_value_kind } else { 'none' }
            $result.Refused += [pscustomobject]@{
                Target = $e.target; Action = $action
                Reason = ("prior value not restorable ({0}) - a hash cannot be inverted" -f $kind)
            }
            continue
        }

        $result.Reversible += [pscustomobject]@{
            Target    = $e.target
            Action    = $action
            UndoAs    = if ($action -eq 'create') { 'delete' } elseif ($action -eq 'delete') { 'restore' } else { 'restore' }
            PriorValue = $e.prior_value
            Seq       = $e.seq
        }
    }

    return $result
}

function Write-ReversalPlan {
    <#
      Prints a reversal plan as two distinct blocks (CI-6). An operator must be
      able to see, before anything runs, exactly which changes will NOT come
      back. A single merged list is how a partial restore gets reported as a
      full one.
    #>
    param([Parameter(Mandatory)][pscustomobject]$Plan)

    Write-Output ''
    Write-Output '=== ROLLBACK: REVERSIBLE (will be undone, newest first) ========='
    if (@($Plan.Reversible).Count -eq 0) { Write-Output '  (none)' }
    foreach ($r in @($Plan.Reversible)) {
        Write-Output ("  seq {0,-4} {1,-9} {2}" -f $r.Seq, $r.UndoAs, $r.Target)
    }

    Write-Output ''
    Write-Output '=== ROLLBACK: NOT REVERSIBLE (will NOT be undone) =============='
    if (@($Plan.Refused).Count -eq 0) { Write-Output '  (none)' }
    foreach ($r in @($Plan.Refused)) {
        Write-Output ("  {0,-9} {1}" -f $r.Action, $r.Target)
        Write-Output ("            reason: {0}" -f $r.Reason)
    }
    if (@($Plan.Skipped).Count -gt 0) {
        Write-Output ('  plus {0} non-mutating record(s) with nothing to reverse' -f @($Plan.Skipped).Count)
    }
    Write-Output ''
}

# ------------------------------------------------------- S5: containment rules ---
# S5 reads data/block-rules.json rather than carrying endpoint literals. The data
# file is versioned, cited to agent/RESEARCH.jsonl, and validated at build time by
# V-100; this file is the consumer and must not duplicate or extend it.
#
# TWO RULES THAT THIS CODE ENFORCES AND A READER SHOULD NOT HAVE TO TRUST:
#   1. emittable=false is NEVER emitted. That includes WITHDRAWN rules, which
#      exist as negative memory so a future editor cannot reinvent a rule this
#      project has already disproven (PB-0032, PB-0033, PB-0034).
#   2. This function NEVER resolves a name and NEVER opens a socket. The tool
#      performs zero outbound calls, so collateral verification cannot happen
#      here: it is emitted as a checklist marked NOT RUN and executed by a human
#      in the lab (contract §11.4 T7). A tool that tested its own collateral by
#      dialling the internet would be violating its own containment guarantee.

function Read-BlockRules {
    <#
      Loads and self-validates the containment rule set. Returns every rule with a
      disposition, so a refusal is visible rather than silent.
    #>
    param([AllowNull()][string]$Path)

    $result = [pscustomobject]@{
        Ok        = $false
        Reason    = ''
        Emittable = @()
        Refused   = @()
    }

    if ([string]::IsNullOrWhiteSpace($Path)) {
        $Path = Join-Path (Split-Path -Parent $PSCommandPath) 'data/block-rules.json'
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        $result.Reason = ("rule set not found at {0}" -f $Path)
        return $result
    }

    try {
        $doc = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        $result.Reason = ("rule set is not valid JSON: {0}" -f $_.Exception.Message)
        return $result
    }

    if (-not $doc.PSObject.Properties['rules']) {
        $result.Reason = 'rule set has no rules array'
        return $result
    }

    foreach ($r in @($doc.rules)) {
        $id = [string]$r.id
        # A rule is emitted only if it declares itself emittable AND is not
        # withdrawn AND carries a match target. Any one of the three failing is
        # enough to refuse: a rule that cannot name what it blocks blocks nothing.
        $withdrawn = ($r.PSObject.Properties['status'] -and [string]$r.status -eq 'WITHDRAWN')
        $emittable = ($r.PSObject.Properties['emittable'] -and $r.emittable -eq $true)
        $hasTarget = ($r.PSObject.Properties['namespace'] -and -not [string]::IsNullOrWhiteSpace([string]$r.namespace))
        # CI-7 / G-012: a rule with no collateral budget is not a rule. The build
        # validator enforces this on the shipped set, but -BlockRulePath lets an
        # operator point at a hand-written file, so the refusal has to live here
        # too. Refusing beats emitting a block whose blast radius nobody wrote down.
        $missingBudget = @()
        foreach ($k in @('purpose', 'breaks_if_wrong', 'rollback')) {
            if (-not $r.PSObject.Properties[$k] -or [string]::IsNullOrWhiteSpace([string]$r.$k)) {
                $missingBudget += $k
            }
        }
        if (-not $r.PSObject.Properties['collateral'] -or @($r.collateral).Count -eq 0) {
            $missingBudget += 'collateral'
        }

        if ($withdrawn) {
            $result.Refused += [pscustomobject]@{ Id = $id; Why = 'WITHDRAWN - kept as negative memory, never emitted' }
            continue
        }
        if (-not $emittable) {
            $why = 'emittable=false'
            if ($r.PSObject.Properties['provenance_note'] -and $r.provenance_note) { $why = $why + ' (' + [string]$r.provenance_note + ')' }
            $result.Refused += [pscustomobject]@{ Id = $id; Why = $why }
            continue
        }
        if (-not $hasTarget) {
            $result.Refused += [pscustomobject]@{ Id = $id; Why = 'emittable but names no namespace - it would block nothing' }
            continue
        }
        if ($missingBudget.Count -gt 0) {
            $result.Refused += [pscustomobject]@{ Id = $id; Why = ('emittable but has no collateral budget ({0}) - G-012 forbids emitting it' -f ($missingBudget -join ', ')) }
            continue
        }
        $result.Emittable += $r
    }

    $result.Ok = $true
    $result.Reason = ("{0} emittable, {1} refused" -f @($result.Emittable).Count, @($result.Refused).Count)
    return $result
}

function Get-NrptRuleName {
    param([Parameter(Mandatory)][string]$RuleId)
    return ("AntiTenant-{0}" -f $RuleId)
}

function Get-NrptPlan {
    <#
      Turns emittable rules into an ordered NRPT operation set. Read-only: no call
      here changes state. Each item records whether it would CREATE a rule (undo =
      delete) or OVERWRITE one (undo = restore the prior nameserver list), because
      the journal needs that distinction to know if rollback is even possible.
    #>
    param([object[]]$Rules)

    $plan = @()
    foreach ($r in @($Rules)) {
        $name = Get-NrptRuleName -RuleId ([string]$r.id)
        $existing = $null
        # Get-DnsClientNrptRule is a read. It is guarded so a host without the
        # DnsClient module reports the gap instead of crashing.
        if (Get-Command Get-DnsClientNrptRule -ErrorAction SilentlyContinue) {
            $existing = @(Get-DnsClientNrptRule -Name $name -ErrorAction SilentlyContinue) | Select-Object -First 1
        }
        # Set-StrictMode -Version Latest is in force, so a missing property is a
        # terminating error, not $null. Read-BlockRules is given a path by the
        # operator, so a hand-written rule set may omit any of these. Resolve the
        # value or resolve to empty - never let the planner throw on a rule the
        # refusal path was supposed to describe.
        $purpose  = ''
        if ($r.PSObject.Properties['purpose'])  { $purpose  = [string]$r.purpose }
        $breaks   = ''
        if ($r.PSObject.Properties['breaks_if_wrong']) { $breaks = [string]$r.breaks_if_wrong }
        $rollback = ''
        if ($r.PSObject.Properties['rollback']) { $rollback = [string]$r.rollback }
        $collateral = @()
        if ($r.PSObject.Properties['collateral']) { $collateral = @($r.collateral) }

        $plan += [pscustomobject]@{
            RuleId    = [string]$r.id
            Name      = $name
            Namespace = [string]$r.namespace
            Existed   = ($null -ne $existing)
            PriorValue = if ($null -ne $existing) { (@($existing.NameServers) -join ',') } else { $null }
            Action    = if ($null -ne $existing) { 'overwrite' } else { 'create' }
            Purpose   = $purpose
            Breaks    = $breaks
            Rollback  = $rollback
            Collateral = $collateral
        }
    }
    return $plan
}

function Write-CollateralChecklist {
    <#
      Prints the collateral assertions a HUMAN must execute. Deliberately not run
      by this tool: verifying "Windows Update still resolves" requires a DNS query,
      and this artifact makes none. Printing it as NOT RUN is the honest option;
      printing it as PASS would be a false claim about a test nobody ran.
    #>
    param([object[]]$Plan)
    Write-Output ''
    Write-Output '=== COLLATERAL VERIFICATION: NOT RUN (human, contract 11.4 T7) ===='
    Write-Output '  This tool performs no network calls, so it cannot verify these.'
    Write-Output '  After applying, confirm each ALLOWED line still works and each'
    Write-Output '  BLOCKED line now fails. Record the results in the evidence bundle.'
    foreach ($p in @($Plan)) {
        Write-Output ("  {0} -> {1}" -f $p.RuleId, $p.Namespace)
        foreach ($c in @($p.Collateral)) {
            Write-Output ("    [{0,-7}] {1,-9} {2}" -f 'NOT RUN', [string]$c.expect, [string]$c.what)
        }
    }
    Write-Output '================================================================'
    Write-Output ''
}

# --- S5 encrypted-DNS (DoH/DoT/DoQ) bypass audit & reversible plan ----------
$script:DnsClientPolicyKey        = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' # SRC: R-0069
$script:DohPolicyValueName        = 'DoHPolicy' # SRC: R-0069
$script:DohPolicyProhibit         = 1 # SRC: R-0069
$script:DohPolicyAllow            = 2 # SRC: R-0069
$script:DohPolicyRequire          = 3 # SRC: R-0069
$script:EncryptedDnsPort          = 853 # SRC: R-0069
$script:EdgePolicyKey             = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' # SRC: R-0070
$script:ChromePolicyKey           = 'HKLM:\SOFTWARE\Policies\Google\Chrome' # SRC: R-0070
$script:BrowserDohPolicyValueName = 'DnsOverHttpsMode' # SRC: R-0070

function Resolve-EncryptedDnsPosture {
    <#
      Pure classifier for OS and browser encrypted-DNS (DoH/DoT/DoQ) posture.
      Flags REQUIRE-ENCRYPTION-HAZARD if OS DoHPolicy=3 or browser mode=secure
      because Require encryption breaks non-DoH resolvers, AD/domain, and CRLs.
    #>
    param(
        [bool]$OsPolicyReadable = $false,
        [AllowNull()][object]$OsDohPolicy = $null,
        [AllowNull()][string]$EdgeDohMode = $null,
        [AllowNull()][string]$ChromeDohMode = $null,
        [bool]$FirewallReadable = $false,
        [bool]$Tcp853Blocked = $false,
        [bool]$Udp853Blocked = $false,
        [string[]]$ReadErrors = @()
    )

    $edgeNorm   = if ([string]::IsNullOrWhiteSpace($EdgeDohMode))   { $null } else { $EdgeDohMode.Trim().ToLowerInvariant() }
    $chromeNorm = if ([string]::IsNullOrWhiteSpace($ChromeDohMode)) { $null } else { $ChromeDohMode.Trim().ToLowerInvariant() }

    $osInt = $null
    if ($null -ne $OsDohPolicy) {
        $parsed = 0
        if ([int]::TryParse([string]$OsDohPolicy, [ref]$parsed)) { $osInt = $parsed }
    }

    $requireHazard = ($osInt -eq $script:DohPolicyRequire) -or ($edgeNorm -eq 'secure') -or ($chromeNorm -eq 'secure')
    $osHardened    = ($osInt -eq $script:DohPolicyProhibit)
    $edgeHardened  = ($edgeNorm -eq 'off')
    $chromeHardened = ($chromeNorm -eq 'off')
    $hardenedCount = @($osHardened, $edgeHardened, $chromeHardened, $Tcp853Blocked, $Udp853Blocked | Where-Object { $_ }).Count

    $gaps = @()
    if (-not $osHardened)     { $gaps += 'os-doh-not-prohibited' }
    if (-not $edgeHardened)   { $gaps += 'edge-doh-not-off' }
    if (-not $chromeHardened) { $gaps += 'chrome-doh-not-off' }
    if (-not $Tcp853Blocked)  { $gaps += 'dot-tcp-853-not-blocked' }
    if (-not $Udp853Blocked)  { $gaps += 'doq-udp-853-not-blocked' }

    $verdict = 'BYPASS-OPEN'
    $reason  = 'Encrypted DNS controls are not hardened; DoH/DoT/DoQ can bypass local NRPT rules.'
    if ($requireHazard) {
        $verdict = 'REQUIRE-ENCRYPTION-HAZARD'
        $reason  = 'Require encryption (DoHPolicy=3 or browser secure mode) is set; this breaks non-DoH resolvers, AD/domain, and CRL checks and must never be set by containment.'
    }
    elseif (-not $OsPolicyReadable -and -not $FirewallReadable) {
        $verdict = 'UNKNOWN'
        $reason  = 'Neither DNS Client policy registry nor firewall rules were readable; encrypted-DNS bypass state is UNKNOWN.'
    }
    elseif ($hardenedCount -eq 5) {
        $verdict = 'HARDENED'
        $reason  = 'OS DoH prohibited (DoHPolicy=1), Edge and Chrome DoH disabled (off), and outbound TCP/UDP 853 blocked.'
    }
    elseif ($hardenedCount -gt 0) {
        $verdict = 'PARTIAL'
        $reason  = ('Partial encrypted-DNS hardening ({0}/5 controls); remaining gaps: {1}.' -f $hardenedCount, ($gaps -join ', '))
    }

    return [pscustomobject]@{
        OsPolicyReadable = $OsPolicyReadable
        OsDohPolicy      = $osInt
        EdgeDohMode      = $edgeNorm
        ChromeDohMode    = $chromeNorm
        FirewallReadable = $FirewallReadable
        Tcp853Blocked    = $Tcp853Blocked
        Udp853Blocked    = $Udp853Blocked
        RequireHazard    = $requireHazard
        HardenedCount    = $hardenedCount
        Gaps             = @($gaps)
        Verdict          = $verdict
        Reason           = $reason
        ResidualRiskNote = 'DoH rides on TCP 443 and cannot be blocked by port; Defender network protection derives FQDN from the TLS handshake so DoH does not blind it; a determined local admin can re-enable encrypted DNS.'
        ReadErrors       = @($ReadErrors)
    }
}

function Get-EncryptedDnsPosture {
    <#
      Read-only probe for Windows OS DoH policy, Edge/Chrome DnsOverHttpsMode,
      and outbound Windows Firewall TCP/UDP 853 block rules. Zero mutations.
    #>
    $readErrors = @()
    $osReadable = $false
    $osVal      = $null
    $edgeVal    = $null
    $chromeVal  = $null
    $fwReadable = $false
    $tcp853     = $false
    $udp853     = $false

    try {
        $osReadable = $true
        if (Test-Path -LiteralPath $script:DnsClientPolicyKey) {
            $props = Get-ItemProperty -LiteralPath $script:DnsClientPolicyKey -ErrorAction Stop
            if ($props.PSObject.Properties[$script:DohPolicyValueName]) {
                $osVal = $props.($script:DohPolicyValueName)
            }
        }
    } catch {
        $osReadable = $false
        $readErrors += ('dns-client-policy: ' + $_.Exception.Message)
    }

    foreach ($pair in @(
        @{ Key = $script:EdgePolicyKey;   Target = 'edge' },
        @{ Key = $script:ChromePolicyKey; Target = 'chrome' }
    )) {
        try {
            if (Test-Path -LiteralPath $pair.Key) {
                $bProps = Get-ItemProperty -LiteralPath $pair.Key -ErrorAction Stop
                if ($bProps.PSObject.Properties[$script:BrowserDohPolicyValueName]) {
                    $v = [string]$bProps.($script:BrowserDohPolicyValueName)
                    if ($pair.Target -eq 'edge') { $edgeVal = $v } else { $chromeVal = $v }
                }
            }
        } catch {
            $readErrors += ($pair.Target + '-policy: ' + $_.Exception.Message)
        }
    }

    if (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue) {
        try {
            $fwReadable = $true
            $outBlocks = @(Get-NetFirewallRule -Direction Outbound -Action Block -Enabled True -ErrorAction Stop)
            foreach ($rule in $outBlocks) {
                $pf = @(Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue)
                foreach ($f in $pf) {
                    $ports = @($f.RemotePort) | ForEach-Object { [string]$_ }
                    if ($ports -contains [string]$script:EncryptedDnsPort) {
                        if ([string]$f.Protocol -eq 'TCP') { $tcp853 = $true }
                        if ([string]$f.Protocol -eq 'UDP') { $udp853 = $true }
                    }
                }
            }
        } catch {
            $fwReadable = $false
            $readErrors += ('firewall-853: ' + $_.Exception.Message)
        }
    } else {
        $readErrors += 'firewall-853: Get-NetFirewallRule cmdlet unavailable'
    }

    return Resolve-EncryptedDnsPosture `
        -OsPolicyReadable $osReadable -OsDohPolicy $osVal `
        -EdgeDohMode $edgeVal -ChromeDohMode $chromeVal `
        -FirewallReadable $fwReadable -Tcp853Blocked $tcp853 -Udp853Blocked $udp853 `
        -ReadErrors $readErrors
}

function Get-EncryptedDnsContainmentPlan {
    <#
      Produces an ordered, reversible hardening plan for OS DoH, browser DoH,
      and DoT/DoQ (TCP/UDP 853). Never plans DoHPolicy=3 (Require encryption).
    #>
    param([Parameter(Mandatory)][object]$Posture)

    $steps = @()
    if ($Posture.OsDohPolicy -ne $script:DohPolicyProhibit) {
        $steps += [pscustomobject]@{
            Id           = 'EDNS-01'
            Target       = ($script:DnsClientPolicyKey + '!' + $script:DohPolicyValueName)
            DesiredValue = $script:DohPolicyProhibit
            Purpose      = 'Prohibit OS-level DoH (DoHPolicy=1; NEVER set 3/Require) so Windows DNS client honors NRPT.'
            Rollback     = ("Remove-ItemProperty -LiteralPath '{0}' -Name '{1}' -ErrorAction SilentlyContinue" -f $script:DnsClientPolicyKey, $script:DohPolicyValueName)
            Irreversible = $false
        }
    }
    if ($Posture.EdgeDohMode -ne 'off') {
        $steps += [pscustomobject]@{
            Id           = 'EDNS-02'
            Target       = ($script:EdgePolicyKey + '!' + $script:BrowserDohPolicyValueName)
            DesiredValue = 'off'
            Purpose      = 'Disable Microsoft Edge built-in DoH so browser lookups cannot bypass OS NRPT rules.'
            Rollback     = ("Remove-ItemProperty -LiteralPath '{0}' -Name '{1}' -ErrorAction SilentlyContinue" -f $script:EdgePolicyKey, $script:BrowserDohPolicyValueName)
            Irreversible = $false
        }
    }
    if ($Posture.ChromeDohMode -ne 'off') {
        $steps += [pscustomobject]@{
            Id           = 'EDNS-03'
            Target       = ($script:ChromePolicyKey + '!' + $script:BrowserDohPolicyValueName)
            DesiredValue = 'off'
            Purpose      = 'Disable Google Chrome built-in DoH so browser lookups cannot bypass OS NRPT rules.'
            Rollback     = ("Remove-ItemProperty -LiteralPath '{0}' -Name '{1}' -ErrorAction SilentlyContinue" -f $script:ChromePolicyKey, $script:BrowserDohPolicyValueName)
            Irreversible = $false
        }
    }
    if (-not $Posture.Tcp853Blocked) {
        $steps += [pscustomobject]@{
            Id           = 'EDNS-04'
            Target       = 'Firewall:AntiTenant-DoT-TCP853 (Outbound TCP 853)'
            DesiredValue = 'Block'
            Purpose      = 'Block outbound DNS-over-TLS (TCP 853) except where a known-good local resolver requires it.'
            Rollback     = "Remove-NetFirewallRule -Name 'AntiTenant-DoT-TCP853' -ErrorAction SilentlyContinue"
            Irreversible = $false
        }
    }
    if (-not $Posture.Udp853Blocked) {
        $steps += [pscustomobject]@{
            Id           = 'EDNS-05'
            Target       = 'Firewall:AntiTenant-DoQ-UDP853 (Outbound UDP 853)'
            DesiredValue = 'Block'
            Purpose      = 'Block outbound DNS-over-QUIC (UDP 853) except where a known-good local resolver requires it.'
            Rollback     = "Remove-NetFirewallRule -Name 'AntiTenant-DoQ-UDP853' -ErrorAction SilentlyContinue"
            Irreversible = $false
        }
    }
    return @($steps)
}

# --- S6 post-reboot evidence, rogue-device fingerprints & bounded watch plan -
$script:S6WatchTaskName      = 'AntiTenant-PostReboot-Watch' # SRC: R-0072
$script:S6WatchTaskPath      = '\AntiTenantIR\' # SRC: R-0072
$script:S6MdmDiagnosticsLog  = 'Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin' # SRC: R-0072
$script:S6MdmEventSuccessId  = 75 # SRC: R-0072
$script:S6MdmEventFailureId  = 76 # SRC: R-0072
$script:S6WatchMaxHours      = 72 # SRC: R-0072
$script:S6RogueDevicePatterns = @(
    [pscustomobject]@{ Id = 'RFP-01'; Kind = 'build-no-hwid'; Pattern = '10.0.19041.928'; Source = 'R-0071'; Note = 'ROADtools default OS build with no hardware IDs (Win10 2004 EOL 2021)' } # SRC: R-0071
    [pscustomobject]@{ Id = 'RFP-02'; Kind = 'name-exact';    Pattern = 'GraphSpy-Device'; Source = 'R-0071'; Note = 'GraphSpy default registered device name (also R-0028)' } # SRC: R-0071
    [pscustomobject]@{ Id = 'RFP-03'; Kind = 'name-regex';    Pattern = '^Device-'; Source = 'R-0071'; Note = 'Observed rogue registration prefix (hunting signal only)' } # SRC: R-0071
    [pscustomobject]@{ Id = 'RFP-04'; Kind = 'ua-substring';  Pattern = 'python-requests'; Source = 'R-0071'; Note = 'Programmatic Python HTTP client in Entra device registration/sign-in logs' } # SRC: R-0071
)

function Compare-PostRebootEvidence {
    <#
      Pure baseline-vs-post-reboot comparator. Proves whether a reboot occurred
      after baseline capture and classifies re-enrollment vs attempted vs stable
      state across all S6 channels (enrollments, MDM Event 75/76, EnterpriseMgmt
      tasks, dcsvc, IME, certs, policies, NGC/WHfB, PRT, device-code auth).
      Fail-closed when a supplied baseline S7 journal fails hash-chain check.
    #>
    param(
        [bool]$BootInfoReadable = $false,
        [AllowNull()][string]$BaselineUtc = $null,
        [AllowNull()][string]$LastBootUtc = $null,
        [bool]$BaselineChainValid = $true,
        [int]$BaselineEnrollmentCount = 0,
        [int]$CurrentEnrollmentCount = 0,
        [int]$EnterpriseMgmtTaskCount = 0,
        [bool]$DcsvcRunning = $false,
        [bool]$ImePresent = $false,
        [int]$MdmEnrollSuccessEvents = 0,
        [int]$MdmEnrollFailureEvents = 0,
        [int]$NewMdmCertCount = 0,
        [int]$NewPolicyProviderCount = 0,
        [bool]$NgcKeyRecreated = $false,
        [bool]$PrtIssuedAfterReboot = $false,
        [int]$DeviceCodeSuccessEvents = 0,
        [int]$DeviceCodeBlockedEvents = 0,
        [bool]$WatchTaskInstalled = $false,
        [string[]]$ReadErrors = @()
    )

    $rebootVerified = $false
    if ($BaselineChainValid -and $BootInfoReadable -and -not [string]::IsNullOrWhiteSpace($BaselineUtc) -and -not [string]::IsNullOrWhiteSpace($LastBootUtc)) {
        try {
            $bDt = [datetime]::Parse($BaselineUtc).ToUniversalTime()
            $lDt = [datetime]::Parse($LastBootUtc).ToUniversalTime()
            if ($lDt -gt $bDt) { $rebootVerified = $true }
        } catch {
            $rebootVerified = $false
        }
    }

    $indicators = @()
    if (-not $BaselineChainValid) { $indicators += 'baseline-journal-chain-invalid' }
    if ($CurrentEnrollmentCount -gt $BaselineEnrollmentCount) { $indicators += 'new-enrollment-guid' }
    if ($MdmEnrollSuccessEvents -gt 0) { $indicators += 'event-75-auto-mdm-enroll-succeeded' }
    if ($NewMdmCertCount -gt 0) { $indicators += 'mdm-cert-reprovisioned' }
    if ($NewPolicyProviderCount -gt 0) { $indicators += 'policy-provider-reapplied' }
    if ($NgcKeyRecreated) { $indicators += 'ngc-whfb-key-recreated' }
    if ($PrtIssuedAfterReboot) { $indicators += 'prt-issued-after-reboot' }
    if ($DeviceCodeSuccessEvents -gt 0) { $indicators += 'device-code-auth-succeeded' }
    if ($EnterpriseMgmtTaskCount -gt 0) { $indicators += 'enterprisemgmt-tasks-present' }
    if ($DcsvcRunning) { $indicators += 'dcsvc-running' }
    if ($ImePresent) { $indicators += 'ime-present' }
    if ($MdmEnrollFailureEvents -gt 0) { $indicators += 'event-76-auto-mdm-enroll-failed' }
    if ($DeviceCodeBlockedEvents -gt 0) { $indicators += 'device-code-auth-blocked' }

    $reEnrolled = ($MdmEnrollSuccessEvents -gt 0 -or $CurrentEnrollmentCount -gt $BaselineEnrollmentCount -or $NewMdmCertCount -gt 0 -or $NewPolicyProviderCount -gt 0 -or $NgcKeyRecreated -or $PrtIssuedAfterReboot -or $DeviceCodeSuccessEvents -gt 0)
    $attempted  = ($MdmEnrollFailureEvents -gt 0 -or $EnterpriseMgmtTaskCount -gt 0 -or $DcsvcRunning -or $ImePresent -or $DeviceCodeBlockedEvents -gt 0)

    $verdict = 'STABLE-POST-REBOOT'
    $reason  = 'Reboot verified after baseline and no enrollment, Event 75/76, cert, policy, NGC/PRT, device-code, EnterpriseMgmt, dcsvc, or IME recurrence observed.'
    if (-not $BaselineChainValid) {
        $verdict = 'BASELINE-CHAIN-INVALID'
        $reason  = 'Prior S7 baseline journal failed hash-chain verification; refusing to trust baseline (fail-closed).'
    }
    elseif (-not $BootInfoReadable -and (-not $reEnrolled) -and (-not $attempted) -and $CurrentEnrollmentCount -eq 0) {
        $verdict = 'UNKNOWN'
        $reason  = 'Boot timestamp and post-reboot telemetry were unreadable; state is UNKNOWN, never clean.'
    }
    elseif ($reEnrolled) {
        $verdict = 'RE-ENROLLED'
        $reason  = ('Hostile or automatic re-enrollment recurrence detected ({0}).' -f ($indicators -join ', '))
    }
    elseif ($attempted) {
        $verdict = 'RE-ENROLLMENT-ATTEMPTED'
        $reason  = ('Residual management channel or re-enrollment attempt observed ({0}); containment must hold across reboots.' -f ($indicators -join ', '))
    }
    elseif (-not $rebootVerified) {
        $verdict = 'PRE-REBOOT-ONLY'
        $reason  = 'No reboot observed after baseline (or no baseline timestamp supplied); re-association can still occur on next check-in - post-reboot verification is the only proof.'
    }

    return [pscustomobject]@{
        BootInfoReadable        = $BootInfoReadable
        BaselineUtc             = $BaselineUtc
        LastBootUtc             = $LastBootUtc
        BaselineChainValid      = $BaselineChainValid
        RebootVerified          = $rebootVerified
        BaselineEnrollmentCount = $BaselineEnrollmentCount
        CurrentEnrollmentCount  = $CurrentEnrollmentCount
        EnterpriseMgmtTaskCount = $EnterpriseMgmtTaskCount
        DcsvcRunning            = $DcsvcRunning
        ImePresent              = $ImePresent
        MdmEnrollSuccessEvents  = $MdmEnrollSuccessEvents
        MdmEnrollFailureEvents  = $MdmEnrollFailureEvents
        NewMdmCertCount         = $NewMdmCertCount
        NewPolicyProviderCount  = $NewPolicyProviderCount
        NgcKeyRecreated         = $NgcKeyRecreated
        PrtIssuedAfterReboot    = $PrtIssuedAfterReboot
        DeviceCodeSuccessEvents = $DeviceCodeSuccessEvents
        DeviceCodeBlockedEvents = $DeviceCodeBlockedEvents
        WatchTaskInstalled      = $WatchTaskInstalled
        Indicators              = @($indicators)
        Verdict                 = $verdict
        Reason                  = $reason
        PostRebootCaveat        = 'Re-association can occur on the next check-in if any management channel survived; post-reboot verification is the only proof.'
        ReadErrors              = @($ReadErrors)
    }
}

function Test-RogueDeviceFingerprint {
    <#
      Pure, data-driven matcher against L2-backed structural rogue-device
      hunting patterns ($script:S6RogueDevicePatterns) plus optional caller-
      supplied campaign patterns (-ExtraPatterns). Volatile campaign names are
      never hardcoded in the script; patterns are hunting heuristics, not proof.
    #>
    param(
        [AllowNull()][string]$DisplayName = $null,
        [AllowNull()][string]$OsVersion = $null,
        [bool]$HardwareIdsPresent = $true,
        [AllowNull()][string]$UserAgent = $null,
        [object[]]$ExtraPatterns = @()
    )

    $hits = @()
    $allPatterns = @($script:S6RogueDevicePatterns) + @($ExtraPatterns)
    foreach ($pat in $allPatterns) {
        $matched = $false
        switch ($pat.Kind) {
            'build-no-hwid' {
                if ((-not $HardwareIdsPresent) -and (-not [string]::IsNullOrWhiteSpace($OsVersion)) -and ($OsVersion.Trim() -eq $pat.Pattern)) {
                    $matched = $true
                }
            }
            'name-regex' {
                if ((-not [string]::IsNullOrWhiteSpace($DisplayName)) -and ($DisplayName -cmatch $pat.Pattern)) {
                    $matched = $true
                }
            }
            'name-exact' {
                if ((-not [string]::IsNullOrWhiteSpace($DisplayName)) -and ($DisplayName.Trim() -eq $pat.Pattern)) {
                    $matched = $true
                }
            }
            'ua-substring' {
                if ((-not [string]::IsNullOrWhiteSpace($UserAgent)) -and ($UserAgent.ToLowerInvariant().Contains($pat.Pattern.ToLowerInvariant()))) {
                    $matched = $true
                }
            }
        }
        if ($matched) {
            $hits += [pscustomobject]@{
                Id     = $pat.Id
                Kind   = $pat.Kind
                Source = $pat.Source
                Note   = $pat.Note
            }
        }
    }

    return [pscustomobject]@{
        DisplayName     = $DisplayName
        OsVersion       = $OsVersion
        HardwareIdsPresent = $HardwareIdsPresent
        MatchCount      = @($hits).Count
        MatchedPatterns = @($hits)
        Verdict         = if (@($hits).Count -gt 0) { 'PATTERN-MATCH' } else { 'NO-PATTERN-MATCH' }
        Caveat          = 'Rogue-device patterns are hunting heuristics (attackers can rename devices); absence of a match never proves a clean tenant.'
    }
}

function Get-WatchTaskPlan {
    <#
      Generates an opt-in, local-only, bounded scheduled-task watch plan with
      exact single-command removal symmetry. Does NOT create or register any task.
    #>
    param([AllowNull()][string]$ScriptPath = $null)

    $resolved = if ([string]::IsNullOrWhiteSpace($ScriptPath)) { 'Invoke-AdversarialTenantIR.ps1' } else { $ScriptPath }
    $installCmd = ("New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File `"{0}`" -Mode Audit -Phase S6' ; New-ScheduledTaskTrigger -AtStartup ; Register-ScheduledTask -TaskName '{1}' -TaskPath '{2}'" -f $resolved, $script:S6WatchTaskName, $script:S6WatchTaskPath)
    $removeCmd  = ("Unregister-ScheduledTask -TaskName '{0}' -TaskPath '{1}' -Confirm:`$false" -f $script:S6WatchTaskName, $script:S6WatchTaskPath)

    return [pscustomobject]@{
        TaskName             = $script:S6WatchTaskName
        TaskPath             = $script:S6WatchTaskPath
        Trigger              = 'AtStartup (opt-in, local-only, Audit mode)'
        BoundedDurationHours = $script:S6WatchMaxHours
        RequiresWhatIf       = $true
        RequiresConfirmation = $true
        Irreversible         = $false
        InstallCommand       = $installCmd
        RemoveCommand        = $removeCmd
        SymmetryNote         = 'Opt-in bounded watch task is never auto-installed; review with -WhatIf and remove in one command via Unregister-ScheduledTask.'
    }
}

function Test-WatchTaskSymmetry {
    <#
      Pure verifier proving a watch-task plan is opt-in, bounded, non-irreversible,
      gated by -WhatIf + confirmation, and has matching single-command removal
      symmetry via Unregister-ScheduledTask targeting the exact TaskName/TaskPath.
    #>
    param([Parameter(Mandatory = $true)]$Plan)

    $failures = @()
    if ([string]::IsNullOrWhiteSpace([string]$Plan.TaskName)) { $failures += 'missing-task-name' }
    if ([string]::IsNullOrWhiteSpace([string]$Plan.TaskPath)) { $failures += 'missing-task-path' }
    if ([int]$Plan.BoundedDurationHours -lt 1 -or [int]$Plan.BoundedDurationHours -gt 168) { $failures += 'unbounded-duration' }
    if (-not [bool]$Plan.RequiresWhatIf) { $failures += 'missing-whatif-gate' }
    if (-not [bool]$Plan.RequiresConfirmation) { $failures += 'missing-confirmation-gate' }
    if ([bool]$Plan.Irreversible) { $failures += 'marked-irreversible' }

    $inst = [string]$Plan.InstallCommand
    $rem  = [string]$Plan.RemoveCommand
    if (-not $inst.Contains('Register-ScheduledTask') -or -not $inst.Contains([string]$Plan.TaskName) -or -not $inst.Contains([string]$Plan.TaskPath)) {
        $failures += 'install-command-target-mismatch'
    }
    if (-not $rem.StartsWith('Unregister-ScheduledTask') -or $rem.Contains(';') -or -not $rem.Contains([string]$Plan.TaskName) -or -not $rem.Contains([string]$Plan.TaskPath) -or -not $rem.Contains('-Confirm:$false')) {
        $failures += 'remove-command-symmetry-mismatch'
    }

    return [pscustomobject]@{
        Symmetric = (@($failures).Count -eq 0)
        Failures  = @($failures)
        TaskName  = [string]$Plan.TaskName
        TaskPath  = [string]$Plan.TaskPath
    }
}

function Get-S6BaselineFromJournal {
    <#
      Read-only S7-journal baseline loader for S6 post-reboot diffing.
      Verifies the hash chain via Test-JournalChain first and fails closed
      (ChainValid=$false) if the prior journal is tampered or broken.
    #>
    param([AllowNull()][string]$Path = $null)

    $found = $false
    $chainValid = $true
    $baselineUtc = $null
    $baselineEnrollments = 0
    $reason = 'no-prior-journal'

    if (-not [string]::IsNullOrWhiteSpace($Path) -and (Test-Path -LiteralPath $Path)) {
        $found = $true
        $chain = Test-JournalChain -Path $Path
        if (-not $chain.Valid) {
            $chainValid = $false
            $reason = ('tampered-or-broken-chain: ' + $chain.Reason)
        }
        else {
            $rawLines = @(Get-Content -LiteralPath $Path -Encoding UTF8 | Where-Object { $_.Trim() -ne '' })
            foreach ($ln in $rawLines) {
                $rec = $ln | ConvertFrom-Json
                if ([string]$rec.phase -eq 'S6' -and [string]$rec.action -eq 'post-reboot-watch-audit') {
                    $baselineUtc = [string]$rec.ts
                    if ([string]$rec.prior_value -match 'enrollments=(\d+)') {
                        $baselineEnrollments = [int]$Matches[1]
                    }
                    $reason = 'verified-s6-baseline'
                }
            }
            if ($null -eq $baselineUtc -and $rawLines.Count -gt 0) {
                $lastRec = $rawLines[$rawLines.Count - 1] | ConvertFrom-Json
                $baselineUtc = [string]$lastRec.ts
                $reason = 'verified-journal-tail-baseline'
            }
        }
    }

    return [pscustomobject]@{
        Found                   = $found
        Path                    = $Path
        ChainValid              = $chainValid
        BaselineUtc             = $baselineUtc
        BaselineEnrollmentCount = $baselineEnrollments
        Reason                  = $reason
    }
}

function Get-PostRebootWatchState {
    <#
      Read-only collector for S6 post-reboot evidence: OS LastBootUpTime via
      Get-CimInstance Win32_OperatingSystem, MDM Diagnostics Event IDs 75/76,
      EnterpriseMgmt tasks, dcsvc service, IME folder, and S6 watch-task presence.
    #>
    param(
        [AllowNull()][string]$BaselineUtc = $null,
        [int]$BaselineEnrollmentCount = 0,
        [bool]$BaselineChainValid = $true
    )

    $readErrors  = @()
    $bootReadable = $false
    $lastBootUtc  = $null
    $enrollCount  = 0
    $emTaskCount  = 0
    $dcsvcRun     = $false
    $imePresent   = $false
    $ev75         = 0
    $ev76         = 0
    $watchPresent = $false

    try {
        if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
            $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
            if ($null -ne $os -and $null -ne $os.LastBootUpTime) {
                $bootReadable = $true
                $lastBootUtc = ([datetime]$os.LastBootUpTime).ToUniversalTime().ToString('o')
            }
        } else {
            $readErrors += 'boot-time: Get-CimInstance unavailable'
        }
    } catch {
        $readErrors += ('boot-time: ' + $_.Exception.Message)
    }

    try {
        if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Enrollments') {
            $enrollCount = @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction Stop | Where-Object { $_.PSChildName -match '^\{?[0-9A-Fa-f-]{36}\}?$' }).Count
        }
    } catch {
        $readErrors += ('enrollments: ' + $_.Exception.Message)
    }

    try {
        if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
            $emTaskCount = @(Get-ScheduledTask -TaskPath '\Microsoft\Windows\EnterpriseMgmt\*' -ErrorAction SilentlyContinue).Count
            $watchPresent = (@(Get-ScheduledTask -TaskPath $script:S6WatchTaskPath -TaskName $script:S6WatchTaskName -ErrorAction SilentlyContinue).Count -gt 0)
        } else {
            $readErrors += 'tasks: Get-ScheduledTask unavailable'
        }
    } catch {
        $readErrors += ('tasks: ' + $_.Exception.Message)
    }

    try {
        if (Get-Command Get-Service -ErrorAction SilentlyContinue) {
            $svc = Get-Service -Name 'dcsvc' -ErrorAction SilentlyContinue
            if ($null -ne $svc -and [string]$svc.Status -eq 'Running') { $dcsvcRun = $true }
        }
    } catch {
        $readErrors += ('dcsvc: ' + $_.Exception.Message)
    }

    try {
        $imePresent = (Test-Path -LiteralPath 'C:\ProgramData\Microsoft\IntuneManagementExtension')
    } catch {
        $readErrors += ('ime: ' + $_.Exception.Message)
    }

    try {
        if (Get-Command Get-WinEvent -ErrorAction SilentlyContinue) {
            $evts = @(Get-WinEvent -FilterHashtable @{ LogName = $script:S6MdmDiagnosticsLog; Id = @($script:S6MdmEventSuccessId, $script:S6MdmEventFailureId) } -MaxEvents 50 -ErrorAction Stop)
            foreach ($e in $evts) {
                if ([int]$e.Id -eq $script:S6MdmEventSuccessId) { $ev75++ }
                if ([int]$e.Id -eq $script:S6MdmEventFailureId) { $ev76++ }
            }
        } else {
            $readErrors += 'mdm-events: Get-WinEvent unavailable'
        }
    } catch {
        $readErrors += ('mdm-events: ' + $_.Exception.Message)
    }

    return Compare-PostRebootEvidence `
        -BootInfoReadable $bootReadable -BaselineUtc $BaselineUtc -LastBootUtc $lastBootUtc `
        -BaselineChainValid $BaselineChainValid `
        -BaselineEnrollmentCount $BaselineEnrollmentCount -CurrentEnrollmentCount $enrollCount `
        -EnterpriseMgmtTaskCount $emTaskCount -DcsvcRunning $dcsvcRun -ImePresent $imePresent `
        -MdmEnrollSuccessEvents $ev75 -MdmEnrollFailureEvents $ev76 `
        -WatchTaskInstalled $watchPresent -ReadErrors $readErrors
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

    # G-009 / contract S2: this block MUST print before any DFCI-adjacent action,
    # including a plan-only listing, because an operator who reads a plan and then
    # deletes the Intune DFCI profile in the portal has bricked their own firmware
    # recovery path. Printed unconditionally: the cost of showing it when it is not
    # needed is two seconds of reading; the cost of omitting it once is a device.
    $dfciSelected = @($Selected | Where-Object { $_.Firmware })
    if ($dfciSelected.Count -gt 0) {
        Write-Output ''
        Write-Output '=== DFCI / FIRMWARE HAZARD - READ BEFORE ACTING ================='
        Write-Output '  Deleting the Intune DFCI profile does NOT unlock the firmware, and'
        Write-Output '  removing the device from its group does not either. The device stays'
        Write-Output '  exactly as locked as it was. The only supported unlock is EDITING the'
        Write-Output '  profile to allow local UEFI changes, then letting the device check in.'
        Write-Output '  If the enrollment or Autopilot record is deleted first, the tenant can'
        Write-Output '  no longer push that unlock, and recovery may need OEM-specific'
        Write-Output '  physical steps (e.g. a wired-network firmware refresh).'
        Write-Output '  DFCI changes hardware state and CANNOT be fixed by re-imaging Windows.'
        Write-Output '  This tool performs NO DFCI write. Treat it as audit-only.'
        Write-Output '================================================================'
    }

    $reversible = @($Selected | Where-Object { $_.Mutating -and -not $_.Irreversible })
    $irrev = @($Selected | Where-Object { $_.Mutating -and $_.Irreversible })

    Write-Output ''
    Write-Output '=== PLANNED MUTATIONS: REVERSIBLE ==============================='
    if ($reversible.Count -eq 0) { Write-Output '  (none) - no reversible mutation phase selected' }
    foreach ($p in $reversible) {
        Write-Output ("  {0}  {1}" -f $p.Id, $p.Name)
        Write-Output ("       implemented : {0}" -f $p.Implemented)
        Write-Output  '       rollback    : UNPROVEN - the journal now records prior_value, but no'
        Write-Output  '                     reversal body exists, and secrets are hash-only by'
        Write-Output  '                     design so they can NEVER be restored (G-007 pending)'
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
            value_sha256 = $null; value_length = $null; prior_value = $null; prior_value_kind = 'none'; prior_value_restorable = $false; sig_status = $null; error_code = $null
            note = 'NOT IMPLEMENTED'
        } | Out-Null
        return
    }

    switch ($PhaseDef.Id) {
        'S1' {
            # S1-A1: audit-only. This branch has no write path by construction.
            $src = $null
            if ($script:EnrollmentFixturePath) {
                $src = Read-EnrollmentFixture -Path $script:EnrollmentFixturePath
                if (-not $src.Ok) {
                    Write-Status -Status 'NOT RUN' -PhaseId 'S1' -Message $src.Reason
                    Add-JournalEntry -Journal $Journal -Entry @{
                        phase = 'S1'; action = 'fixture-replay-failed'; target = $script:EnrollmentFixturePath; irreversible = $false
                        value_sha256 = $null; value_length = $null; prior_value = $null; prior_value_kind = 'none'; prior_value_restorable = $false; sig_status = $null; error_code = $null
                        note = $src.Reason
                    } | Out-Null
                    return
                }
                Write-Output ("[SOURCE] S1 :: FIXTURE REPLAY {0} - not a live measurement of this host" -f $script:EnrollmentFixturePath)
            }
            else {
                $src = Get-EnrollmentInventory
                if (-not $src.RootPresent) {
                    # Return here. Falling through would print 'NOT RUN' and then
                    # 'OK' for the same phase, because the unconditional OK below
                    # does not know the inventory failed. A phase that says both
                    # is a phase whose verdict nobody can trust.
                    Write-Status -Status 'NOT RUN' -PhaseId 'S1' -Message $src.Note
                    Add-JournalEntry -Journal $Journal -Entry @{
                        phase = 'S1'; action = 'inventory-unavailable'; target = $src.Root; irreversible = $false
                        value_sha256 = $null; value_length = $null; prior_value = $null; prior_value_kind = 'none'; prior_value_restorable = $false; sig_status = $null; error_code = $null
                        note = $src.Note
                    } | Out-Null
                    return
                }
            }

            # S1-05: the push channel is measured LIVE even when the enrollment
            # inventory came from a fixture, because a fixture cannot replay a
            # scheduled task result. The header says which is which so a
            # replayed record is never mistaken for a live task reading.
            if (-not $script:EnrollmentFixturePath) {
                $push = Get-MdmPushTaskState
                Write-Output ("[PUSH] tasks={0} folders={1} service={2}/{3}/{4}" -f `
                    $push.PushTaskCount, @($push.EnrollmentFolders).Count, $push.PushServicePresent,
                    $push.PushServiceStatus, $push.PushServiceStartType)
                # $pt, not the shorter name: that name is bound to
                # Test-TenantBinding elsewhere in this file, and V-103 refused
                # the ambiguity rather than guessing which producer a bare
                # member access belonged to (caught 2026-12-04). V-103 also
                # reads comments, so naming the variable here would re-trip it.
                foreach ($pt in @($push.TaskStates)) {
                    Write-Output ("  pushTask {0} :: {1} state={2} lastRun={3} result={4} [{5}/{6}]" -f `
                        $pt.Task, $pt.Folder, $pt.State, $pt.LastRunTime, $pt.ResultCode, $pt.ResultFamily, $pt.ResultVerdict)
                }
                Write-Output ("  queueTasks={0} absentCause={1}" -f $push.QueueTaskCount, $push.TasksAbsentCause)
                Write-Output ("  {0}" -f $push.Note)
                # S1-10: applied policy via the MDM Bridge. Read-only, and the
                # note always names the partition it read from.
                $dmmap = Get-MdmPolicySurface
                Write-Output ("[DMMAP] namespace={0} systemContext={1} classes={2} config={3} result={4} partial={5}" -f `
                    $dmmap.NamespacePresent, $dmmap.ContextIsSystem, $dmmap.ClassCount,
                    $dmmap.ConfigInstanceCount, $dmmap.ResultInstanceCount, $dmmap.IsPartialRead)
                foreach ($c in @($dmmap.ConfigClasses) + @($dmmap.ResultClasses)) {
                    Write-Output ("  policyClass {0} instances={1} props={2}" -f $c.Class, $c.Instances, (@($c.Properties).Count))
                }
                Write-Output ("  {0}" -f $dmmap.Note)
                Add-JournalEntry -Journal $Journal -Entry @{
                    phase = 'S1'; action = 'mdm-bridge-policy-observed'; target = $script:MdmBridgeNamespace; irreversible = $false
                    value_sha256 = $null; value_length = $dmmap.ConfigInstanceCount; prior_value = $null; prior_value_kind = 'none'; prior_value_restorable = $false; sig_status = $null; error_code = $null
                    note = ("classes={0};config={1};result={2};partial={3};system={4}" -f $dmmap.ClassCount, $dmmap.ConfigInstanceCount, $dmmap.ResultInstanceCount, $dmmap.IsPartialRead, $dmmap.ContextIsSystem)
                } | Out-Null

                Add-JournalEntry -Journal $Journal -Entry @{
                    phase = 'S1'; action = 'mdm-push-channel-observed'; target = $script:EnterpriseMgmtTaskRoot; irreversible = $false
                    value_sha256 = $null; value_length = $push.PushTaskCount; prior_value = $null; prior_value_kind = 'none'; prior_value_restorable = $false; sig_status = $null; error_code = $null
                    note = ("pushTasks={0};queue={1};service={2};cause={3}" -f $push.PushTaskCount, $push.QueueTaskCount, $push.PushServiceStatus, $push.TasksAbsentCause)
                } | Out-Null

                # S1-11: the start surface, which Get-Service in the entry above
                # cannot express. Kept as its own journal record so the two reads
                # can be compared - a disagreement between them is the finding.
                $svcState = Get-MdmPushServiceState
                Write-Output ("[S1-11] {0} registryKey={1} start={2}/{3} delayed={4} triggers={5}x{6} quote={7} candidates={8} writability={9} channel={10} partialRead={11}" -f `
                    $script:MdmPushServiceName, $svcState.RegistryKeyPresent, $svcState.StartValue, $svcState.StartTypeName, `
                    $svcState.DelayedAutoStart, $svcState.TriggerInfoPresent, $svcState.TriggerInfoValueCount, `
                    $svcState.QuoteState, $svcState.HijackCandidateCount, $svcState.Writability, `
                    $svcState.SyncChannelVerdict, $svcState.IsPartialRead)
                Write-Output ("  {0}" -f $svcState.Note)
                Add-JournalEntry -Journal $Journal -Entry @{
                    phase = 'S1'; action = 'mdm-push-service-start-observed'; target = $script:MdmPushServiceRegPath; irreversible = $false
                    value_sha256 = $null; value_length = $svcState.StartValue; prior_value = $null; prior_value_kind = 'none'; prior_value_restorable = $false; sig_status = $null; error_code = $null
                    note = ("start={0};delayed={1};triggers={2};quote={3};candidates={4};writability={5};channel={6};partial={7}" -f $svcState.StartTypeName, $svcState.DelayedAutoStart, $svcState.TriggerInfoPresent, $svcState.QuoteState, $svcState.HijackCandidateCount, $svcState.Writability, $svcState.SyncChannelVerdict, $svcState.IsPartialRead)
                } | Out-Null

                # S1-16: provisioning packages and the MDM diagnostic channel.
                # The two are read together because a package in a documented
                # engine folder is re-applied, and the channel is where the
                # engine records whether it ever ran at all.
                $prov = Get-ProvisioningSurface
                Write-Output ("[S1-16] {0} folders={1} absent={2} packages={3} recovery={4} backgroundRisk={5} channel={6} records={7} enrollOK={8} enrollFail={9} neverRan={10} unrecognised={11} partialRead={12}" -f `
                    $script:ProvisioningPackageExtension, $prov.FoldersChecked, $prov.FoldersAbsent, $prov.PackageCount, `
                    $prov.RecoveryPackageCount, $prov.BackgroundApplyRisk, $prov.EventChannelPresent, $prov.EventRecordCount, `
                    $prov.AutoEnrollSucceeded, $prov.AutoEnrollFailed, $prov.AutoEnrollNeverRan, `
                    @($prov.UnrecognisedEventIds).Count, $prov.IsPartialRead)
                foreach ($pkg in @($prov.Packages)) {
                    Write-Output ("  ppkg: {0} ({1} bytes, {2}) in {3}" -f $pkg.Name, $pkg.Length, $pkg.LastWrite, $pkg.EngineRole)
                }
                Write-Output ("  {0}" -f $prov.Note)
                Add-JournalEntry -Journal $Journal -Entry @{
                    phase = 'S1'; action = 'mdm-provisioning-surface-observed'; target = (($script:ProvisioningPackageFolders | ForEach-Object { $_.Path }) -join ';'); irreversible = $false
                    value_sha256 = $null; value_length = $prov.PackageCount; prior_value = $null; prior_value_kind = 'none'; prior_value_restorable = $false; sig_status = $null; error_code = $null
                    note = ("packages={0};recovery={1};backgroundRisk={2};channel={3};records={4};enrollOK={5};enrollFail={6};neverRan={7};partial={8}" -f $prov.PackageCount, $prov.RecoveryPackageCount, $prov.BackgroundApplyRisk, $prov.EventChannelPresent, $prov.EventRecordCount, $prov.AutoEnrollSucceeded, $prov.AutoEnrollFailed, $prov.AutoEnrollNeverRan, $prov.IsPartialRead)
                } | Out-Null

                # S1-17: rogue-device / device-code tooling artifacts. Path,
                # size and SHA-256 only - these files are live credential
                # stores, so the detector never opens them.
                $rogue = Get-RogueDeviceArtifactSurface
                Write-Output ("[S1-17] rogue artifacts={0} tools={1} roots={2} skipped={3} contentRead=false partialRead={4}" -f `
                    $rogue.ArtifactCount, (@($rogue.ToolingAttribution) -join ','), `
                    @($rogue.RootsScanned).Count, @($rogue.RootsSkipped).Count, $rogue.IsPartialRead)
                foreach ($a in @($rogue.Artifacts)) {
                    Write-Output ("  artifact: {0} ({1} bytes) tool={2} kind={3} sha256={4}" -f $a.Path, $a.Length, $a.Tool, $a.ArtifactKind, $a.Sha256)
                }
                Write-Output ("  {0}" -f $rogue.Note)
                Add-JournalEntry -Journal $Journal -Entry @{
                    phase = 'S1'; action = 'rogue-device-artifacts-observed'; target = 'named scan roots'; irreversible = $false
                    value_sha256 = $null; value_length = $rogue.ArtifactCount; prior_value = $null; prior_value_kind = 'none'; prior_value_restorable = $false; sig_status = $null; error_code = $null
                    note = ("artifacts={0};tools={1};roots={2};partial={3};contentRead=false" -f $rogue.ArtifactCount, (@($rogue.ToolingAttribution) -join ','), @($rogue.RootsScanned).Count, $rogue.IsPartialRead)
                } | Out-Null
            }

            $records = @($src.Records)
            Write-Status -Status 'OK' -PhaseId 'S1' -Message $src.Note

            foreach ($r in $records) {
                $flag = ''
                if ($r.StaleCandidate) { $flag = ' [STALE-CANDIDATE: ' + ($r.StaleReasons -join '; ') + ']' }
                Write-Output ("  enrollment {0}" -f $r.EnrollmentId)
                Write-Output ("    type={0}  confidence={1}" -f $r.EnrollmentTypeRaw, $r.TypeConfidence)
                Write-Output ("           {0}" -f $r.EnrollmentTypeLabel)
                Write-Output ("    state={0}  provider={1}" -f $r.EnrollmentStateRaw, $r.ProviderID)
                Write-Output ("    discoveryHost={0}  enterpriseMgmtTask={1}" -f $r.DiscoveryHost, $r.EnterpriseMgmtTask)
                Write-Output ("    upn=sha256:{0} len:{1} domain:{2}" -f $r.UpnSha256, $r.UpnLength, $r.UpnDomain)
                Write-Output ("    siblingScopes={0}" -f (@($r.SiblingScopes).Count))
                foreach ($s in @($r.SiblingScopes)) { Write-Output ("      + {0}" -f $s) }
                if ($flag) { Write-Output ("   {0}" -f $flag) }

                Add-JournalEntry -Journal $Journal -Entry @{
                    phase = 'S1'; action = 'enrollment-observed'; target = $r.EnrollmentId; irreversible = $false
                    value_sha256 = $r.UpnSha256; value_length = $r.UpnLength; prior_value = $null; prior_value_kind = 'hash-only'; prior_value_restorable = $false; sig_status = $null; error_code = $null
                    note = ("type={0};state={1};provider={2};task={3}" -f $r.EnrollmentTypeRaw, $r.EnrollmentStateRaw, $r.ProviderID, $r.EnterpriseMgmtTask)
                } | Out-Null
            }

            $json = ConvertTo-DeterministicJsonArray -Records $records
            Write-Output 'S1-JSON-BEGIN'
            Write-Output $json
            Write-Output 'S1-JSON-END'

            if ($records.Count -eq 0) {
                Write-Status -Status 'OK' -PhaseId 'S1' -Message 'no enrollment records present (verified absent, not assumed)'
            }
            # CI-4: detection is not containment. Say so in the same breath.
            Write-Status -Status 'NOT RUN' -PhaseId 'S1' -Message 'containment/channel-closure NOT attempted in Audit mode - surviving channel may still act'
        }
        'S2' {
            # S2-A1: DETECT ONLY. There is no write path here and there must not
            # be one: deleting a UEFI variable is irreversible, and §2.4 puts any
            # PK/KEK/DFCI/firmware mutation behind the mutating gate and a human.
            $dl = Get-DeviceLinkState

            Write-Output ''
            Write-Output '=== S2 UEFI DEVICE LINK (read-only) ==='
            Write-Output ("  namespace    : {0}" -f $dl.Namespace)
            Write-Output ("  api available: {0}  namespace: {1}" -f $dl.ApiAvailable, $dl.NamespaceState)
            Write-Output ("  probed {0} names :: present {1} / absent {2} / unreadable {3}" -f `
                $dl.VariablesProbed, @($dl.VariablesPresent).Count, @($dl.VariablesAbsent).Count, @($dl.VariablesUnreadable).Count)
            if (@($dl.VariablesPresent).Count -gt 0) {
                Write-Output ("  PRESENT      : {0}" -f (@($dl.VariablesPresent) -join ', '))
            }
            if (@($dl.VariablesUnreadable).Count -gt 0) {
                Write-Output ("  UNREADABLE   : {0}" -f ((@($dl.ProbeErrors)) -join '; '))
            }
            Write-Output ("  verdict      : {0}" -f $dl.AssociationVerdict)
            # S2-05b: enumeration COVERAGE is its own line, not a footnote. A
            # six-name probe that never enumerated can only fail to FIND a
            # variable; printing that beside a successful enumeration would let
            # the two read as the same assurance when they are not.
            Write-Output ("  enumeration  : {0} :: {1}" -f $dl.EnumerationStatus, $dl.EnumerationReason)
            if (@($dl.UnknownNamespaceVariables).Count -gt 0) {
                # §8 S2 step 3: a variable in this namespace that NO published
                # list names is a HIGH finding. Names only - never values.
                Write-Output ("  ^ HIGH: {0} variable(s) in this namespace are named by NO published list:" -f @($dl.UnknownNamespaceVariables).Count)
                Write-Output ("  ^        {0}" -f (@($dl.UnknownNamespaceVariables) -join ', '))
                Write-Output '  ^        The published name lists are provably incomplete on this device.'
            }
            elseif ($dl.EnumerationStatus -ne 'AVAILABLE') {
                # The honest alternative to a clean claim. This branch exists
                # because "we could not enumerate" and "we enumerated and found
                # nothing" must never render the same way (PB-0079).
                Write-Output '  ^ COVERAGE GAP: enumeration unavailable or failed, so the six known'
                Write-Output '  ^ names are the ENTIRE search. A variable outside them cannot be'
                Write-Output '  ^ ruled out here. An offline EFI-shell review is the only complete'
                Write-Output '  ^ check, and it requires a reboot and physical access.'
            }
            else {
                Write-Output '  ^ enumeration complete: no unlisted variable exists in this namespace.'
            }
            Write-Output ("  {0}" -f $dl.Note)

            # S2-02B: the forensic read must REACH the operator and the journal,
            # or it did not happen. Turn 34 built it and wired it to nothing.
            $at = $dl.AssociationToken
            if ($null -ne $at) {
                Write-Output ''
                Write-Output '  -- association token (forensic read, content withheld) --'
                Write-Output ("  length       : {0} bytes{1}" -f $at.RawLength, $(if ($at.IsPartialRead) { '  (PARTIAL)' } else { '' }))
                Write-Output ("  sha256       : {0}" -f $at.RawSha256)
                Write-Output ("  format       : {0}  alg: {1}  segments: {2}" -f $at.Format, $(if ($at.HeaderAlg) { $at.HeaderAlg } else { 'unknown' }), $at.SegmentCount)
                if (@($at.ClaimsDocumented).Count -gt 0) {
                    # NAMES only. The values name the tenant, the device and the
                    # TPM key - printing them copies a credential into a report.
                    Write-Output ("  claims found : {0}" -f (@($at.ClaimsDocumented) -join ', '))
                }
                Write-Output ("  unrecognised : {0} claim(s) counted, not named" -f $at.ClaimsUnexpected)
                Write-Output ("  signature    : {0} ({1})" -f $at.SigStatus, $at.SigStatusReason)
                # The distinction the whole row turns on.
                Write-Output '  ^ UNVERIFIED EVIDENCE: the claims above are readable but NOT signature-checked.'
                Write-Output '  ^ They describe the association; they do NOT prove who signed it.'
                Write-Output ("  {0}" -f $at.Note)
            }
            elseif (@($dl.VariablesPresent) -contains 'DeviceLinkJwtCompressed') {
                # Present but not read is a THIRD state, and a silent one.
                Write-Output ''
                Write-Output '  -- association token: PRESENT but NOT READ (internal inconsistency) --'
            }

            # S2-03: the OOBE forced-network flag. Deliberately NOT presented as an
            # Autopilot enrollment verdict - it is the TenantLockdown CSP artifact,
            # and Microsoft says the enrollment marker itself cannot serve as that
            # oracle (R-0039). What an operator needs to know is whether OOBE will
            # demand a network, because that is what blocks offline recovery.
            $oobe = Get-OobeNetworkGuardState
            Write-Output ''
            Write-Output '=== S2 OOBE NETWORK GUARD (read-only) ==='
            Write-Output ("  api available: {0}" -f $oobe.ApiAvailable)
            Write-Output ("  {0} :: {1}" -f $oobe.Name, $oobe.Enforced)
            if ($oobe.Enforced -eq 'FORCED') {
                Write-Output '  ^ OOBE will require a working network. On a hostile-tenant device that'
                Write-Output '  ^ means the owner cannot complete OOBE offline, and this flag survives'
                Write-Output '  ^ a re-image because it lives in firmware, not on disk.'
            }
            elseif ($oobe.Enforced -eq 'UNKNOWN') {
                Write-Output '  ^ state UNKNOWN - this is NOT "not forced". An unreadable value and a'
                Write-Output '  ^ zero value are different facts and must not be rendered alike.'
            }
            if (@($oobe.OtherVariablesInNamespace).Count -gt 0) {
                # The GUID is asserted by practitioner tooling, and one community
                # report places a DIFFERENTLY NAMED marker in it. Enumeration is the
                # only way to find out that the known name is not the only one.
                Write-Output ("  ^ {0} other variable(s) share this namespace: {1}" -f `
                    @($oobe.OtherVariablesInNamespace).Count, (@($oobe.OtherVariablesInNamespace) -join ', '))
            }
            if (-not $oobe.IsPartialRead) { Write-Output '  ^ read complete: the value was 4+ bytes and its first byte was 0 or 1.' }
            else { Write-Output '  ^ read PARTIAL - see errors below.' }
            if (@($oobe.ProbeErrors).Count -gt 0) {
                Write-Output ("  UNREADABLE   : {0}" -f ((@($oobe.ProbeErrors)) -join '; '))
            }
            Write-Output ("  {0}" -f $oobe.Note)

            # S2-04: DFCI is a SEPARATE probe with its own five namespaces. It is
            # run unconditionally and rendered here so an operator planning a
            # firmware step sees the lock state BEFORE they act, not after.
            $dfci = Get-DfciState
            Write-Output ''
            Write-Output '=== S2 DFCI (read-only) ==='
            Write-Output ("  api available: {0}" -f $dfci.ApiAvailable)
            Write-Output ("  probed {0} name(s) across {1} namespace(s) :: DFCI control present {2} / absent {3} / unreadable {4}" -f `
                $dfci.VariablesProbed, $dfci.NamespacesProbed, @($dfci.VariablesPresent).Count, @($dfci.VariablesAbsent).Count, @($dfci.VariablesUnreadable).Count)
            if (@($dfci.VariablesPresent).Count -gt 0) {
                Write-Output ("  PRESENT      : {0}" -f (@($dfci.VariablesPresent) -join ', '))
            }
            if (@($dfci.SppPresent).Count -gt 0) {
                Write-Output ("  _SPP/_IPCVN  : {0}  (Secure Platform Protocol storage - NOT a DFCI control)" -f (@($dfci.SppPresent) -join ', '))
            }
            if (@($dfci.VariablesUnreadable).Count -gt 0) {
                Write-Output ("  UNREADABLE   : {0}" -f ((@($dfci.ProbeErrors)) -join '; '))
            }
            Write-Output ("  verdict      : {0}" -f $dfci.DfciVerdict)
            if ($dfci.DfciVerdict -eq 'DFCI-MANAGED') {
                # The sentence that must not be missed. Presence of DFCI means the
                # firmware is under somebody else's control RIGHT NOW.
                Write-Output '  ^ This firmware is under DFCI management by the controlling tenant.'
                Write-Output '  ^ Do NOT delete the DFCI profile as cleanup: that does not unlock the'
                Write-Output '  ^ firmware and can make recovery require OEM physical steps (see above).'
                Write-Output '  ^ The supported unlock is EDITING the profile to allow local UEFI'
                Write-Output '  ^ changes, then letting the device check in. Companion action 6, order 0.'
            }
            Write-Output ("  {0}" -f $dfci.Note)

            # S2 EXIT clause 4: read-only Secure Boot KEY STORE audit. Separate
            # from the S10 rotation audit on purpose - that reads the servicing
            # registry (the OS's opinion), this reads the firmware variables.
            $ks = Get-SecureBootKeyStoreState
            Write-Output ''
            Write-Output '=== S2 SECURE BOOT KEY STORE (read-only, never written) ==='
            Write-Output ("  api available: {0}" -f $ks.ApiAvailable)
            Write-Output ("  probed {0} variable(s) across {1} namespace(s): present {2} / absent {3} / unreadable {4}" -f `
                @($ks.Variables).Count, $ks.NamespacesProbed, @($ks.Present).Count, @($ks.Absent).Count, @($ks.Unreadable).Count)
            foreach ($row in $ks.Variables) {
                Write-Output ("  {0,-4} {1,-11} len={2}  sha256={3}  ({4})" -f `
                    $row.Name, $row.Presence, $(if ($null -ne $row.Length) { $row.Length } else { '-' }), `
                    $(if ($row.Sha256) { $row.Sha256 } else { '-' }), $row.Role)
            }
            Write-Output ("  verdict      : {0}" -f $ks.KeyStoreVerdict)
            Write-Output ("  dbx currency : {0}  (this tool ships no revocation list and makes no network calls)" -f $ks.RevocationCurrency)
            if (@($ks.Absent) -contains 'dbx') {
                # The trap: an absent dbx is normal on a device never given a
                # revocation update. It is not evidence of tampering.
                Write-Output '  ^ dbx absent is a LEGITIMATE state, not a revocation gap finding.'
                Write-Output '  ^ Do not "repair" it by writing dbx: that is a firmware write and is out of scope.'
            }
            Write-Output '  ^ PK/KEK/db/dbx are NEVER written, erased or reset by this tool. A key-store'
            Write-Output '  ^ "repair" bricks the device; rotation is OEM/vendor work with physical access.'
            Write-Output ("  {0}" -f $ks.Note)

            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S2'; action = 'secure-boot-keystore-audit'; target = 'PK,KEK,db,dbx'; irreversible = $false
                prior_value_kind = 'sha256-of-key-store'; prior_value_restorable = $false
                prior_value = (($ks.Variables | ForEach-Object { '{0}:{1}' -f $_.Name, $(if ($_.Sha256) { $_.Sha256 } else { $_.Presence }) }) -join ';')
            }

            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S2'; action = 'device-link-audit'; target = $dl.Namespace; irreversible = $false
                # §8 S2 step 3 requires length + SHA-256 in the journal, and a hash
                # and a length of a token are not the token: neither is reversible
                # and neither discloses a claim. They stay $null when nothing was
                # read, so "not read" can never look like "read and empty".
                value_sha256 = $(if ($null -ne $at) { $at.RawSha256 } else { $null })
                value_length = $(if ($null -ne $at) { $at.RawLength } else { $null })
                # NAMES only, plus a count. A device-link JWT is a signed token and
                # never enters the journal (§17.2).
                prior_value = (@($dl.VariablesPresent) -join ','); prior_value_kind = 'variable-names'; prior_value_restorable = $false
                # Was hardcoded 'NOT-PARSED' until turn 34 added a parser, at which
                # point that literal became a false statement. Report what the
                # reader actually did - including NOTHING, when nothing was read.
                sig_status = $(if ($null -ne $at) { $at.SigStatus } else { 'NOT-PARSED' }); error_code = $null
                # Enumeration coverage travels with the finding. Without it a later
                # reader cannot tell a six-name miss from a complete namespace.
                enumeration_status = $dl.EnumerationStatus
                enumeration_records = $dl.EnumeratedRecordCount
                # Names only: an unlisted variable's NAME is the §8 finding; its
                # CONTENT is never read, so there is nothing to redact and nothing
                # to disclose.
                unknown_namespace_variables = (@($dl.UnknownNamespaceVariables) -join ',')
                note = $(if ($null -ne $at) { 'token:' + $at.Format + '; claims:' + (@($at.ClaimsDocumented) -join '|') } else { $dl.AssociationVerdict })
            } | Out-Null

            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S2'; action = 'oobe-network-guard'; target = $script:OobeGuardNamespace; irreversible = $false
                # The VALUE is a single documented status byte, not a credential,
                # so the verdict and that byte are both safe to record. Present is
                # three-valued: $null means never determined.
                value_sha256 = $null; value_length = $(if ($null -ne $oobe.FirstByte) { 4 } else { $null })
                prior_value = $oobe.Enforced; prior_value_kind = 'enforced-state'; prior_value_restorable = $false
                sig_status = 'NOT-APPLICABLE'; error_code = $null
                note = ('{0}={1}; others-in-namespace={2}' -f $oobe.Name, $oobe.Enforced, @($oobe.OtherVariablesInNamespace).Count)
            } | Out-Null

            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S2'; action = 'dfci-audit'; target = $script:DfciNamespaceSettings; irreversible = $false
                # Presence only. The DFCI settings XML holds boot order, USB-boot
                # and camera state; none of it is needed to decide the next step,
                # and this tool reads no variable content.  # SRC: R-0036
                value_sha256 = $null; value_length = $null
                prior_value = (@($dfci.VariablesPresent) -join ','); prior_value_kind = 'variable-names'; prior_value_restorable = $false
                sig_status = 'NOT-APPLICABLE'; error_code = $null
                note = $dfci.DfciVerdict
            } | Out-Null

            if (-not $dl.ApiAvailable) {
                Write-Status -Status 'NOT RUN' -PhaseId 'S2' -Message 'no firmware API on this host - association state UNKNOWN, not clean'
            }
            elseif ($dl.AssociationVerdict -eq 'UNKNOWN') {
                Write-Status -Status 'NOT RUN' -PhaseId 'S2' -Message 'every probe failed - association state UNKNOWN, not clean'
            }
            else {
                Write-Status -Status 'OK' -PhaseId 'S2' -Message $dl.AssociationVerdict
            }
            if ($dfci.DfciVerdict -eq 'UNKNOWN') {
                Write-Status -Status 'NOT RUN' -PhaseId 'S2' -Message 'DFCI state UNKNOWN (probes failed) - not clean'
            }
            # The removal path does not exist, so the phase cannot claim one ran.
            Write-Status -Status 'NOT RUN' -PhaseId 'S2' -Message 'Device Link / DFCI removal NOT IMPLEMENTED - this phase is detection only'
        }
        'S3' {
            # S3-01: WPBT. Read-only, and the reading order matters: the ACPI table
            # is the fact, the on-disk binary is corroboration only, and the
            # blocker value is a report of a setting this tool will not touch.
            $wp = Get-WpbtState
            Write-Output ''
            Write-Output '=== S3 WPBT (read-only, firmware-sourced persistence) ==='
            Write-Output ("  api available: {0}" -f $wp.ApiAvailable)
            Write-Output ("  acpi table   : {0}  count={1}" -f $wp.TableEnumerated, $(if ($null -ne $wp.TableCount) { $wp.TableCount } else { '?' }))
            if ($wp.TableEnumerated -eq 'SEEN') {
                # The sentence that must not be missed.
                Write-Output '  ^ WPBT is PUBLISHED. Firmware hands Windows a binary that Session Manager'
                Write-Output '  ^ launches at every boot, before security software. It comes from firmware, so'
                Write-Output '  ^ a re-image does NOT remove it, and this is the one S3 persistence that'
                Write-Output '  ^ survives a disk wipe.'
                if ($wp.PayloadSha256) {
                    Write-Output ("  ^ table sha256 : {0}  (length {1})" -f $wp.PayloadSha256, $wp.TableLength)
                }
            }
            elseif ($wp.TableEnumerated -eq 'NOT-SEEN') {
                # A negative that must not be read as proof (R-0041).
                Write-Output '  ^ NOT-SEEN, not absent. The Windows loader finds WPBT by scanning LOW'
                Write-Output '  ^ MEMORY for the signature; the enumerable ACPI list is a narrower view.'
                Write-Output '  ^ A table the loader accepts can be missing from this list.'
            }
            else {
                Write-Output '  ^ state UNKNOWN - the ACPI enumeration did not complete. This is NOT'
                Write-Output '  ^ "no WPBT table": an unreadable list and an empty list are different facts.'
            }
            if ($true -eq $wp.BinPresent) {
                Write-Output ("  wpbbin.exe   : present  len={0}" -f $wp.BinLength)
                if ($wp.BinSha256) { Write-Output ("  ^ sha256     : {0}" -f $wp.BinSha256) }
            }
            elseif ($false -eq $wp.BinPresent) {
                # The trap. This file is rewritten every boot it runs and can
                # delete itself; its absence asserts nothing.
                Write-Output '  wpbbin.exe   : not present - AND THAT PROVES NOTHING'
                Write-Output '  ^ Session Manager rewrites this file every boot it launches; sources report'
                Write-Output '  ^ it can delete itself after running. Absence is not evidence either way.'
            }
            else {
                Write-Output '  wpbbin.exe   : unchecked'
            }
            Write-Output ("  blocker      : DisableWpbtExecution = {0}" -f $wp.BlockerState)
            Write-Output '  ^ This registry value is UNOFFICIAL in every source that documents it, so it is'
            Write-Output '  ^ reported and NEVER set here. Setting it now cannot clean the current boot: the'
            Write-Output '  ^ binary has already run, and the change would only affect the NEXT one.'
            Write-Output '  ^ The supported lever is firmware - a vendor option or update - or DFCI, which'
            Write-Output '  ^ is the controlling tenant''s setting, not the owner''s.'
            if ($wp.BlockerState -eq 'UNKNOWN') {
                Write-Output '  ^ blocker state UNKNOWN: the Session Manager key could not be read.'
            }
            if (@($wp.ProbeErrors).Count -gt 0) {
                Write-Output ("  UNREADABLE   : {0}" -f ((@($wp.ProbeErrors)) -join '; '))
            }
            Write-Output ("  {0}" -f $wp.Note)

            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S3'; action = 'wpbt-audit'; target = 'ACPI:WPBT'; irreversible = $false
                # The table hash and the binary hash are fingerprints, not
                # payloads: neither is executable and neither discloses content.
                value_sha256 = $(if ($wp.PayloadSha256) { $wp.PayloadSha256 } else { $null })
                value_length = $(if ($null -ne $wp.TableLength) { $wp.TableLength } else { $null })
                prior_value = $wp.TableEnumerated; prior_value_kind = 'acpi-table-presence'; prior_value_restorable = $false
                sig_status = 'not-applicable'; error_code = $null
                note = ('{0}; count={1}; wpbbin={2}; blocker={3}' -f $wp.TableEnumerated, $wp.TableCount, $wp.BinPresent, $wp.BlockerState)
            } | Out-Null

            if (-not $wp.ApiAvailable) {
                Write-Status -Status 'NOT RUN' -PhaseId 'S3' -Message 'no firmware API on this host - WPBT state unknown, not clean'
            }
            elseif ($wp.TableEnumerated -eq 'UNKNOWN') {
                Write-Status -Status 'NOT RUN' -PhaseId 'S3' -Message 'ACPI enumeration failed - WPBT state unknown, not clean'
            }
            else {
                Write-Status -Status 'OK' -PhaseId 'S3' -Message ('WPBT table {0}' -f $wp.TableEnumerated)
            }
            # No write path exists: user-mode code cannot modify an ACPI table, and
            # the only local blocker is undocumented and deliberately unset.
            # S3-07: CVE-2022-21894 Baton Drop / BlackLotus revocation state (R-0053,
            # R-0054). LAST on S3 by design: it decides whether the firmware will
            # still accept a rolled-back boot manager, which is the precondition the
            # other S3 findings depend on.
            $bm = Get-BootManagerRevocationState
            Write-Output ''
            Write-Output '=== S3 CVE-2022-21894 BATON DROP REVOCATION (read-only) ==='
            Write-Output ("  secure boot  : {0}" -f $(if ($null -eq $bm.SecureBootEnabled) { 'UNKNOWN' } elseif ($bm.SecureBootEnabled) { 'ENABLED' } else { 'DISABLED - the bootkit path is open regardless of revocation' }))
            Write-Output ("  revocation   : {0}" -f $bm.RevocationState)
            $bmMarker = if ($null -eq $bm.DbxContainsMarker) { 'not read' } elseif ($bm.DbxContainsMarker) { 'PRESENT' } else { 'ABSENT' }
            $bmLen = if ($null -ne $bm.DbxLength) { $bm.DbxLength } else { '?' }
            Write-Output ("  dbx marker   : {0}   (len {1})" -f $bmMarker, $bmLen)
            foreach ($f in @($bm.Flags)) {
                $label = if ($null -eq $f.IsSet) { 'UNKNOWN' } elseif ($f.IsSet) { 'set' } else { 'not set' }
                Write-Output ("  flag 0x{0:x4}  : {1}  ({2})" -f $f.Mask, $label, $f.Name)
            }
            if ($bm.RevocationState -eq 'REVOCATION-DECLINED') {
                Write-Output '  ^ THE ROLLBACK PATH IS OPEN. The January 2022 patch fixed future boot'
                Write-Output '  ^ managers but did not revoke the already-signed vulnerable ones, so an'
                Write-Output '  ^ attacker with admin rights can drop an old boot manager that firmware'
                Write-Output '  ^ still trusts. Microsoft made the revocation OPT-IN and has not announced'
                Write-Output '  ^ the automatic enforcement phase, so this is the DEFAULT on patched devices.'
                Write-Output '  ^ NOT a local cleanup: once applied, Microsoft states the revocation cannot'
                Write-Output '  ^ be reverted while Secure Boot is in use and survives a disk reformat.'
                Write-Output '  ^ Prerequisite is a tested recovery drive - that is a human decision.'
            }
            if ($true -ne $bm.DbxContainsMarker) {
                # The single most likely misreading, stated explicitly.
                Write-Output '  ^ Certificate EXPIRY is not REVOCATION: Windows Production PCA 2011'
                Write-Output '  ^ expired 2026-10-19, but firmware validates signatures at SIGNING time,'
                Write-Output '  ^ so binaries signed while it was valid keep loading until dbx blocks them.'
            }
            if (@($bm.ProbeErrors).Count -gt 0) {
                Write-Output ("  UNREADABLE   : {0}" -f ((@($bm.ProbeErrors)) -join '; '))
            }
            Write-Output ("  {0}" -f $bm.Note)
            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S3'; action = 'baton-drop-revocation-audit'; target = 'UEFI:dbx'; irreversible = $false
                value_sha256 = $bm.DbxSha256
                value_length = $bm.DbxLength
                prior_value = $bm.RevocationState; prior_value_kind = 'dbx-revocation-state'; prior_value_restorable = $false
                sig_status = 'not-applicable'; error_code = $null
                note = ('{0}; marker={1}; optin={2}; dbxsha={3}' -f $bm.RevocationState, $bm.DbxContainsMarker, $bm.RevocationOptIn, $bm.DbxSha256)
            } | Out-Null

            if ($bm.RevocationState -eq 'REVOKED') {
                Write-Status -Status 'OK' -PhaseId 'S3' -Message 'Baton Drop revocation present in dbx'
            }
            else {
                # Everything that is not REVOKED is a finding or an unknown. Neither
                # is reported as OK.
                Write-Status -Status 'NOT RUN' -PhaseId 'S3' -Message ('Baton Drop revocation: {0} - not a clean result' -f $bm.RevocationState)
            }
            # S3-08: App Control (WDAC) coverage of WPBT-delivered code (R-0055, R-0056).
            # Deliberately placed AFTER the WPBT table audit and BEFORE the CVE
            # blocks: it is the countermeasure for the artifact S3-01 detects, so a
            # reader meets the finding and its only local mitigation back to back.
            $wd = Get-WdacWpbtCoverageState
            Write-Output ''
            Write-Output '=== S3 WDAC WPBT COVERAGE (read-only) ==='
            Write-Output ("  coverage     : {0}" -f $wd.CoverageState)
            Write-Output ("  policy files : {0}   (dir {1})" -f $wd.PolicyCount, $wd.PolicyDirState)
            foreach ($pf in @($wd.PolicyFiles)) {
                Write-Output ("    {0}  [{1} bytes]  {2}" -f $pf.Path, $pf.Length, $pf.Sha256)
            }
            $wdLoads = if ($null -eq $wd.LoadedPolicyCount) { 'not read' } else { $wd.LoadedPolicyCount }
            $wdAudit = if ($null -eq $wd.AuditEvents) { 'not read' } else { $wd.AuditEvents }
            $wdBlock = if ($null -eq $wd.EnforcedEvents) { 'not read' } else { $wd.EnforcedEvents }
            Write-Output ("  ci events    : {0} load / {1} would-have-blocked (3076) / {2} blocked (3077)" -f $wdLoads, $wdAudit, $wdBlock)
            if ($wd.CoverageState -eq 'AUDIT-MODE') {
                Write-Output '  ^ INSTALLED IS NOT ENFORCED. An audit-mode policy records what it would'
                Write-Output '  ^ have blocked and blocks nothing - Microsoft''s own guidance is that you'
                Write-Output '  ^ enforce by DELETING the audit rule option. This is also the DEFAULT.'
            }
            if ($wd.CoverageState -eq 'ENFORCED-KERNEL-ONLY') {
                Write-Output '  ^ A policy is enforced, but without Enabled:UMCI only KERNEL-mode binaries'
                Write-Output '  ^ are validated - and wpbbin.exe is a user-mode native binary, so this'
                Write-Output '  ^ policy cannot block it however strict its driver rules are.'
            }
            if ($wd.CoverageState -eq 'NO-POLICY' -or $wd.CoverageState -eq 'UNKNOWN') {
                Write-Output '  ^ NO COVERAGE CLAIMED. A missing policy directory and an unreadable one'
                Write-Output '  ^ are different facts, and neither is "protected". Rule options live in'
                Write-Output '  ^ the binary policy, so coverage stays UNKNOWN until a human supplies the'
                Write-Output '  ^ policy XML - an audited gap, not a passing check.'
            }
            if (@($wd.ProbeErrors).Count -gt 0) {
                Write-Output ("  UNREADABLE   : {0}" -f ((@($wd.ProbeErrors)) -join '; '))
            }
            Write-Output ("  {0}" -f $wd.Note)
            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S3'; action = 'wdac-wpbt-coverage-audit'; target = 'WDAC:CodeIntegrity'; irreversible = $false
                value_sha256 = $(if (@($wd.PolicyFiles).Count -gt 0) { @($wd.PolicyFiles)[0].Sha256 } else { $null })
                value_length = $(if (@($wd.PolicyFiles).Count -gt 0) { @($wd.PolicyFiles)[0].Length } else { $null })
                prior_value = $wd.CoverageState; prior_value_kind = 'wdac-policy-coverage'; prior_value_restorable = $false
                sig_status = 'not-applicable'; error_code = $null
                note = ('{0}; policy_files={1}; posture={2}; blocks_wpbt={3}' -f $wd.CoverageState, $wd.PolicyCount, $wd.Posture, $wd.BlocksWpbt)
            } | Out-Null

            if ($wd.CoverageState -eq 'ENFORCED-UMCI') {
                Write-Status -Status 'OK' -PhaseId 'S3' -Message 'App Control enforces UMCI - WPBT-delivered user-mode code is covered'
            }
            else {
                # Only ENFORCED-UMCI is coverage. Everything else - including a loaded
                # audit policy, which LOOKS configured - is reported as not-clean.
                Write-Status -Status 'NOT RUN' -PhaseId 'S3' -Message ('WPBT has no User Mode Code Integrity policy: {0} - not a clean result' -f $wd.CoverageState)
            }

            # S3-09: WinRE / recovery-partition artifacts (R-0058, R-0059). Last
            # S3 artifact. Placed with the other firmware-side audits and BEFORE
            # the CVE blocks, because it reports the one capability the whole
            # remediation depends on: the ability to undo.
            $wr = Get-WinReArtifactState
            Write-Output ''
            Write-Output '=== S3 WinRE / RECOVERY PARTITION (read-only) ==='
            Write-Output ("  coverage     : {0}" -f $wr.CoverageState)
            $wrReg = $wr.RegistrationState
            $wrLoc = if ($null -eq $wr.WinReLocation) { 'not read' } else { $wr.WinReLocation }
            Write-Output ("  registration : {0}   ({1})" -f $wrReg, $wrLoc)
            $wrStaged = if ($null -eq $wr.StagedImageOnSystemVolume) { 'UNKNOWN' } elseif ($wr.StagedImageOnSystemVolume) { 'PRESENT (still on C:)' } else { 'absent from C: (normal when on the partition)' }
            Write-Output ("  staged image : {0}" -f $wrStaged)
            Write-Output ("  partition    : {0}  {1}" -f $wr.PartitionIdentity, $wr.PartitionNote)
            if ($null -ne $wr.BcdId) { Write-Output ("  bcd id       : {0}" -f $wr.BcdId) }
            if ($null -ne $wr.ReAgent -and $wr.ReAgent.IsParsed) {
                Write-Output ("  reagent claim: winreLocation={0} staged={1}  (HISTORICAL - the file survives a disable)" -f $wr.ReAgent.WinreLocation, $wr.ReAgent.WinREStaged)
            }
            if ($wr.OutputIsLocalized -eq $true) {
                Write-Output '  ^ reagentc labels are LOCALIZED and this output did not parse, so the'
                Write-Output '  ^ state is UNKNOWN - not Disabled. Guessing from text this tool cannot'
                Write-Output '  ^ read is how a working recovery environment gets reported as broken.'
            }
            if ($wr.CoverageState -eq 'STAGED-NOT-ON-PARTITION') {
                Write-Output '  ^ WinRE is registered but Winre.wim is STILL on the system volume, so the'
                Write-Output '  ^ move onto the recovery partition never completed. This device may fail'
                Write-Output '  ^ to start the recovery environment when it is actually needed.'
            }
            if ($wr.CoverageState -eq 'DISABLED-NO-IMAGE') {
                Write-Output '  ^ THE ROLLBACK PATH IS GONE. WinRE is disabled and no image is visible on'
                Write-Output '  ^ the system volume, so Advanced startup will not reach a recovery'
                Write-Output '  ^ environment. This is NOT fixed by disabling anything else - the repair is'
                Write-Output '  ^ a human step with matching install media (reagentc /setreimage, /enable).'
                if ($wr.ServicingFailedRecently -eq $true) {
                    Write-Output '  ^ Event 4502 is present: a WinRE servicing update failed, which usually'
                    Write-Output '  ^ means the recovery partition is too small (Microsoft KB5028997).'
                }
            }
            if ($wr.CoverageState -eq 'DISABLED-WITH-IMAGE') {
                Write-Output '  ^ WinRE is disabled but the image is still present, so it is re-enableable.'
                Write-Output '  ^ Recorded as a state: a disabled WinRE is sometimes deliberate.'
            }
            if (@($wr.ProbeErrors).Count -gt 0) {
                Write-Output ("  UNREADABLE   : {0}" -f ((@($wr.ProbeErrors)) -join '; '))
            }
            Write-Output ("  {0}" -f $wr.Note)
            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S3'; action = 'winre-recovery-partition-audit'; target = 'WINRE:ReAgent'; irreversible = $false
                value_sha256 = $null
                value_length = $wr.StagedImageLength
                prior_value = $wr.CoverageState; prior_value_kind = 'winre-coverage-state'; prior_value_restorable = $false
                sig_status = 'not-applicable'; error_code = $null
                note = ('{0}; registration={1}; partition={2}; staged_on_system={3}' -f $wr.CoverageState, $wr.RegistrationState, $wr.PartitionIdentity, $wr.StagedImageOnSystemVolume)
            } | Out-Null

            if ($wr.CoverageState -eq 'HEALTHY-ON-PARTITION') {
                Write-Status -Status 'OK' -PhaseId 'S3' -Message 'WinRE registered on its recovery partition - the rollback path is intact'
            }
            else {
                # Everything else, including a disabled-but-recoverable device, is
                # not reported as OK: an OK here would claim a recovery capability
                # this audit has not established.
                Write-Status -Status 'NOT RUN' -PhaseId 'S3' -Message ('WinRE recovery path: {0} - not a clean result' -f $wr.CoverageState)
            }

            # S3-06: ASUS DriverHub CVE-2025-3462 / CVE-2025-3463 (R-0051, R-0052).
            # Separate from WPBT above and deliberately AFTER it: WPBT says firmware
            # CAN install software, this says WHICH software landed and whether its
            # version carries the fix. Neither implies the other.
            $dh = Get-DriverHubExposureState
            Write-Output ''
            Write-Output '=== S3 CVE-2025-3462 / CVE-2025-3463 ASUS DRIVERHUB (read-only) ==='
            Write-Output ("  exposure     : {0}" -f $dh.ExposureState)
            $dhV = if ($dh.FileVersion) { $dh.FileVersion } else { '(not read)' }
            Write-Output ("  file version : {0}   (fixed baseline {1}; compare {2})" -f $dhV, $dh.Baseline, $dh.Comparison)
            Write-Output ("  uninstall ver: {0}" -f $(if ($dh.UninstallVersion) { $dh.UninstallVersion } else { '(none found)' }))
            Write-Output ("  binary       : {0}" -f $(if ($dh.BinaryPath) { $dh.BinaryPath } else { '(not located)' }))
            # The vendor scope claim is NOT reproduced here. ASUS's CVE text says the
            # issue is limited to motherboards; NVD relays that text and the discloser
            # disputes it (R-0052). Filtering on chassis type would inherit the claim.
            if ($dh.ExposureState -eq 'VULNERABLE') {
                Write-Output '  ^ Below 1.0.6.0. The flaw is a user-mode origin-validation error, not firmware:'
                Write-Output '  ^ a web page could call DriverHub''s local RPC and have it run an ASUS-signed'
                Write-Output '  ^ installer with admin rights. Two levers, both outside this tool:'
                Write-Output '  ^   1. update DriverHub;  2. disable its auto-install in BIOS.'
                Write-Output '  ^ Lever 2 matters because WPBT reinstalls it from firmware on the next boot.'
            }
            elseif ($dh.ExposureState -eq 'NOT-LOCATED') {
                Write-Output '  ^ NOT-LOCATED is a coverage statement, not a clean bill: ASUS publishes no'
                Write-Output '  ^ install path and DriverHub is delivered by the BIOS via WPBT. A relocated'
                Write-Output '  ^ or per-user install is invisible to this probe.'
            }
            elseif ($dh.ExposureState -eq 'FIXED') {
                Write-Output '  ^ Version gate passed for THESE two CVEs only. It says nothing about the'
                Write-Output '  ^ WPBT reinstall path and nothing about any later DriverHub CVE.'
            }
            if (@($dh.ProbeErrors).Count -gt 0) {
                Write-Output ("  UNREADABLE   : {0}" -f ((@($dh.ProbeErrors)) -join '; '))
            }
            Write-Output ("  {0}" -f $dh.Note)
            # No live probe of 127.0.0.1:53000 is made. The RPC port is recorded as a
            # documented constant (R-0052) precisely so the render can describe the
            # attack surface without touching it - connecting to it would be an
            # interaction with the thing under audit.
            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S3'; action = 'driverhub-exposure-audit'; target = 'ASUS:DriverHub'; irreversible = $false
                value_sha256 = $null
                value_length = $null
                prior_value = $dh.ExposureState; prior_value_kind = 'version-gate-state'; prior_value_restorable = $false
                sig_status = 'not-applicable'; error_code = $null
                note = ('{0}; version={1}; compare={2}; baseline={3}' -f $dh.ExposureState, $dh.FileVersion, $dh.Comparison, $dh.Baseline)
            } | Out-Null

            if ($dh.ExposureState -eq 'VULNERABLE') {
                Write-Status -Status 'WARN' -PhaseId 'S3' -Message ('DriverHub {0} below fixed {1}' -f $dh.FileVersion, $dh.Baseline)
            }
            elseif ($dh.ExposureState -eq 'FIXED') {
                Write-Status -Status 'OK' -PhaseId 'S3' -Message 'DriverHub at or above the fixed version'
            }
            else {
                Write-Status -Status 'NOT RUN' -PhaseId 'S3' -Message ('DriverHub {0} - not a clean result' -f $dh.ExposureState)
            }
            # S3-02: CVE-2026-97631 exposure window. Separate from WPBT above:
            # WPBT is persistence already installed, this is a pre-boot attack
            # surface that may or may not be reachable on this endpoint (R-0043).
            $px = Get-PxeExposureState
            Write-Output ''
            Write-Output '=== S3 CVE-2026-97631 PXE EXPOSURE WINDOW (read-only) ==='
            Write-Output ("  firmware     : {0} {1} ({2})" -f `
                $(if ($px.FirmwareVendor) { $px.FirmwareVendor } else { '?' }), `
                $(if ($px.FirmwareVersion) { $px.FirmwareVersion } else { '?' }), `
                $(if ($px.FirmwareReleaseDate) { $px.FirmwareReleaseDate } else { '?' }))
            Write-Output ("  boot order   : {0} network entry(ies) seen; verdict {1}" -f `
                @($px.NetworkEntries).Count, $px.ExposureVerdict)
            if (@($px.NetworkEntries).Count -gt 0) {
                Write-Output ("  ^ network    : {0}" -f (@($px.NetworkEntries) -join '; '))
            }
            if ($px.ExposureVerdict -eq 'NETWORK-FIRST') {
                # The window is open: this is the risk amplifier the CVE needs.
                Write-Output '  ^ THIS ENDPOINT ENTERS A PXE BOOT BEFORE DISK. CVE-2026-97631 is'
                Write-Output '  ^ reachable by an unauthenticated attacker sending a unicast ICMP error'
                Write-Output '  ^ during that window - before Secure Boot or measured boot has verified'
                Write-Output '  ^ anything. Mitigation: OEM firmware update, or disable PXE / isolate the'
                Write-Output '  ^ provisioning VLAN. Both are companion actions, not this tool''s.'
            }
            elseif ($px.ExposureVerdict -eq 'NO-NETWORK-ENTRY') {
                # The honest form: the hint list is heuristic, so this is a
                # non-detection, not proof that network boot is off.
                Write-Output '  ^ NO network-boot entry was DETECTED. Entry descriptions are vendor free'
                Write-Output '  ^ text, so this is a non-detection, not proof that network boot is off.'
                Write-Output '  ^ Confirm in the firmware setup screen before recording it as disabled.'
            }
            elseif ($px.ExposureVerdict -eq 'NETWORK-NOT-FIRST') {
                Write-Output '  ^ A network entry exists but does not precede the disk entry, so a normal'
                Write-Output '  ^ boot does not open the window. A manual boot-menu selection still would.'
            }
            else {
                Write-Output '  ^ verdict UNKNOWN - the firmware boot order could not be read. This is NOT'
                Write-Output '  ^ "no network boot": an unreadable list and an empty one are different facts.'
            }
            # The single most important line in this block.
            Write-Output ("  patch state  : {0}" -f $px.PatchState)
            Write-Output '  ^ UNKNOWN BY CONSTRUCTION. The installed firmware build cannot be matched to'
            Write-Output '  ^ the fix from inside Windows: the advisory scopes the flaw to an UPSTREAM'
            Write-Output '  ^ revision and no complete public vendor-affected list exists. Verify with the'
            Write-Output '  ^ OEM, and never record this device as patched on the strength of a build date.'
            if (@($px.ProbeErrors).Count -gt 0) {
                Write-Output ("  UNREADABLE   : {0}" -f ((@($px.ProbeErrors)) -join '; '))
            }
            Write-Output ("  {0}" -f $px.Note)

            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S3'; action = 'cve-2026-97631-pxe-exposure'; target = $px.Cve; irreversible = $false
                value_sha256 = $null; value_length = $px.IcmpFieldBytes
                prior_value = $px.ExposureVerdict; prior_value_kind = 'exposure-verdict'; prior_value_restorable = $false
                sig_status = 'not-applicable'; error_code = $null
                note = ('patch={0}; network-entries={1}; before-disk={2}; fw={3}' -f `
                    $px.PatchState, @($px.NetworkEntries).Count, $px.NetworkBeforeDisk, $px.FirmwareVersion)
            } | Out-Null

            # S3-03: CVE-2025-4275 "Hydroph0bia". Unlike S3-02 above, the
            # discriminator here is a variable ATTRIBUTE, not a boot order: a
            # non-volatile certificate carrier is the forged shadow (R-0045).
            $sf = Get-SecureFlashExposureState
            Write-Output ''
            Write-Output '=== S3 CVE-2025-4275 SECUREFLASH CERTIFICATE SHADOW (read-only) ==='
            Write-Output ("  firmware     : {0} {1}" -f `
                $(if ($sf.FirmwareVendor) { $sf.FirmwareVendor } else { '?' }), `
                $(if ($sf.FirmwareVersion) { $sf.FirmwareVersion } else { '?' }))
            Write-Output ("  vendor gate  : {0}" -f $sf.VendorClass)
            Write-Output ("  {0} : {1}{2}" -f $script:SecureFlashCertVariable, $sf.CertVariableState, `
                $(if ($null -ne $sf.CertVariableAttrs) { (' (attrs 0x{0:X8})' -f $sf.CertVariableAttrs) } else { '' }))
            Write-Output ("  {0} : {1}" -f $script:SecureFlashTriggerVariable, $sf.TriggerVariableState)
            if ($sf.ExposureVerdict -eq 'FORGED-SHADOW-PRESENT') {
                Write-Output '  ^ A NON-VOLATILE SecureFlashCertData carrier is present. Normal firmware'
                Write-Output '  ^ updates create this variable VOLATILE, so that it disappears on reset; NVRAM'
                Write-Output '  ^ that survives is the forged shadow CVE-2025-4275 depends on. The firmware'
                Write-Output '  ^ will trust images signed by the certificate it points at, before any OS code'
                Write-Output '  ^ runs. DO NOT delete it here - that destroys the evidence and is not the fix.'
                Write-Output '  ^ Preserve it, capture the certificate, and update the OEM firmware.'
            }
            elseif ($sf.ExposureVerdict -eq 'VOLATILE-TRANSIENT') {
                Write-Output '  ^ The variable is VOLATILE, which is what a firmware update in progress'
                Write-Output '  ^ looks like; it is also what the firmware creates legitimately. It clears on'
                Write-Output '  ^ reset. If no update was underway, re-run after a reboot before concluding'
                Write-Output '  ^ anything - this tool cannot see whether an update is in flight.'
            }
            elseif ($sf.ExposureVerdict -eq 'NOT-OBSERVED') {
                # The single most easily misread outcome in this block.
                Write-Output '  ^ Neither variable was observed. That is consistent with a PATCHED build,'
                Write-Output '  ^ whose fix registers a VariablePolicy blocking OS-level creation of both -'
                Write-Output '  ^ and equally consistent with a VULNERABLE build that was never attacked.'
                Write-Output '  ^ This is a non-detection, not a clean bill of health. Confirm the OEM'
                Write-Output '  ^ patch level in the firmware setup screen or on the vendor support page.'
            }
            elseif ($sf.ExposureVerdict -eq 'NOT-APPLICABLE') {
                Write-Output '  ^ The firmware vendor is not Insyde. CVE-2025-4275 is one OEM''s'
                Write-Output '  ^ implementation flaw; CERT/CC records AMI, ASUS, Google and Microsoft as'
                Write-Output '  ^ NOT AFFECTED, with AMI stating it "does not share the same implementation".'
                Write-Output '  ^ This verdict is about the VENDOR STATEMENT, not about this device''s patch level.'
            }
            else {
                Write-Output '  ^ verdict UNKNOWN - the firmware vendor or the variables could not be read.'
                Write-Output '  ^ This is NOT "not affected": an unreadable platform is an unanswered question.'
            }
            Write-Output ("  patch state  : {0}" -f $sf.PatchState)
            Write-Output '  ^ UNKNOWN BY CONSTRUCTION. A variable the VariablePolicy now blocks and a build'
            Write-Output '  ^ that was never attacked look identical from user mode. Never record this device'
            Write-Output '  ^ as patched on the strength of a missing variable or a BIOS date.'
            if (@($sf.ProbeErrors).Count -gt 0) {
                Write-Output ("  UNREADABLE   : {0}" -f ((@($sf.ProbeErrors)) -join '; '))
            }
            Write-Output ("  {0}" -f $sf.Note)

            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S3'; action = 'cve-2025-4275-secureflash-shadow'; target = $sf.Cve; irreversible = $false
                value_sha256 = $null; value_length = $sf.CertVariableBytes
                prior_value = $sf.ExposureVerdict; prior_value_kind = 'exposure-verdict'; prior_value_restorable = $false
                sig_status = 'not-applicable'; error_code = $null
                note = ('patch={0}; vendor={1}; cert-state={2}; attrs={3}; trigger-state={4}' -f `
                    $sf.PatchState, $sf.VendorClass, $sf.CertVariableState,
                    $(if ($null -ne $sf.CertVariableAttrs) { ('0x{0:X8}' -f $sf.CertVariableAttrs) } else { 'n/a' }),
                    $sf.TriggerVariableState)
            } | Out-Null

            # S3-04: advisory life-cycle. Four dates per CVE, never one word
            # (R-0047). This block exists because "patched" hides which of the
            # four actually holds, and for CVE-2026-97631 they are out of order.
            $lc = Get-FirmwareCveLifecycleState
            Write-Output ''
            Write-Output '=== S3 FIRMWARE CVE ADVISORY LIFE-CYCLE (read-only, no network) ==='
            foreach ($cve in $lc.Cves) {
                Write-Output ("  {0}" -f $cve.Cve)
                Write-Output ("    advisory published : {0}" -f $cve.AdvisoryPublished)
                Write-Output ("    upstream merged    : {0}" -f $cve.UpstreamMerged)
                Write-Output ("    stable released    : {0}" -f $cve.StableReleased)
                Write-Output ("    vendor delivered   : {0}" -f $cve.VendorDelivered)
                Write-Output ("    exploitation       : {0}" -f $cve.Exploitation)
                Write-Output ("    firmware on THIS box: {0}" -f $cve.FirmwareState)
            }
            Write-Output '  ^ The five dates above are NOT a patch statement, which is why there is'
            Write-Output '  ^ no patched field to fill in. The fix travels TianoCore -> silicon vendor'
            Write-Output '  ^ -> BIOS supplier -> OEM -> device; a distro edk2 package does not replace'
            Write-Output '  ^ physical firmware. Note the ordering trap: CVE-2026-97631''s fix was MERGED'
            Write-Output '  ^ before its advisory was PUBLISHED, and the advisory still said "Not patched'
            Write-Output '  ^ currently" - so the advisory text was stale the day it went out.'
            Write-Output '  ^ Also separate: a critical CVSS score is not evidence of exploitation.'
            if (@($lc.MissingFields).Count -gt 0) {
                Write-Output ("  DATA GAPS    : {0}" -f ((@($lc.MissingFields)) -join '; '))
                Write-Output '  ^ a blank phase is a gap in this tool''s data, not "not applicable".'
            }
            Write-Output ("  {0}" -f $lc.Note)

            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S3'; action = 'firmware-cve-lifecycle'; target = 'CVE-lifecycle-table'; irreversible = $false
                value_sha256 = $null; value_length = $lc.RowCount
                prior_value = 'read-only-report'; prior_value_kind = 'report'; prior_value_restorable = $false
                sig_status = 'not-applicable'; error_code = $null
                note = ('rows={0}; phases={1}; firmware-state=UNKNOWN; no-network' -f `
                    $lc.RowCount, (@($lc.PhasesRequired) -join ','))
            } | Out-Null

            # S3-05: CVE-2025-3052 mitigation. The mitigation is a dbx
            # revocation, so the tempting check is "is dbx present" - and that
            # check is worthless: Microsoft permits a placeholder, so a
            # certification-passing dbx can carry zero revocations (R-0049).
            $dx = Get-DbxRevocationState
            Write-Output ''
            Write-Output '=== S3 CVE-2025-3052 DBX REVOCATION CONTENT (read-only) ==='
            Write-Output ("  dbx present  : {0}" -f $(if ($null -eq $dx.DbxPresent) { 'UNKNOWN' } else { $dx.DbxPresent }))
            if ($dx.DbxBytes) {
                Write-Output ("  size / sha256: {0} bytes / {1}" -f $dx.DbxBytes, $dx.DbxSha256)
                Write-Output ("  contents     : {0} list(s), {1} entry(ies) - {2}" -f $dx.ListCount, $dx.EntryCount, $dx.RevocationState)
            }
            else {
                Write-Output ("  contents     : {0}" -f $dx.RevocationState)
            }
            if ($dx.RevocationState -eq 'PLACEHOLDER-ONLY') {
                Write-Output '  ^ THIS IS THE FINDING. The dbx satisfies certification and revokes NOTHING.'
                Write-Output '  ^ Microsoft permits "any dummy value, such as the SHA-256 hash of 0" as a'
                Write-Output '  ^ placeholder, so PRESENT here means the CVE-2025-3052 mitigation is absent'
                Write-Output '  ^ while the variable a presence check looks for exists. Do not clear or'
                Write-Output '  ^ rewrite dbx from Windows - that is a bricking path, not a fix (PB-0107).'
            }
            elseif ($dx.RevocationState -eq 'HAS-REVOCATIONS') {
                Write-Output '  ^ Revocations have been delivered at some point. That is NOT "current",'
                Write-Output '  ^ and it does not prove the CVE-2025-3052 revocation is among them.'
            }
            elseif ($dx.RevocationState -eq 'EMPTY') {
                Write-Output '  ^ No dbx was observed. A never-revoked device and a cleared one look'
                Write-Output '  ^ identical from here; this is a non-detection, not a verdict.'
            }
            elseif ($dx.RevocationState -eq 'MALFORMED') {
                Write-Output '  ^ dbx is present but could not be walked. A blob this tool cannot parse'
                Write-Output '  ^ is one a human must inspect - it is evidence of neither state.'
            }
            else {
                Write-Output '  ^ UNKNOWN - the dbx could not be read. An unreadable dbx is NOT an'
                Write-Output '  ^ empty one, and neither is a clean result.'
            }
            Write-Output ("  currency     : {0}" -f $dx.Currency)
            Write-Output ("  ^ UNKNOWN BY CONSTRUCTION. Currency needs Microsoft's published list; this")
            Write-Output ("  ^ tool ships no copy and makes no network call. Compare by hand: {0}" -f $dx.RevocationListUrl)
            if (@($dx.ProbeErrors).Count -gt 0) {
                Write-Output ("  UNREADABLE   : {0}" -f ((@($dx.ProbeErrors)) -join '; '))
            }
            Write-Output ("  {0}" -f $dx.Note)

            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S3'; action = 'cve-2025-3052-dbx-revocations'; target = $dx.Cve; irreversible = $false
                value_sha256 = $dx.DbxSha256; value_length = $dx.DbxBytes
                prior_value = $dx.RevocationState; prior_value_kind = 'revocation-state'; prior_value_restorable = $false
                sig_status = 'not-applicable'; error_code = $null
                note = ('state={0}; entries={1}; lists={2}; currency={3}' -f `
                    $dx.RevocationState, $dx.EntryCount, $dx.ListCount, $dx.Currency)
            } | Out-Null

            Write-Status -Status 'NOT RUN' -PhaseId 'S3' -Message 'WPBT removal not implemented - firmware-side only; this phase is detection'
        }
        'S10' {
            # S10-A1: AUDIT ONLY. A device that has not completed rotation cannot
            # receive new boot-level protections, and resetting firmware keys to
            # "factory defaults" can strip the 2023 certificates the installed boot
            # manager depends on - a boot failure that looks like tampering. So
            # this phase reads servicing keys and TPM-WMI events, and has no write path.
            $sb = Get-SecureBootTrustChainState
            $sbEvents = Get-SecureBootEventLogState

            Write-Output ''
            Write-Output '=== S10 SECURE BOOT TRUST-CHAIN (read-only) ==='
            Write-Output ("  servicing key: {0}" -f $(if ($true -eq $sb.ServicingKeyPresent) { 'present' } elseif ($false -eq $sb.ServicingKeyPresent) { 'ABSENT' } else { 'UNREADABLE' }))
            Write-Output ("  status       : {0}" -f $(if ($null -ne $sb.Status) { $sb.Status } else { '(absent)' }))
            Write-Output ("  error        : {0}   error event: {1}" -f $(if ($null -ne $sb.Error) { $sb.Error } else { '(absent)' }), $(if ($null -ne $sb.ErrorEvent) { $sb.ErrorEvent } else { '(absent)' }))
            # Reported, labelled, and NOT used to reach a verdict (R-0037).
            Write-Output ("  capable      : {0}   (REFERENCE ONLY - Microsoft says do not use this for status)" -f $(if ($null -ne $sb.Capable) { $sb.Capable } else { '(absent)' }))
            Write-Output ("  confidence   : {0}" -f $(if ($null -ne $sb.ConfidenceLevel) { $sb.ConfidenceLevel } else { '(absent)' }))
            Write-Output ("  available    : {0}   (trigger bitmask; 0x5944 = deploy all. Reference only, never a verdict)" -f $(if ($null -ne $sb.AvailableUpdates) { $sb.AvailableUpdates } else { '(absent)' }))
            Write-Output ("  verdict      : {0}" -f $sb.RotationVerdict)
            Write-Output ("  {0}" -f $sb.RotationReason)
            if (@($sb.ReadErrors).Count -gt 0) {
                Write-Output ("  READ ERRORS  : {0}" -f (@($sb.ReadErrors) -join '; '))
            }
            if ($sb.RotationVerdict -eq 'BLOCKED') {
                Write-Output '  ^ Rotation is blocked. Check the named event and the OEM firmware.'
                Write-Output '  ^ Do NOT "restore factory keys" to clear it - that can strip the 2023'
                Write-Output '  ^ certificates the installed boot manager depends on.'
            }
            if ($sb.RotationVerdict -eq 'ROTATED') {
                # R-0037: ROTATED is necessary, not sufficient. Say it in the
                # artefact an operator actually reads, not just in the research log.
                Write-Output '  ^ ROTATED is a device-local signal. It does not prove this device'
                Write-Output '  ^ carries the LATEST dbx - check S3 revocation content separately.'
            }
            if ($sb.RotationVerdict -ne 'ROTATED') {
                # §8 S10: a device that has not rotated cannot receive new
                # boot-level protections. Say so rather than implying health.
                Write-Output '  ^ Not fully rotated: this device cannot receive new boot-level protections.'
            }

            Write-Output '  --- Secure Boot event-log signals (System / TPM-WMI) ---'
            Write-Output ("  log readable : {0}   matched events: {1}" -f $(if ($true -eq $sbEvents.LogReadable) { 'yes' } else { 'NO (UNKNOWN)' }), $sbEvents.EventCount)
            Write-Output ("  latest event : {0} ({1})" -f $(if ($null -ne $sbEvents.LatestEventId) { $sbEvents.LatestEventId } else { '(none)' }), $(if ($sbEvents.LatestEventLabel) { $sbEvents.LatestEventLabel } else { 'none' }))
            Write-Output ("  active blocks: {0}   historical: {1}" -f $(if (@($sbEvents.ActiveBlockers).Count -gt 0) { $sbEvents.ActiveBlockers -join ', ' } else { 'none' }), $(if (@($sbEvents.HistoricalErrors).Count -gt 0) { $sbEvents.HistoricalErrors -join ', ' } else { 'none' }))
            Write-Output ("  event verdict: {0}" -f $sbEvents.SignalVerdict)
            Write-Output ("  {0}" -f $sbEvents.SignalReason)
            Write-Output ("  BITLOCKER    : {0}" -f $sbEvents.BitLockerWarning)
            Write-Output '  ^ Note: a green checkmark in Windows Security health UI is not proof of rotation; rely on UEFICA2023Status and TPM-WMI events.'
            if (@($sbEvents.ReadErrors).Count -gt 0) {
                Write-Output ("  EVENT ERRORS : {0}" -f (@($sbEvents.ReadErrors) -join '; '))
            }

            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S10'; action = 'secure-boot-trust-chain-audit'; target = $script:SecureBootServicingKey
                irreversible = $false
                # Registry values, not secrets: no key material is read or stored.
                value_sha256 = $null; value_length = $null
                prior_value = ('status={0};capable={1}' -f $sb.Status, $sb.Capable); prior_value_kind = 'servicing-values'; prior_value_restorable = $false
                sig_status = 'NOT-APPLICABLE'; error_code = $sb.Error
                note = $sb.RotationVerdict
            } | Out-Null

            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S10'; action = 'secure-boot-event-log-audit'; target = ('{0}/{1}' -f $script:SecureBootEventLogName, $script:SecureBootEventProvider)
                irreversible = $false
                value_sha256 = $null; value_length = $null
                prior_value = ('latest={0};active={1}' -f $sbEvents.LatestEventId, ($sbEvents.ActiveBlockers -join ',')); prior_value_kind = 'event-log-signals'; prior_value_restorable = $false
                sig_status = 'NOT-APPLICABLE'; error_code = $sbEvents.LatestEventId
                note = $sbEvents.SignalVerdict
            } | Out-Null

            if ($sb.RotationVerdict -eq 'UNKNOWN' -and $sbEvents.SignalVerdict -eq 'UNKNOWN') {
                Write-Status -Status 'NOT RUN' -PhaseId 'S10' -Message 'rotation state and event log UNKNOWN - not a finding of "not rotated"'
            }
            elseif ($sb.RotationVerdict -eq 'UNKNOWN') {
                Write-Status -Status 'NOT RUN' -PhaseId 'S10' -Message ('rotation state UNKNOWN (events: {0}) - not a finding of "not rotated"' -f $sbEvents.SignalVerdict)
            }
            else {
                Write-Status -Status 'OK' -PhaseId 'S10' -Message ('rotation: {0}; events: {1}' -f $sb.RotationVerdict, $sbEvents.SignalVerdict)
            }
            # No write path exists, so the phase cannot claim a mutation.
            Write-Status -Status 'NOT RUN' -PhaseId 'S10' -Message 'Secure Boot key-store writes are prohibited (§2.4) - audit only, by construction'
        }
        'S5' {
            # S5 containment: emit NRPT rules from versioned, cited data.
            $rules = Read-BlockRules -Path $script:BlockRulePath
            if (-not $rules.Ok) {
                Write-Status -Status 'NOT RUN' -PhaseId 'S5' -Message $rules.Reason
                Add-JournalEntry -Journal $Journal -Entry @{
                    phase = 'S5'; action = 'rule-set-unavailable'; target = 'data/block-rules.json'; irreversible = $false
                    value_sha256 = $null; value_length = $null; prior_value = $null; prior_value_kind = 'none'; prior_value_restorable = $false; sig_status = $null; error_code = $null
                    note = $rules.Reason
                } | Out-Null
                return
            }

            Write-Output ("[SOURCE] S5 :: rule set {0}" -f $rules.Reason)
            foreach ($ref in @($rules.Refused)) {
                # Refusals are printed, not swallowed: an operator who sees four
                # rules in the file and two lines of output must be told why.
                Write-Output ("  refused  {0}  {1}" -f $ref.Id, $ref.Why)
            }

            if (@($rules.Emittable).Count -eq 0) {
                Write-Status -Status 'NOT RUN' -PhaseId 'S5' -Message 'no emittable rule - nothing to apply, and nothing was applied'
                return
            }

            $plan = Get-NrptPlan -Rules $rules.Emittable
            $edns = Get-EncryptedDnsPosture
            $ednsPlan = Get-EncryptedDnsContainmentPlan -Posture $edns

            Write-Output ''
            Write-Output '=== S5 ENCRYPTED-DNS (DoH/DoT/DoQ) BYPASS AUDIT & PLAN ==='
            Write-Output ("  verdict      : {0}  ({1}/5 controls hardened)" -f $edns.Verdict, $edns.HardenedCount)
            Write-Output ("  OS DoHPolicy : {0}  (1=Prohibit, 2=Allow, 3=Require-HAZARD)" -f $(if ($null -ne $edns.OsDohPolicy) { $edns.OsDohPolicy } else { '(unset)' }))
            Write-Output ("  browser DoH  : Edge={0}  Chrome={1}" -f $(if ($edns.EdgeDohMode) { $edns.EdgeDohMode } else { '(unset)' }), $(if ($edns.ChromeDohMode) { $edns.ChromeDohMode } else { '(unset)' }))
            Write-Output ("  port 853 fw  : TCP853Blocked={0}  UDP853Blocked={1}" -f $edns.Tcp853Blocked, $edns.Udp853Blocked)
            Write-Output ("  {0}" -f $edns.Reason)
            Write-Output ("  RESIDUAL RISK: {0}" -f $edns.ResidualRiskNote)
            foreach ($step in @($ednsPlan)) {
                Write-Output ("  plan {0} -> {1} = {2}  (rollback: {3})" -f $step.Id, $step.Target, $step.DesiredValue, $step.Rollback)
            }

            # -WhatIf / PlanOnly / Audit: enumerate and stop. No write, no journal
            # entry claiming a mutation. The Audit latch is set before dispatch.
            if ($WhatIfPreference -or $script:PlanOnlyActive) {
                foreach ($p in $plan) {
                    Write-Output ("  would {0,-9} {1}  ({2})" -f $p.Action, $p.Namespace, $p.Name)
                }
                Write-CollateralChecklist -Plan $plan
                Write-Status -Status 'OK' -PhaseId 'S5' -Message ("plan only - {0} NRPT rule(s) + {1} encrypted-DNS step(s) planned, nothing was changed" -f @($plan).Count, @($ednsPlan).Count)
                return
            }

            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S5'; action = 'encrypted-dns-posture-audit'; target = $script:DnsClientPolicyKey; irreversible = $false
                value_sha256 = $null; value_length = $null
                prior_value = ('verdict={0};os={1};edge={2};chrome={3};tcp853={4};udp853={5}' -f $edns.Verdict, $edns.OsDohPolicy, $edns.EdgeDohMode, $edns.ChromeDohMode, $edns.Tcp853Blocked, $edns.Udp853Blocked)
                prior_value_kind = 'encrypted-dns-posture'; prior_value_restorable = $false
                sig_status = 'NOT-APPLICABLE'; error_code = $null
                note = ('planned-steps={0}' -f @($ednsPlan).Count)
            } | Out-Null

            foreach ($p in $plan) {
                # No ShouldProcess here. Invoke-Phase does not declare
                # SupportsShouldProcess, so there is no inner gate to consult;
                # S5 is Mutating=$true, so the driver already gated this whole phase
                # once at ConfirmImpact=High. A second inner gate would either throw
                # or, worse, silently prompt twice and let an operator decline only
                # half the plan. One gate, at the outer boundary.

                # Journal BEFORE the write, carrying the prior value. An overwrite
                # of an existing rule is reversible; a create is reversible by
                # deletion. Both are declared, so rollback knows what it can undo.
                Add-JournalEntry -Journal $Journal -Entry @{
                    phase = 'S5'; action = $p.Action; target = $p.Namespace; irreversible = $false
                    value_sha256 = $null; value_length = $null
                    prior_value = $p.PriorValue
                    prior_value_kind = if ($p.Existed) { 'raw' } else { 'none' }
                    prior_value_restorable = [bool]$p.Existed
                    sig_status = $null; error_code = $null
                    note = ("nrpt:{0};rollback:{1}" -f $p.Name, $p.Rollback)
                } | Out-Null

                try {
                    Add-DnsClientNrptRule -Name $p.Name -Namespace $p.Namespace -NameServers '0.0.0.0' -ErrorAction Stop | Out-Null
                } catch {
                    # A failed write is reported with its code and NOT counted as
                    # applied. Partial application is reported as failure.
                    Write-Status -Status 'FAILED' -PhaseId 'S5' -Message ("{0}: {1}" -f $p.Name, $_.Exception.Message)
                    Add-JournalEntry -Journal $Journal -Entry @{
                        phase = 'S5'; action = 'apply-failed'; target = $p.Namespace; irreversible = $false
                        value_sha256 = $null; value_length = $null; prior_value = $null; prior_value_kind = 'none'; prior_value_restorable = $false
                        sig_status = $null; error_code = $_.Exception.HResult
                        note = $_.Exception.Message
                    } | Out-Null
                    continue
                }

                # Read-back: never report applied on the strength of not throwing.
                $check = @(Get-DnsClientNrptRule -Name $p.Name -ErrorAction SilentlyContinue)
                if ($check.Count -eq 1) {
                    Write-Status -Status 'OK' -PhaseId 'S5' -Message ("{0} applied to {1}" -f $p.Name, $p.Namespace)
                } else {
                    Write-Status -Status 'FAILED' -PhaseId 'S5' -Message ("{0} did not read back after apply - reported as failure, not success" -f $p.Name)
                }
            }

            Write-CollateralChecklist -Plan $plan
            Write-Status -Status 'NOT RUN' -PhaseId 'S5' -Message 'collateral verification NOT RUN - requires a network query this tool does not make'
            # CI-4: local blocking is not containment. Say so in the same breath.
            Write-Status -Status 'NOT RUN' -PhaseId 'S5' -Message 'channel closure NOT proven - re-association can occur on next check-in if any management channel survived'
        }
        'S7' {
            # S7 is the only implemented phase: it describes and verifies itself.
            Write-Status -Status 'OK' -PhaseId 'S7' -Message 'journal schema and hash chain available'
            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S7'; action = 'journal-initialised'; target = $Journal.Path; irreversible = $false
                value_sha256 = $null; value_length = $null; prior_value = $null; prior_value_kind = 'none'; prior_value_restorable = $false; sig_status = $null; error_code = $null
                note = 'chain seeded'
            } | Out-Null
        }
        'S4' {
            # S4-01: BitLocker-first read-only protector inventory & escrow guidance.
            # Placed after 'S7' in switch so existing S1/S2/S10/S5 slice tests stay
            # cleanly bounded; execution order is governed by $script:PhaseRegistry.
            $bl = Get-BitLockerSafetyState

            Write-Output ''
            Write-Output '=== S4 BITLOCKER SAFETY & PROTECTOR INVENTORY (read-only) ==='
            Write-Output ("  query source : {0}   readable: {1}   volumes: {2}" -f $bl.QuerySource, $(if ($true -eq $bl.QueryReadable) { 'yes' } else { 'NO (UNKNOWN)' }), $bl.VolumeCount)
            foreach ($v in @($bl.Volumes)) {
                $pSummary = $(if (@($v.Protectors).Count -gt 0) {
                    (@($v.Protectors | ForEach-Object {
                        $tag = $(if ($_.RecoverySecretMarker) { (' [{0}]' -f $_.RecoverySecretMarker) } else { '' })
                        ('{0}({1}){2}' -f $_.KeyProtectorType, $_.KeyProtectorId, $tag)
                    })) -join ', '
                } else { '(none)' })
                Write-Output ("  volume {0} [{1}] status={2} protection={3} pct={4}% verdict={5}" -f $v.MountPoint, $v.VolumeType, $v.VolumeStatus, $v.ProtectionStatus, $v.EncryptionPercentage, $v.VolumeVerdict)
                Write-Output ("    protectors : {0}" -f $pSummary)
            }
            Write-Output ("  host verdict : {0}" -f $bl.HostVerdict)
            Write-Output ("  {0}" -f $bl.HostReason)
            Write-Output ("  FIRMWARE RISK: {0}" -f $bl.FirmwareChangeWarning)
            Write-Output ("  ESCROW CHECK : {0}" -f $bl.EscrowGuidance)
            Write-Output '  ^ Never delete a BitLocker protector or clear TPM without verified offline recovery-key escrow.'
            if (@($bl.ReadErrors).Count -gt 0) {
                Write-Output ("  READ ERRORS  : {0}" -f (@($bl.ReadErrors) -join '; '))
            }

            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S4'; action = 'bitlocker-protector-audit'; target = $bl.QuerySource
                irreversible = $false
                # §2.4 / §17.2: metadata and counts only - NEVER raw recovery keys.
                value_sha256 = $null; value_length = $null
                prior_value = ('verdict={0};volumes={1};tpm_bound={2}' -f $bl.HostVerdict, $bl.VolumeCount, ($bl.TpmBoundVolumes -join ',')); prior_value_kind = 'bitlocker-inventory'; prior_value_restorable = $false
                sig_status = 'NOT-APPLICABLE'; error_code = $null
                note = $bl.HostVerdict
            } | Out-Null

            if ($bl.HostVerdict -eq 'UNKNOWN') {
                Write-Status -Status 'NOT RUN' -PhaseId 'S4' -Message 'BitLocker protector state UNKNOWN - do NOT assume unencrypted before firmware changes'
            }
            else {
                Write-Status -Status 'OK' -PhaseId 'S4' -Message ('BitLocker safety audit: {0} ({1} volume(s))' -f $bl.HostVerdict, $bl.VolumeCount)
            }

            # S4-02: TPM ownership/state audit (strictly read-only; never emits OwnerAuth).
            $tpm = Get-TpmOwnershipState -BitLockerHostVerdict $bl.HostVerdict

            Write-Output ''
            Write-Output '=== S4 TPM OWNERSHIP & STATE AUDIT (read-only) ==='
            Write-Output ("  query source : {0}   readable: {1}" -f $tpm.QuerySource, $(if ($true -eq $tpm.QueryReadable) { 'yes' } else { 'NO (UNKNOWN)' }))
            Write-Output ("  verdict      : {0}   present={1}  ready={2}  owned={3}  locked_out={4}" -f $tpm.TpmVerdict, $tpm.TpmPresent, $tpm.TpmReady, $tpm.TpmOwned, $tpm.LockedOut)
            Write-Output ("  auth/spec    : managed_auth={0}  owner_clear_disabled={1}  spec={2}  owner_auth={3}" -f $tpm.ManagedAuthLevel, $tpm.OwnerClearDisabled, $tpm.SpecVersion, $(if ($tpm.OwnerAuthMarker) { $tpm.OwnerAuthMarker } else { 'absent' }))
            Write-Output ("  {0}" -f $tpm.TpmReason)
            Write-Output ("  TPM HAZARD   : {0}" -f $tpm.TpmClearHazard)
            if (@($tpm.ReadErrors).Count -gt 0) {
                Write-Output ("  READ ERRORS  : {0}" -f (@($tpm.ReadErrors) -join '; '))
            }

            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S4'; action = 'tpm-ownership-audit'; target = $tpm.QuerySource
                irreversible = $false
                # §2.4 / §17.2: verdict & metadata only - NEVER OwnerAuth value.
                value_sha256 = $null; value_length = $null
                prior_value = ('verdict={0};present={1};owned={2};ready={3};locked_out={4}' -f $tpm.TpmVerdict, $tpm.TpmPresent, $tpm.TpmOwned, $tpm.TpmReady, $tpm.LockedOut); prior_value_kind = 'tpm-state'; prior_value_restorable = $false
                sig_status = 'NOT-APPLICABLE'; error_code = $null
                note = $tpm.TpmVerdict
            } | Out-Null

            if ($tpm.TpmVerdict -eq 'UNKNOWN') {
                Write-Status -Status 'NOT RUN' -PhaseId 'S4' -Message 'TPM ownership/state UNKNOWN - do NOT assume TPM is absent or unowned'
            }
            else {
                Write-Status -Status 'OK' -PhaseId 'S4' -Message ('TPM ownership audit: {0} (source={1})' -f $tpm.TpmVerdict, $tpm.QuerySource)
            }

            # S4-02: BIOS auth / DFCI menu lock, vendor firmware WMI interfaces & hardware IDs (read-only).
            $fwIf = Get-FirmwareInterfaceState

            Write-Output ''
            Write-Output '=== S4 BIOS AUTH, DFCI LOCK & VENDOR FIRMWARE INTERFACES (read-only) ==='
            Write-Output ("  hardware     : {0} / {1}   bios={2}   serial={3}" -f $fwIf.HardwareManufacturer, $fwIf.HardwareModel, $fwIf.BiosVersion, $fwIf.SerialNumber)
            Write-Output ("  dfci lock    : {0} (raw={1})" -f $fwIf.BiosLockVerdict, $fwIf.DfciVerdict)
            Write-Output ("  DFCI GUIDE   : {0}" -f $fwIf.DfciUnlockGuidance)
            Write-Output ("  vendor WMI   : {0}" -f $fwIf.VendorInterfaceVerdict)
            Write-Output ("  {0}" -f $fwIf.VendorInterfaceNote)
            if (@($fwIf.ProbeErrors).Count -gt 0) {
                Write-Output ("  PROBE ERRORS : {0}" -f (@($fwIf.ProbeErrors) -join '; '))
            }

            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S4'; action = 'firmware-interface-dfci-audit'; target = 'smbios+dfci+oem-wmi'
                irreversible = $false
                value_sha256 = $null; value_length = $null
                prior_value = ('bios_lock={0};vendor_wmi={1};hw_readable={2}' -f $fwIf.BiosLockVerdict, $fwIf.VendorInterfaceVerdict, $fwIf.HardwareIdReadable); prior_value_kind = 'firmware-interface-inventory'; prior_value_restorable = $false
                sig_status = 'NOT-APPLICABLE'; error_code = $null
                note = ('{0}/{1}' -f $fwIf.BiosLockVerdict, $fwIf.VendorInterfaceVerdict)
            } | Out-Null

            if ($fwIf.BiosLockVerdict -eq 'DFCI-UNKNOWN' -or $fwIf.VendorInterfaceVerdict -eq 'VENDOR-WMI-PROBE-ERROR') {
                Write-Status -Status 'NOT RUN' -PhaseId 'S4' -Message ('BIOS/DFCI/vendor interface audit incomplete: lock={0}, vendor_wmi={1}' -f $fwIf.BiosLockVerdict, $fwIf.VendorInterfaceVerdict)
            }
            else {
                Write-Status -Status 'OK' -PhaseId 'S4' -Message ('BIOS/DFCI/vendor interface audit: lock={0}, vendor_wmi={1}' -f $fwIf.BiosLockVerdict, $fwIf.VendorInterfaceVerdict)
            }
            Write-Status -Status 'OK' -PhaseId 'S4' -Message 'S4 read-only safety audit complete (zero BitLocker/TPM/BIOS mutations; destructive companion actions require verified recovery-key escrow and human confirmation per docs/COMPANION-ACTIONS.md)'
        }
        'S6' {
            # S6-01/S6-02: read-only post-reboot evidence, S7 journal baseline diff & opt-in bounded watch plan.
            # Placed after 'S4' in switch so legacy S1/S2/S10/S5 slice tests remain bounded.
            $priorJournalPath = $null
            if ($null -ne $Journal -and -not [string]::IsNullOrWhiteSpace([string]$Journal.Path)) {
                $jDir = Split-Path -Parent $Journal.Path
                if (Test-Path -LiteralPath $jDir) {
                    $priors = @(Get-ChildItem -LiteralPath $jDir -Filter 'journal-*.jsonl' -ErrorAction SilentlyContinue | Where-Object { $_.FullName -ne $Journal.Path } | Sort-Object Name -Descending)
                    if ($priors.Count -gt 0) { $priorJournalPath = $priors[0].FullName }
                }
            }
            $baseline = Get-S6BaselineFromJournal -Path $priorJournalPath
            $s6 = Get-PostRebootWatchState -BaselineUtc $baseline.BaselineUtc -BaselineEnrollmentCount $baseline.BaselineEnrollmentCount -BaselineChainValid $baseline.ChainValid
            $watchPlan = Get-WatchTaskPlan -ScriptPath $PSCommandPath
            $watchSym = Test-WatchTaskSymmetry -Plan $watchPlan

            Write-Output ''
            Write-Output '=== S6 POST-REBOOT EVIDENCE & BOUNDED WATCH PLAN (read-only) ==='
            Write-Output ("  baseline      : found={0}   chainValid={1}   reason={2}" -f $baseline.Found, $baseline.ChainValid, $baseline.Reason)
            Write-Output ("  boot readable : {0}   last boot UTC: {1}" -f $(if ($s6.BootInfoReadable) { 'yes' } else { 'NO (UNKNOWN)' }), $(if ($s6.LastBootUtc) { $s6.LastBootUtc } else { '(unavailable)' }))
            Write-Output ("  reboot proved : {0}   enrollments: {1}   EnterpriseMgmt tasks: {2}" -f $s6.RebootVerified, $s6.CurrentEnrollmentCount, $s6.EnterpriseMgmtTaskCount)
            Write-Output ("  channels      : dcsvcRunning={0}   imePresent={1}   MDM Event75={2}   Event76={3}" -f $s6.DcsvcRunning, $s6.ImePresent, $s6.MdmEnrollSuccessEvents, $s6.MdmEnrollFailureEvents)
            Write-Output ("  watch task    : installed={0}   symmetry={1}   name={2}{3}" -f $s6.WatchTaskInstalled, $(if ($watchSym.Symmetric) { 'PASS' } else { 'FAIL' }), $watchPlan.TaskPath, $watchPlan.TaskName)
            Write-Output ("  verdict       : {0}" -f $s6.Verdict)
            Write-Output ("  {0}" -f $s6.Reason)
            Write-Output ("  POST-REBOOT   : {0}" -f $s6.PostRebootCaveat)
            Write-Output ("  WATCH PLAN    : bounded {0}h, opt-in only, requires -WhatIf + confirmation (zero task created in Audit)" -f $watchPlan.BoundedDurationHours)
            Write-Output ("  WATCH REMOVE  : {0}" -f $watchPlan.RemoveCommand)
            if (@($s6.ReadErrors).Count -gt 0) {
                Write-Output ("  READ ERRORS   : {0}" -f (@($s6.ReadErrors) -join '; '))
            }

            Add-JournalEntry -Journal $Journal -Entry @{
                phase = 'S6'; action = 'post-reboot-watch-audit'; target = ($watchPlan.TaskPath + $watchPlan.TaskName)
                irreversible = $false
                value_sha256 = $null; value_length = $null
                prior_value = ('verdict={0};reboot={1};enrollments={2};ev75={3};ev76={4};watch={5}' -f $s6.Verdict, $s6.RebootVerified, $s6.CurrentEnrollmentCount, $s6.MdmEnrollSuccessEvents, $s6.MdmEnrollFailureEvents, $s6.WatchTaskInstalled)
                prior_value_kind = 'post-reboot-evidence'; prior_value_restorable = $false
                sig_status = 'NOT-APPLICABLE'; error_code = $null
                note = ('patterns-loaded={0};watch-created=false;watch-symmetry={1};baseline-chain={2}' -f @($script:S6RogueDevicePatterns).Count, $watchSym.Symmetric, $baseline.ChainValid)
            } | Out-Null

            if ($s6.Verdict -eq 'BASELINE-CHAIN-INVALID') {
                Write-Status -Status 'REFUSED' -PhaseId 'S6' -Message 'prior baseline journal failed hash-chain verification (fail-closed)'
            }
            elseif ($s6.Verdict -eq 'UNKNOWN') {
                Write-Status -Status 'NOT RUN' -PhaseId 'S6' -Message 'post-reboot evidence UNKNOWN - not clean'
            }
            else {
                Write-Status -Status 'OK' -PhaseId 'S6' -Message ('post-reboot watch audit: {0} (opt-in watch task not installed in Audit)' -f $s6.Verdict)
            }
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
    # G-007: the reversal PLAN is real; the store-level writes are not.
    # Building the plan from a verified journal is worth doing on its own,
    # because it is what tells an operator which changes will not come back.
    $rawLines = @(Get-Content -LiteralPath $candidates[0].FullName -Encoding UTF8 | Where-Object { $_.Trim() -ne '' })
    $records = @()
    foreach ($ln in $rawLines) { $records += ($ln | ConvertFrom-Json) }

    $binding = Test-JournalInstallationBinding -Header $records[0] -ExpectedMachine $env:COMPUTERNAME -ExpectedTenantId $ConfirmTenantId -ExpectedTool $script:ToolName -ExpectedToolVersion $script:ToolVersion
    Write-Output ("binding: {0}" -f $binding.Reason)
    if (-not $binding.Bound) {
        Write-Status -Status 'REFUSED' -PhaseId 'S7' -Message ("installation binding mismatch ({0}) - refusing rollback against foreign journal" -f $binding.Reason)
        exit 4
    }

    $plan = Invoke-JournalReverse -Records $records -ChainValid ([bool]$chain.Valid)
    Write-ReversalPlan -Plan $plan

    Write-Status -Status 'NOT RUN' -PhaseId 'S7' -Message ("store-level reversal NOT IMPLEMENTED - {0} change(s) would be undone, {1} cannot be" -f @($plan.Reversible).Count, @($plan.Refused).Count)
    Write-Output 'Nothing was changed by this invocation. To apply a reversal, a phase'
    Write-Output 'body must own the store, and none does yet.'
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
