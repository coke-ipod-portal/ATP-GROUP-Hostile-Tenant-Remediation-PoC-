# Companion actions — out of scope for the PoC, required for remediation

The PoC performs **no** cloud action and **no** firmware action. Everything here
requires a human with tenant or physical access. Ordering matters and is stated
per row.

| # | Action | Where | Why it cannot be local | Order |
|---|---|---|---|---|
| 1 | Delete rogue device objects | Entra ID | cloud state | 1 |
| 2 | Revoke sessions / refresh tokens | Entra ID | cloud state | 2 |
| 3 | Reset credentials + review MFA methods/inbox rules | Entra ID | cloud state | 3 |
| 4 | Remove device association record | Intune | hostile admin controls it | after local clear |
| 5 | Unenroll / retire device | Intune | hostile admin controls it | before local clear (if possible) |
| 6 | Unlock DFCI (edit profile, allow local UEFI changes) | Intune | hostile admin controls it; must precede any wipe | 0 |
| 7 | Patch firmware (PXE CVE, Hydroph0bia, dbx) | OEM | requires vendor images | parallel |
| 8 | TPM clear | BIOS/admin | destroys keys; needs escrow | last, with witness |
| 9 | BitLocker escrow verification | local/AD | needs recovery material | before any firmware change |

## 10. Block the Device Code Flow authentication flow (Conditional Access)

**Why this is here and not in `data/block-rules.json`.** Device-code phishing
(`BR-003`, withdrawn) cannot be contained by any local DNS or firewall rule.
`microsoft.com/devicelogin` is a **path** on the host `microsoft.com`, not a
hostname — NRPT blocks names, not paths. Blocking the host would destroy the
entire Microsoft web estate and *still* not stop an attacker: the device
authorization request goes to `login.microsoftonline.com/{tenant}/oauth2/v2.0/devicecode`,
which is the endpoint that mints the code pair in the first place.

The control is tenant-side: a **Conditional Access policy** targeting the
*Authentication Flows* condition with **Device Code Flow** selected and Grant set
to **Block**. A local tool cannot do this, and a local tool that claimed to would
be lying about its effect.

Evidence level: **L2** (R-0007, R-0067, R-0073) — primary Microsoft Conditional Access
authentication-flows documentation plus independent campaign analysis. The
condition name and portal path must be re-verified against current Entra
documentation before an operator relies on the exact clicks; the *principle*
(block the flow, not the URL) is what the rule set depends on.

**Cloud-side verification signal (`AADSTS530036`, R-0067).** Conditional Access
authentication-flows policies use **protocol tracking** across subsequent token
refreshes for sessions initiated via Device Code Flow or Authentication
Transfer. When the policy targets **all applications**, Microsoft Entra ID emits
error **`AADSTS530036`** (*"The refresh token is invalid due to authentication
flow checks by Conditional Access..."*) and records **`Original transfer
method`** in Entra sign-in logs. Starting early September 2024, all-resources
authentication-flows policies also apply to Device Registration Service (Client
ID `01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9`). **`AADSTS530036` is strictly a
cloud-side Entra Conditional Access signal** — local DNS/NRPT containment never
produces it.

## 11. Re-check the endpoint list before trusting `data/block-rules.json`

`BR-001` (`login.microsoftonline.com`, Endpoint Set ID 56) and `BR-004`
(`*.dm.microsoft.com`) were sourced from Microsoft's Intune endpoint
documentation (R-0005, R-0006) and re-verified during the Lap 4 R-Cycle on
2026-12-04 (R-0068, expiring 2027-03-04). Microsoft notes that legacy Office 365
Endpoint PowerShell scripts no longer return accurate Intune endpoint data —
re-check the consolidated Microsoft Learn Intune endpoints article directly.
R-0068 also records Endpoint Set ID 59 (`enterpriseregistration.windows.net`,
`certauth.enterpriseregistration.windows.net`, TCP 80/443) and
`device.login.microsoftonline.com` as the verified Entra DRS / device-auth
endpoints. An expired claim backing a constant or emittable block rule fails
validation by design rather than silently rotting.

## 12. Post-October-2026 Secure Boot PCA 2011 expiration & WDAC pinning (`KB5132953`, `R-0075`)

As of **October 19, 2026** (`KB5132953`, `R-0075`; following `KEK CA 2011` on
June 24, 2026 and `UEFI CA 2011` on June 27, 2026), Microsoft's 2011 Secure Boot
signing certificates have expired:

- **Frozen 2011 bootloader:** existing devices continue to boot normally, but
  the final Windows Boot Manager binaries signed with *Microsoft Windows
  Production PCA 2011* are frozen in static binary form and will receive no
  future security patches. All subsequent bootloader security updates require
  *Windows UEFI CA 2023* (`R-0074`, `R-0075`).
- **WDAC / App Control pinning hazard:** Microsoft ceased signing binaries and
  security catalogs with PCA 2011 on October 19, 2026. Custom App Control for
  Business (WDAC) policies or verification tooling that pin trust exclusively to
  PCA 2011 can block updated Windows binaries — audit WDAC signer rules before
  deploying or enforcing custom policies.
- **Do not disable Secure Boot or factory-reset UEFI keys** as a workaround;
  remediate via Microsoft-managed / IT-managed Secure Boot updates
  (`AvailableUpdates = 0x5944`, monitored via `UEFICA2023Status` — never
  `WindowsUEFICA2023Capable` or `AvailableUpdatesPolicy`, `R-0074`) and OEM BIOS
  updates (`CVE-2026-97631` fixed in `edk2-stable202611`, OEM delivery uneven ->
  local `PatchState` remains `UNKNOWN`, `R-0075`).

## 13. Lap 6 R-Cycle: `MC1509780` CNAME deprecation, Intune push endpoint & ROADtools corroboration (2026-12-05)

- **`MC1509780` (`2027-01-15` `EnterpriseEnrollment` CNAME deprecation, `R-0081`).**
  Starting January 15, 2027, Intune ends DNS CNAME auto-discovery
  (`EnterpriseEnrollment.<domain>`) in **Windows MDM-only enrollment** only.
  Windows MDM-only enrollment remains supported via manual entry of
  `https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc`, and
  Entra join / hybrid join are unaffected. Proactive `EnterpriseEnrollment`
  CNAME blocking remains required before and after `2027-01-15`.
- **S5 denylist currency & new push endpoint (`R-0082`).** Microsoft Learn
  Intune endpoints (2026-08-21) and What's New (2026-11-17) confirm existing
  `BR-001`, `BR-004`–`BR-008` rules remain current alongside
  `AzureFrontDoor.MicrosoftSecurity` ranges and `*.azureedge.net` ->
  `manage.microsoft.com` CDN migration, and introduce
  **`*.trouter.communications.svc.cloud.microsoft`** for push notifications
  driving Device actions, Win32 apps, PowerShell scripts, and Remediations
  (implemented as emittable rule `BR-009` in `data/block-rules.json`, turn 69).
- **Corroborated ROADtools / GraphSpy campaign & cohort rotation (`R-0076`–`R-0080`).**
  `R-0080` independently corroborates the November 2026 campaign (**468 rogue
  devices / 326 identities / 305 organizations**, `AADSTS50199` CMSI interrupt,
  `10.0.19041.928` / `10.0.26100`, `python-requests/2.32.5` & `2.34.2`),
  reinforcing cloud order **(1) delete rogue devices -> (2) `revokeSignInSessions`
  -> (3) reset credentials**. `R-0076`–`R-0079` rotate `R-0043`, `R-0047`,
  `R-0048`, and `R-0060` past `2027-01-03`; `R-0061`, `R-0067`, and `R-0075`
  remain `VALID` until `2027-01-03` and are queued for pre-expiry rotation.

## 14. Lap 7 R-Cycle: Jan-03 cohort rotation (`R-0083`–`R-0085`) & GhostCode Intune-persistence watchlist (`R-0086`, 2026-12-05)

- **Zero unrotated `2027-01-03` claims (`R-0083`, `R-0084`, `R-0085`).**
  Re-verified `KB5016061` (`R-0083`, `Event ID 1032` under `System`/`TPM-WMI`
  BitLocker recovery block — read-only audit only, never auto-suspend),
  Microsoft Entra Authentication Flows (`R-0084`, `AADSTS530036` protocol
  tracking, `Original transfer method`, DRS `01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9`
  all-resources enforcement), and `KB5132953` + `CVE-2026-97631` (`R-0085`,
  `2026-10-19` PCA 2011 expiration, WDAC pinning hazard, NOT in CISA KEV
  `2026.11.30`, no exploitation on record as of `2026-12-02`, local `PatchState`
  `UNKNOWN`).
- **Automated Intune enrollment survives token revocation (`GhostCode`, `R-0086`).**
  eSentire analysis of `GhostCode` device-code phishing (`9` API calls in `78s`,
  `3` rogue device registrations plus Intune MDM enrollment) confirms **Intune
  enrollment survived token revocation** until the rogue device object was
  explicitly removed — reinforcing cloud order **(1) delete rogue devices -> (2)
  revoke sessions -> (3) reset credentials** alongside local enrollment & S5
  containment. Dec 2026 reporting on the `468`-device ROADtools campaign further
  documents `5` rotating datacenter IPs (`1,186` failed / `197` successful
  sign-ins across `361` accounts / `337` organizations) and Defender XDR alert
  `"Suspicious Entra device join or registration"` (`25/47` monitored victims).

## 15. Pre-`2027-01-15` `MC1509780` & `BR-009` readiness audit (`L7-03`, 2026-12-05)

- **MDM-only `discovery.svc` fallback remains reachable without `BR-005` (`MC1509780`, `R-0081`).**
  After **January 15, 2027**, ending `EnterpriseEnrollment.<domain>` CNAME
  auto-discovery in Windows MDM-only enrollment removes automatic DNS lookup
  only; users/scripts can still enroll via explicit
  `https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc`, and
  Entra join / hybrid join remain unaffected (`R-0081`). Lab validation (`docs/RUNBOOK-LAB.md`
  T3/T6/T7/T10) verifies all 7 emittable rules (`BR-001`, `BR-004`–`BR-009`)
  together so manual `discovery.svc` and DRS channels remain contained.
- **Concrete-host Trouter verification (`BR-009`, `R-0082`).** Wildcard literals
  (`*.trouter.communications.svc.cloud.microsoft`) are not directly queryable via
  `Resolve-DnsName`. Operators verify `BR-009` in T7 using the concrete push
  hostname recorded in `C:\ProgramData\Microsoft\IntuneManagementExtension\Logs\NotificationInfra.log`,
  confirm expected Teams / Remote Help Trouter signaling collateral in T8, and
  remove all 7 `AntiTenant-BR-*` rules in T10.

## 16. Lap 8 R-Cycle: Jan-04 cohort rotation (`R-0087`–`R-0093`) & firmware/servicing watchlist (2026-12-05)

- **Zero unrotated `2027-01-04` claims (`R-0087`–`R-0093`).**
  Rotated all seven `2027-01-04` expiring claims past `2027-01-04` (`expires_on`
  `2027-01-05`) within the `5/5` search/fetch cap: `R-0087` (`R-0076`),
  `R-0088` (`R-0077`), `R-0089` (`R-0079`), `R-0090` (`R-0080`), `R-0091`
  (`R-0082`), `R-0092` (`R-0085`), and `R-0093` (`R-0086`).
- **Watchlist Class 1 — Firmware / UEFI advisories (`R-0087`, `R-0088`, `R-0092`).**
  Confirmed `CVE-2026-97631` (EDK II `NetworkPkg/UefiPxeBcDxe`, CVSS 4.0 `9.5`,
  exposure limited to IPv4/IPv6 PXE boot window; disk-only boot unaffected)
  remains **NOT in CISA KEV** while Microsoft Project Mu `mu_basecore`
  (`release/202608` & `release/202511`), `edk2-stable202611` (`2026-11-23`),
  HPE `HPESBHF05190`, Supermicro board-by-board BIOS, and RHEL/Fedora/Debian-sid
  updates ship; downstream vendor firmware rollout still takes months, keeping
  local `PatchState` `UNKNOWN`.
- **Watchlist Class 2 — Windows servicing & Secure Boot trust-chain (`R-0089`, `R-0092`).**
  Directly verified `KB5132953` (`2026-10-22`): 2011 Secure Boot CAs expired on
  `2026-10-19`, devices continue booting normally, and unrotated endpoints
  receive no new early-boot / Boot Manager security protections; Microsoft
  warns not to mix Intune and GPO Secure Boot deployment methods (shared
  registry keys) and confirms monitoring-only Intune Remediations scripts
  read `UEFICA2023Status` and System Events `1801`/`1808` without mutating state.
- **S5 / S1 / S6 currency (`R-0090`, `R-0091`, `R-0093`).**
  Directly verified Microsoft Learn Intune Endpoints (`ID 163`,
  `*.manage.microsoft.com`, `*.dm.microsoft.com`,
  `EnterpriseEnrollment.manage.microsoft.com`, `AzureFrontDoor.MicrosoftSecurity`,
  and notice that legacy O365 Endpoint PowerShell scripts no longer return
  accurate data) while `BR-009` (`*.trouter.communications.svc.cloud.microsoft`)
  carries `R-0082`; reaffirmed `GhostCode` (`9` calls/`78s`, `14`-day PRT,
  Intune enrollment survived token revocation) and Nov/Dec 2026 `468`-device
  ROADtools campaign (`5` rotating datacenter IPs, `1,186` failed / `197`
  successful sign-ins, Defender alert `"User session compromised by device code
  phishing"` on `25/47` monitored victims), keeping order **(1) delete rogue
  devices -> (2) `revokeSignInSessions` -> (3) reset credentials**.


