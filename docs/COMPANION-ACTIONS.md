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

Evidence level: **L2** (R-0007) — one primary Microsoft authentication-flow page
plus one independent campaign analysis naming the same CA control. The condition
name and portal path must be re-verified against current Entra documentation
before an operator relies on the exact clicks; the *principle* (block the flow,
not the URL) is what the rule set depends on.

## 11. Re-check the endpoint list before trusting `data/block-rules.json`

`BR-001` and `BR-004` are sourced from Microsoft's Intune endpoint documentation
(R-0005, R-0006) retrieved 2026-12-04 and expiring 2027-03-04. Endpoint lists
change. An expired claim backing a constant fails the validator by design, so a
stale rule set will go RED rather than silently rot — but that only helps if
someone reads the validator output.
