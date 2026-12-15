# Exposure Confirmation Worksheet, WORKED EXAMPLE

> **ILLUSTRATIVE ONLY. NOT REAL FINDINGS.**
> Every answer below is invented to show what a completed worksheet looks like and how the
> closing statement follows from the evidence. Nothing here was checked against a real
> environment. The blank worksheet is the product; this is a teaching copy.

## Question 1: have we already been hit?

| Indicator | Result (illustrative) | Checked by / date |
|-----------|------------------------|-------------------|
| `327b8b61eb446cc4f710771e44484f6...` | Not checked |  |
| `921df888aaabcd828a3723f4c9f5fe8...` | Not checked |  |
| `5.255.11.134` | Not checked |  |
| `37.10.71.188` | Not checked |  |
| `167.235.225.149` | Not checked |  |
| `77.37.49.40` | Not checked |  |
| `88.119.167.239` | Not checked |  |

**Reading of question 1 (illustrative):** no indicator matched. One row is weaker than it looks: proxy retention is shorter than the campaign window, so that is an absence of data rather than an absence of activity.

## Question 2: could it happen here?

| # | Behaviour | Answer (illustrative) | Owner |
|---|-----------|------------------------|-------|
| 1 | Exposed or Brute-Forced Credentials Exploitation | Partially. FIDO2 enforced for research and clinical staff; standard MFA still accepted for a legacy service-account group | Identity Engineering |
| 2 | Phished Accounts Exploitation | Yes. Continuous access evaluation and short token lifetimes on the sensitive app group | Identity Engineering |
| 3 | VPN Access Exploitation | No. User consent to third-party applications is still permitted tenant-wide | Collaboration Platform |
| 4 | Exploitation of Known Vulnerabilities in Edge Devices | Requires review. The CTMS vendor has confirmed no equivalent flaw; validation window is quarterly | Clinical Systems |
| 5 | Taking Administrative Rights on Existing Accounts | Partially. Application control is enforced on servers, audit-only on research workstations | Endpoint Engineering |
| 6 | Creating New Accounts for Persistence | Yes. Egress is default-deny with an allowlist; the domain would not resolve | Network Security |
| 7 | Using Built-in Administration Tools in Living-off-the-Land Style | Yes. Credential Guard is enabled across the managed Windows estate | Endpoint Engineering |
| 8 | Running Commands on Remote Hosts with PsExec and Windows Remote Management | Partially. Segmentation exists between corporate and GxP, but engineering workstations are dual-homed by exception | OT Security |
| 9 | Using PowerShell and Windows Command Shell for Commands | No. Rclone is not blocked, and bulk outbound transfer is logged but not alerted | Network Security |
| 10 | Enumerating Network Shares with ShareFinder.ps1 and SharpShares.exe | Yes. Application allowlisting is enforced on manufacturing support servers | OT Security |
| 11 | Privilege Escalation through User Account Control Bypass | Not assessed |  |
| 12 | Privilege Escalation through Access-Token Impersonation | Not assessed |  |
| 13 | Disabling Security Software | Not assessed |  |
| 14 | Changing User Passwords to Prevent Legitimate Logins | Not assessed |  |
| 15 | Hiding Code with Software Packing | Not assessed |  |
| 16 | Dumping Credentials with Mimikatz and dcsync.exe Tool | Not assessed |  |
| 17 | Enumerating Systems and Validating Credentials with NetExec | Not assessed |  |
| 18 | Lateral Movement Using Remote Desktop Protocol, PsExec, WinRM and Remote Monitoring Software | Not assessed |  |
| 19 | Installing Remote-Access Tools for Persistence and Tool Transfer | Not assessed |  |
| 20 | Compressing and Staging Data with 7-Zip, WinRAR and Rclone | Not assessed |  |
| 21 | Exfiltrating Data with WinSCP, Rclone, FileZilla, OneDrive and b2.exe | Not assessed |  |
| 22 | Encrypting Files with Hybrid Scheme Combining ChaCha20 and RSA | Not assessed |  |
| 23 | Choosing Full or Partial Encryption by File Type and Size | Not assessed |  |
| 24 | Appending .SafePay Extension to Encrypted Files | Not assessed |  |
| 25 | Stopping Volume Shadow Copy Service Before Encryption | Not assessed |  |
| 26 | Resetting Network-Attached Storage to Factory Settings Before Encryption | Not assessed |  |
| 27 | Leaving Ransom Note on Desktop or Root Directory | Not assessed |  |
| 28 | Demanding Payment in Cryptocurrency and Making Pressure Phone Calls | Not assessed |  |
| 29 | Deleting Ransomware Binary After Encryption | Not assessed |  |

**Reading of question 2 (illustrative):** the chain does not break cleanly. Identity controls would stop most of the early steps, but three gaps stand out: tenant-wide consent to third-party applications, audit-only application control on research workstations, and unrestricted file-synchronisation tooling with logging but no alerting. Those three line up with steps 3, 5 and 9 of the observed chain.

## Question 3: what would we not see anyway?

- None recorded.

**Reading of question 3:** unchanged by the sweep. These behaviours are not detectable with the telemetry available, so a clean sweep says nothing about them either way.

## The resulting exposure line (illustrative)

Of the three options, the evidence above supports the third:

> No indicators associated with this campaign were found in the systems where we have visibility. Our identity controls would break the earliest steps of this chain, but consent to third-party applications, application control on research workstations, and outbound file-synchronisation remain gaps, and four of the ten behaviours are not detectable with current telemetry. Exposure is assessed as possible but unconfirmed, and the gaps are being closed.

That wording is defensible because it says what was searched, what was found, and what could not be searched. Claiming we are not exposed on this evidence would not be.