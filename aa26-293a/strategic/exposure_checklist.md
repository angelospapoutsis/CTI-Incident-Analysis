# Exposure Confirmation Worksheet

The stakeholder brief leaves the exposure statement marked [ANALYST CONFIRMS]. This worksheet is what closes it. Answer question 1 first, it is the fastest, then question 2.

## Question 1: have we already been hit?

Sweep these indicators. Answerable in hours. A clean sweep means we do not see THIS campaign; it does not mean we are not exposed, because indicators age quickly.

| Indicator | Type | Where to look | Result | Checked by / date |
|-----------|------|----------------|--------|-------------------|
| `327b8b61eb446cc4f710771e44484f62b804ae3d262b57a56575053e2df67917` | file | DeviceFileEvents, EDR file inventory, mail attachment scanning |  |  |
| `921df888aaabcd828a3723f4c9f5fe8b8379c6b7067d16b2ea10152300417eae` | file | DeviceFileEvents, EDR file inventory, mail attachment scanning |  |  |
| `5.255.11.134` | ipv4-addr | SigninLogs, firewall egress, DeviceNetworkEvents |  |  |
| `37.10.71.188` | ipv4-addr | SigninLogs, firewall egress, DeviceNetworkEvents |  |  |
| `167.235.225.149` | ipv4-addr | SigninLogs, firewall egress, DeviceNetworkEvents |  |  |
| `77.37.49.40` | ipv4-addr | SigninLogs, firewall egress, DeviceNetworkEvents |  |  |
| `88.119.167.239` | ipv4-addr | SigninLogs, firewall egress, DeviceNetworkEvents |  |  |

The KQL Detection Rules section of this notebook contains queries for these behaviours, ready to run in Sentinel or Defender.

## Question 2: could it happen here?

One control question per observed behaviour. Answerable in days, by checking a setting or an inventory rather than by opinion. A 'no' anywhere breaks the chain at that step.

| # | Behaviour | Control question | Answer | Owner |
|---|-----------|------------------|--------|-------|
| 1 | Exposed or Brute-Forced Credentials Exploitation | Do we enforce phishing-resistant authentication (FIDO2 or certificate-based) for all users, or is standard MFA still accepted? |  |  |
| 2 | Phished Accounts Exploitation | Are VPN access credentials protected by phishing-resistant authentication (FIDO2 or certificate-based), or is standard MFA still used? |  |  |
| 3 | VPN Access Exploitation | Is our VPN configured to restrict access based on IP address ranges and enforce network segmentation, or does it allow unrestricted access? |  |  |
| 4 | Exploitation of Known Vulnerabilities in Edge Devices | Do we have a process in place to regularly scan for and patch known vulnerabilities in internet-exposed systems, including edge devices? |  |  |
| 5 | Taking Administrative Rights on Existing Accounts | Are administrative privileges assigned only through dedicated admin accounts with just-in-time access, rather than being granted to existing user accounts? |  |  |
| 6 | Creating New Accounts for Persistence | Is account creation restricted to specific roles or automated processes, with no ability for standard users to create new accounts? |  |  |
| 7 | Using Built-in Administration Tools in Living-off-the-Land Style | Do we have application allowlisting in place that restricts the use of built-in administration tools to only those explicitly approved for operational needs? |  |  |
| 8 | Running Commands on Remote Hosts with PsExec and Windows Remote Management | Are PowerShell and Windows Remote Management (WinRM) configured to log all commands executed remotely, and are these logs monitored for suspicious activity? |  |  |
| 9 | Using PowerShell and Windows Command Shell for Commands | Is PowerShell constrained mode enabled on all systems, preventing the execution of unapproved scripts or commands? |  |  |
| 10 | Enumerating Network Shares with ShareFinder.ps1 and SharpShares.exe | Do we have network share enumeration tools like ShareFinder.ps1 or SharpShares.exe blocked by our endpoint detection and response (EDR) solution? |  |  |
| 11 | Privilege Escalation through User Account Control Bypass | Is User Account Control (UAC) configured to prevent bypasses, such as requiring explicit elevation for administrative tasks? |  |  |
| 12 | Privilege Escalation through Access-Token Impersonation | Are access tokens restricted from impersonation through group policies that enforce least-privilege principles? |  |  |
| 13 | Disabling Security Software | Do we have endpoint protection software installed on all systems that prevents the disabling of security features by unauthorized users? |  |  |
| 14 | Changing User Passwords to Prevent Legitimate Logins | Is password change activity logged and monitored in real-time to detect unauthorized modifications? |  |  |
| 15 | Hiding Code with Software Packing | Are executable files scanned for packing or obfuscation at runtime, with alerts triggered if suspicious patterns are detected? |  |  |
| 16 | Dumping Credentials with Mimikatz and dcsync.exe Tool | Do we have credential-dumping tools like Mimikatz and dcsync.exe blocked by our EDR solution, and are attempts to use them logged and alerted on? |  |  |
| 17 | Enumerating Systems and Validating Credentials with NetExec | Is lateral movement restricted through network segmentation and the enforcement of least-privilege access controls for remote administration tools? |  |  |
| 18 | Lateral Movement Using Remote Desktop Protocol, PsExec, WinRM and Remote Monitoring Software | Are remote-access tools like ScreenConnect, AnyDesk, and TeamViewer installed only with explicit approval and monitored for unauthorized usage? |  |  |
| 19 | Installing Remote-Access Tools for Persistence and Tool Transfer | Do we have data loss prevention (DLP) solutions in place that detect and block the use of compression tools like 7-Zip, WinRAR, and Rclone for unauthorized file transfers? |  |  |
| 20 | Compressing and Staging Data with 7-Zip, WinRAR and Rclone | Are exfiltration methods such as WinSCP, Rclone, FileZilla, OneDrive, and b2.exe restricted or monitored to prevent unauthorized data transfers? |  |  |
| 21 | Exfiltrating Data with WinSCP, Rclone, FileZilla, OneDrive and b2.exe | Do we have encryption detection mechanisms in place that alert on the use of hybrid encryption schemes involving ChaCha20 and RSA? |  |  |
| 22 | Encrypting Files with Hybrid Scheme Combining ChaCha20 and RSA | Is file modification activity logged at a granular level, allowing us to detect partial or full encryption based on file type and size? |  |  |
| 23 | Choosing Full or Partial Encryption by File Type and Size | Are file extensions like .SafePay blocked from being created or modified by unauthorized processes? |  |  |
| 24 | Appending .SafePay Extension to Encrypted Files | Is the Volume Shadow Copy Service protected from unauthorized modifications, such as being stopped before encryption? |  |  |
| 25 | Stopping Volume Shadow Copy Service Before Encryption | Do we have backups stored in a location that is air-gapped or otherwise protected from ransomware attacks, including factory resets of network-attached storage? |  |  |
| 26 | Resetting Network-Attached Storage to Factory Settings Before Encryption | Are desktop and root directory changes monitored for the creation of new files like ransom notes, with alerts triggered if detected? |  |  |
| 27 | Leaving Ransom Note on Desktop or Root Directory | Do we have processes in place to detect and respond to cryptocurrency transactions or pressure phone calls related to ransom demands? |  |  |
| 28 | Demanding Payment in Cryptocurrency and Making Pressure Phone Calls | Is our EDR solution configured to detect and block the deletion of ransomware binaries after encryption? |  |  |
| 29 | Deleting Ransomware Binary After Encryption | to determine |  |  |

## Question 3: what would we not see anyway?

Our own detection work found these behaviours cannot be reliably detected with commonly available telemetry. They stay unanswerable by search alone, so they are hunted or the telemetry gap is closed.

- None recorded; run the detection section first.

## Wording the exposure line

Once questions 1 and 2 are answered, replace [ANALYST CONFIRMS] in the brief with one of:

- **Evidence of compromise found.** State what was found and move to incident response.
- **No evidence found, controls hold.** Say we found no indicators and the controls that break this chain are in place, naming them.
- **No evidence found, gaps remain.** The honest default when question 3 is non-empty: no indicators were found where we have visibility, and we lack visibility for the behaviours listed above.