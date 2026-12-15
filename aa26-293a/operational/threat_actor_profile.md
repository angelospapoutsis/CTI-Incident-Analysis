## 1. Title
**Threat Actor Profile: SafePay Ransomware Group**

---

## 2. Executive Summary
The **SafePay Ransomware Group** is a financially motivated cybercrime syndicate active since August 2024, targeting critical infrastructure sectors globally. The group employs a combination of brute-forced credentials, phishing, and exploitation of known vulnerabilities to gain initial access. Once inside the network, they use living-off-the-land techniques, disable security software, exfiltrate data, and deploy ransomware that encrypts files with a hybrid ChaCha20-RSA scheme. SafePay has affected at least 600 victims across North America, South America, Europe, and Australia.

---

## 3. Threat Actor Overview
- **Background**: Active since August 2024, targeting critical infrastructure sectors.
- **Aliases/Affiliations**: Not available in provided reports.
- **Motivation**: Personal gain (financial extortion).
- **Capabilities**:
  - Intermediate sophistication.
  - Exploits known vulnerabilities (e.g., CVE-2023-27532, CVE-2024-40711) for initial access.
  - Uses living-off-the-land techniques and legitimate tools for lateral movement and persistence.
  - Deploys ransomware with data exfiltration capabilities.

---

## 4. Targeting and Victimology
- **Sectors**: Critical infrastructure (notably healthcare, manufacturing, and financial services).
- **Geography**: North America, South America, Europe, Australia.
- **Victims**: At least 600 organizations affected between November 2024 and August 2026.

---

## 5. Tactics, Techniques, and Procedures
### Attack Vectors:
- Exploited vulnerabilities (CVE-2023-27532, CVE-2024-40711).
- Brute-forced or phished credentials.
- VPN access from Mullvad VPN IP addresses.

### Malware/Tools:
- **SafePay Ransomware**: Hybrid ChaCha20-RSA encryption, appends `.SafePay` extension.
- **Lateral Movement Tools**: PsExec, WinRM, RDP, ScreenConnect, AnyDesk, TeamViewer.
- **Exfiltration Tools**: WinSCP, Rclone, FileZilla, OneDrive, b2.exe (Backblaze B2).

### Infrastructure:
- Command-and-control server: `88.119.167.239`.
- Exfiltration IPs: `5.255.11.134`, `37.10.71.188`.

### OPSEC:
- Uses legitimate tools (PowerShell, 7-Zip) to evade detection.
- Disables security software and resets backups.

### MITRE ATT&CK Techniques:
- **Reconnaissance**: T1590 Gather Victim Network Information, T1590.005 IP Addresses
- **Resource Development**: T1584 Compromise Infrastructure, T1587 Develop Capabilities, T1587.004 Exploits, T1588 Obtain Capabilities, T1588.006 Vulnerabilities
- **Initial Access**: T1078 Valid Accounts, T1078.002 Domain Accounts, T1566 Phishing, T1190 Exploit Public-Facing Application, T1078.003 Local Accounts
- **Execution**: T1059.003 Windows Command Shell, T1059 Command and Scripting Interpreter, T1059.001 PowerShell
- **Privilege Escalation**: T1134 Access Token Manipulation, T1134.001 Token Impersonation/Theft
- **Stealth**: T1027 Obfuscated Files or Information, T1027.002 Software Packing, T1027.015 Compression, T1679 Selective Exclusion, T1070 Indicator Removal, T1070.004 File Deletion
- **Discovery**: T1018 Remote System Discovery
- **Lateral Movement**: T1210 Exploitation of Remote Services, T1021.006 Windows Remote Management, T1021 Remote Services, T1021.001 Remote Desktop Protocol
- **Command And Control**: T1219 Remote Access Tools, T1219.002 Remote Desktop Software, T1071 Application Layer Protocol, T1071.002 File Transfer Protocols
- **Exfiltration**: T1048 Exfiltration Over Alternative Protocol, T1567 Exfiltration Over Web Service, T1567.002 Exfiltration to Cloud Storage
- **Impact**: T1486 Data Encrypted for Impact, T1490 Inhibit System Recovery, T1657 Financial Theft
- **Defense Evasion**: T1685 Disable or Modify Tools

---

## 6. Attribution and Campaign Linking
- **Evidence**:
  - Exploits known vulnerabilities (CVE-2023-27532, CVE-2024-40711).
  - Uses living-off-the-land techniques.
  - Deploys ransomware with data exfiltration capabilities.
- **Confidence Level**:
  - **Motivation**: High (financial extortion).
  - **Sophistication**: Medium (intermediate tactics, but no advanced persistence mechanisms).

---

## 7. Indicators of Compromise
### File Hashes:
- `327b8b61eb446cc4f710771e44484f62b804ae3d262b57a56575053e2df67917` (locker.dll)
- `921df888aaabcd828a3723f4c9f5fe8b8379c6b7067d16b2ea10152300417eae` (soc.dll)

### IP Addresses:
- `5.255.11.134`
- `37.10.71.188`
- `167.235.225.149`
- `77.37.49.40`
- `88.119.167.239`

### YARA Rules:
Not available in provided reports.

---

## 8. Risk Assessment
### Impact:
- **Financial**: Ransom demands, operational downtime.
- **Reputational**: Data leaks and loss of trust.
- **Regulatory**: Potential fines for data breaches (e.g., GDPR).

### Likelihood by Sector/Geography:
- **High** for pharmaceutical enterprises in North America, Europe, and Australia due to critical infrastructure targeting.

---

## 9. Recommendations
### Detection/Monitoring:
- Monitor for exploitation of known vulnerabilities (CVE-2023-27532, CVE-2024-40711).
- Detect use of PsExec, WinRM, and remote-access tools (ScreenConnect, AnyDesk).

### Prevention/Hardening:
- Patch internet-facing systems.
- Enforce MFA for VPN, webmail, and privileged accounts.
- Restrict administrative tool usage.

### Response/Containment:
- Maintain offline, encrypted backups.
- Segment networks to limit lateral movement.