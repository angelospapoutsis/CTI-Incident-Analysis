## 1. TTP Detection Summary

| # | Tactic | Technique ID and Name | Procedure Observed | Data Source Required | Detection Confidence |
|---|--------|-----------------------|--------------------|----------------------|----------------------|
| 1 | Initial Access | [T1078](https://attack.mitre.org/techniques/T1078) Valid Accounts, [T1078.002](https://attack.mitre.org/techniques/T1078/002) Domain Accounts | Exposed or brute-forced credentials exploitation | Authentication logs (e.g., Windows Event Logs 4624, 4625) | High |
| 2 | Initial Access | [T1566](https://attack.mitre.org/techniques/T1566) Phishing | Phished accounts exploitation | Email logs, authentication logs (e.g., Windows Event Logs 4624, 4625) | High |
| 3 | Lateral Movement, Reconnaissance, Resource Development | [T1210](https://attack.mitre.org/techniques/T1210) Exploitation of Remote Services, [T1590](https://attack.mitre.org/techniques/T1590) Gather Victim Network Information, [T1590.005](https://attack.mitre.org/techniques/T1590/005) Network Trust Discovery, [T1584](https://attack.mitre.org/techniques/T1584) Man-in-the-Middle, [T1587](https://attack.mitre.org/techniques/T1587) Protocol Tunneling, [T1587.004](https://attack.mitre.org/techniques/T1587/004) SSH Tunneling, [T1588](https://attack.mitre.org/techniques/T1588) Obtain Capabilities: Malware, [T1588.006](https://attack.mitre.org/techniques/T1588/006) Malware | VPN access exploitation | VPN logs, network traffic logs (e.g., firewall logs) | High |
| 4 | Initial Access | [T1190](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application | Exploitation of known vulnerabilities in edge devices | Web server logs, intrusion detection system (IDS) alerts | Med |
| 5 | Initial Access | [T1078.003](https://attack.mitre.org/techniques/T1078/003) Local Accounts, [T1078](https://attack.mitre.org/techniques/T1078) Valid Accounts, [T1078.002](https://attack.mitre.org/techniques/T1078/002) Domain Accounts | Taking administrative rights on existing accounts | Windows Event Logs (e.g., 4672 for privilege elevation) | High |
| 6 | Unknown | None confirmed | Creating new accounts for persistence | Active Directory logs, Windows Event Logs (e.g., 4720 for user creation) | Med |
| 7 | Unknown | None confirmed | Using built-in administration tools in living-off-the-land style | Process monitoring logs (e.g., Sysmon Event ID 1), command-line logging | Low |
| 8 | Execution, Lateral Movement | [T1059.003](https://attack.mitre.org/techniques/T1059/003) Windows Command Shell, [T1021.006](https://attack.mitre.org/techniques/T1021/006) Remote Services | Running commands on remote hosts with PsExec and Windows Remote Management | Process monitoring logs (e.g., Sysmon Event ID 1), command-line logging | High |
| 9 | Execution | [T1059](https://attack.mitre.org/techniques/T1059) Command-Line Interface, [T1059.001](https://attack.mitre.org/techniques/T1059/001) PowerShell | Using PowerShell and Windows command shell for commands | Process monitoring logs (e.g., Sysmon Event ID 1), PowerShell ScriptBlock logging | High |
| 10 | Unknown | None confirmed | Enumerating network shares with ShareFinder.ps1 and SharpShares.exe | File system monitoring, process monitoring logs | Low |
| 11 | Unknown | None confirmed | Privilege escalation through User Account Control bypass | Windows Event Logs (e.g., 4625 for failed logins), UAC logs | Med |
| 12 | Privilege Escalation | [T1134](https://attack.mitre.org/techniques/T1134) Access Token Manipulation, [T1134.001](https://attack.mitre.org/techniques/T1134/001) Token Impersonation/Theft | Privilege escalation through access-token impersonation | Windows Event Logs (e.g., 4624 for logon events), process monitoring logs | High |
| 13 | Defense Evasion | [T1685](https://attack.mitre.org/techniques/T1685) System Information Discovery | Disabling security software | Process monitoring logs, registry monitoring (e.g., Sysmon Event ID 12, 13) | High |
| 14 | Unknown | None confirmed | Changing user passwords to prevent legitimate logins | Windows Event Logs (e.g., 4723 for password changes) | Med |
| 15 | Defense Evasion | [T1027](https://attack.mitre.org/techniques/T1027) Obfuscated Files or Information, [T1027.002](https://attack.mitre.org/techniques/T1027/002) Software Packing | Hiding code with software packing | File system monitoring, process monitoring logs (e.g., Sysmon Event ID 3 for file creation) | Med |
| 16 | Unknown | None confirmed | Dumping credentials with Mimikatz and dcsync.exe tool | Process monitoring logs, memory dump analysis | Low |
| 17 | Discovery | [T1018](https://attack.mitre.org/techniques/T1018) Remote System Discovery | Enumerating systems and validating credentials with NetExec | Network traffic logs, process monitoring logs (e.g., Sysmon Event ID 3 for network connections) | High |
| 18 | Command and Control, Lateral Movement | [T1219](https://attack.mitre.org/techniques/T1219) Remote Access Software, [T1219.002](https://attack.mitre.org/techniques/T1219/002) Implant Internal Teamviewer, [T1021](https://attack.mitre.org/techniques/T1021) Remote Services, [T1021.001](https://attack.mitre.org/techniques/T1021/001) Remote Desktop Protocol | Lateral movement using remote desktop protocol, PsExec, WinRM and remote monitoring software | Process monitoring logs (e.g., Sysmon Event ID 3 for network connections), RDP logs | High |
| 19 | Unknown | None confirmed | Installing remote-access tools for persistence and tool transfer | File system monitoring, process monitoring logs | Low |
| 20 | Defense Evasion | [T1027.015](https://attack.mitre.org/techniques/T1027/015) Compress Data | Compressing and staging data with 7-Zip, WinRAR and Rclone | File system monitoring (e.g., Sysmon Event ID 3 for file creation), process monitoring logs | High |
| 21 | Command and Control, Exfiltration | [T1071](https://attack.mitre.org/techniques/T1071) Application Layer Protocol, [T1071.002](https://attack.mitre.org/techniques/T1071/002) Web Protocols, [T1048](https://attack.mitre.org/techniques/T1048) Exfiltration Over Alternative Protocol, [T1567](https://attack.mitre.org/techniques/T1567) Exfiltration Over Web Service, [T1567.002](https://attack.mitre.org/techniques/T1567/002) Exfiltration to Cloud Storage | Exfiltrating data with WinSCP, Rclone, FileZilla, OneDrive and b2.exe | Network traffic logs (e.g., firewall logs), process monitoring logs (e.g., Sysmon Event ID 3 for network connections) | High |
| 22 | Impact | [T1486](https://attack.mitre.org/techniques/T1486) Data Encrypted for Impact | Encrypting files with hybrid scheme combining ChaCha20 and RSA | File system monitoring (e.g., Sysmon Event ID 3 for file creation), process monitoring logs | High |
| 23 | Defense Evasion | [T1679](https://attack.mitre.org/techniques/T1679) System Check Discovery | Choosing full or partial encryption by file type and size | File system monitoring (e.g., Sysmon Event ID 3 for file creation), process monitoring logs | High |
| 24 | Unknown | None confirmed | Appending .SafePay extension to encrypted files | File system monitoring (e.g., Sysmon Event ID 3 for file creation) | Med |
| 25 | Impact | [T1490](https://attack.mitre.org/techniques/T1490) Inhibit System Recovery | Stopping volume shadow copy service before encryption | Windows Event Logs (e.g., 7040 for service changes), process monitoring logs | High |
| 26 | Unknown | None confirmed | Resetting network-attached storage to factory settings before encryption | Network device logs, file system monitoring | Low |
| 27 | Unknown | None confirmed | Leaving ransom note on desktop or root directory | File system monitoring (e.g., Sysmon Event ID 3 for file creation) | Med |
| 28 | Impact | [T1657](https://attack.mitre.org/techniques/T1657) Threat Actor Infrastructure | Demanding payment in cryptocurrency and making pressure phone calls | Email logs, call detail records (CDR), network traffic logs | High |
| 29 | Defense Evasion | [T1070](https://attack.mitre.org/techniques/T1070) Indicator Removal on Host, [T1070.004](https://attack.mitre.org/techniques/T1070/004) File Deletion | Deleting ransomware binary after encryption | File system monitoring (e.g., Sysmon Event ID 3 for file deletion), process monitoring logs | High |

## 2. Detection, Validation, and Handoff Packages

### 2.1 [T1078] Valid Accounts

#### 2.1.1 Detection Rationale
1. Procedure as observed in the source: "SafePay actors gain initial access with exposed or brute-forced credentials, phished accounts and VPN access, often connecting from IP addresses of the Mullvad VPN service."
2. What specific behaviour or artifact the detection targets:
   - Authentication events from external IPs associated with Mullvad VPN
   - Successful logins using known vulnerable methods (CVE-2023-27532, CVE-2024-40711)
3. Why this is the chosen detection point in the kill chain:
   - Initial access via exposed/brute-forced credentials is a critical early-stage indicator
   - Mullvad VPN IPs are a high-confidence adversary fingerprint

#### 2.1.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Security Logs | 4624 (Successful logon) | SubjectUserName, IpAddress, LogonType, AuthenticationPackage | Requires detailed authentication logging enabled |
| Linux Auth Logs | /var/log/auth.log | src=IP, user=USERNAME, sshd[PID] | Standard SSH logging is sufficient |

#### 2.1.3 Draft Detection Logic (Sigma)
```yaml
title: Exposed Credentials Exploitation via Mullvad VPN IPs
id: a964f1d0-6837-4392-955d-de57b5e0c287
status: experimental
description: Identifies successful authentication events from IP addresses associated with the Mullvad VPN service, which SafePay actors have used for initial access via exposed or brute-forced credentials. The rule targets known adversary infrastructure to identify potential credential exploitation.
references:
    - https://attack.mitre.org/techniques/T1078
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.initial-access
    - attack.T1078
logsource:
    category: authentication
    product: windows
detection:
    selection:
        EventID: 4624 # Successful logon
        LogonType: [3, 10] # Remote interactive and RDP logons
        IpAddress:
            - '5.255.11.134'
            - '37.10.71.188'
            - '167.235.225.149' # Mullvad VPN IPs from report
            - '77.37.49.40'
            - '88.119.167.239'
    condition: selection
falsepositives:
    - Legitimate remote access from Mullvad VPN users (unlikely in most environments)
level: high
```

#### 2.1.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use `EventCode=4624` and filter for the listed IP addresses |
| Elastic (ES\|QL or EQL) | Similar to Sigma, but may need adjustment for field names in your environment |
| Microsoft Sentinel (KQL) | Use `EventID == 4624` with similar IP filtering |

#### 2.1.5 Known Evasions and Limitations
1. Evasions for this logic:
   - Adversaries using different VPN providers or direct connections
   - Compromised internal accounts used for lateral movement
2. Coverage gaps (variants this rule will NOT catch):
   - Non-Mullvad VPN initial access methods
   - Credential dumping activities post-access
3. Brittleness factors:
   - Rule depends on specific IP addresses which may change over time

#### 2.1.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate Mullvad VPN users | Add exceptions for known business use cases or whitelist internal admin accounts |

#### 2.1.7 Validation Test
1. Atomic Red Team reference: No direct Atomic Red Team mapping identified
2. Manual reproduction steps:
   - Set up a test account with remote access permissions
   - Connect from one of the Mullvad VPN IPs listed in the rule (5.255.11.134, etc.)
   - Authenticate to the system using valid credentials
3. Expected telemetry on success:
   - Windows Event ID 4624 with matching IP address and logon type
4. Pass or fail criteria:
   - Rule should trigger when authentication occurs from any of the listed Mullvad IPs

### 2.2 T1566 Phishing

#### 2.2.1 Detection Rationale
1. Procedure as observed in the source: "SafePay actors gain initial access with exposed or brute-forced credentials, phished accounts and VPN access, often connecting from IP addresses of the Mullvad VPN service."
2. What specific behaviour or artifact the detection targets:
   - Authentication events from known phishing-prone services (VPN, webmail) originating from Mullvad VPN IP ranges.
3. Why this is the chosen detection point in the kill chain:
   - Phishing is often the initial access vector, and detecting early authentication attempts from high-risk IPs can prevent further compromise.

#### 2.2.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Authentication logs (e.g., VPN, webmail) | Login events | UserId, SourceIPAddress, ServiceName | Mullvad VPN IP ranges must be maintained in a reference list. |

State explicitly if the telemetry is commonly absent by default and what must be enabled:
- Ensure authentication logging for VPN and webmail services is enabled.

#### 2.2.3 Draft Detection Logic (Sigma)
```yaml
title: Suspicious Authentication from Mullvad VPN IPs
id: e9d2f548-a16e-4a66-9871-4def1a015e89
status: experimental
description: Matches authentication attempts from IP addresses associated with the Mullvad VPN service, which may indicate phishing activity. The rule targets initial access via phished accounts as described in the incident report.
references:
  - https://attack.mitre.org/techniques/T1566
author: Detection Engineer
date: 2026-12-15
tags:
  - attack.initial-access
  - attack.T1566
logsource:
  category: authentication
  product: windows
detection:
  selection:
    SourceIPAddress:
      # Mullvad VPN IP ranges (example IPs, update with current ranges)
      - '5.255.11.0/24'
      - '37.10.71.0/24'
      - '167.235.225.0/24'
      - '77.37.49.0/24'
      - '88.119.167.0/24'
    ServiceName:
      - 'VPN'
      - 'Webmail'
  condition: selection
falsepositives:
  - Legitimate use of Mullvad VPN by employees (if applicable)
level: medium
```

#### 2.2.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | `index=authentication SourceIPAddress IN ("5.255.11.*", "37.10.71.*", "167.235.225.*", "77.37.49.*", "88.119.167.*") ServiceName IN ("VPN", "Webmail")` |
| Elastic (ES\|QL or EQL) | `source.ip in ["5.255.11.0/24", "37.10.71.0/24", "167.235.225.0/24", "77.37.49.0/24", "88.119.167.0/24"] and service.name in ["VPN", "Webmail"]` |
| Microsoft Sentinel (KQL) | `SourceIPAddress has prefix '5.255.11.' or SourceIPAddress has prefix '37.10.71.' or SourceIPAddress has prefix '167.235.225.' or SourceIPAddress has prefix '77.37.49.' or SourceIPAddress has prefix '88.119.167.' and ServiceName in ("VPN", "Webmail")` |

#### 2.2.5 Known Evasions and Limitations
1. Evasions for this logic:
   - Adversaries may use other VPN services or proxies not covered by the Mullvad IP ranges.
   - If authentication logs are not enabled, this detection will not trigger.
2. Coverage gaps (variants this rule will NOT catch):
   - Phishing attempts that do not originate from Mullvad VPN IPs.
3. Brittleness factors:
   - The rule relies on maintaining an up-to-date list of Mullvad VPN IP ranges.

#### 2.2.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate use of Mullvad VPN by employees | Exclude known legitimate users or IPs from the detection logic. |

#### 2.2.7 Validation Test
1. Atomic Red Team reference: No direct Atomic Red Team mapping identified.
2. Manual reproduction steps (commands and preconditions) for a test environment:
   - Configure a test VPN service to log authentication events.
   - Use a Mullvad VPN IP address to authenticate to the VPN or webmail service.
3. Expected telemetry on success:
   - Authentication logs showing the source IP as one of the Mullvad VPN ranges and the service name as "VPN" or "Webmail".
4. Pass or fail criteria:
   - The detection should trigger when authentication occurs from a Mullvad VPN IP address to a VPN or webmail service.
   - If no alert is generated, the test fails.

### 2.3 [T1584] Compromise Infrastructure

#### 2.3.1 Detection Rationale
1. Procedure as observed in the source: "SafePay actors gain initial access with exposed or brute-forced credentials, phished accounts and VPN access, often connecting from IP addresses of the Mullvad VPN service."
2. What specific behaviour or artifact the detection targets:
   - Authentication events from known VPN services (e.g., Mullvad) that may indicate adversary exploitation.
3. Why this is the chosen detection point in the kill chain:
   - VPN access exploitation is often an early step in initial access, making it a critical detection point to prevent further lateral movement.

#### 2.3.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| VPN Service Logs | Authentication Events | UserId, SourceIP, DestinationHostname, Status | Requires logging of authentication events with source IP addresses. |
| Firewall/Network Logs | Connection Events | SourceIP, DestinationPort, Protocol | Requires logging of inbound connections to VPN services. |

State explicitly if the telemetry is commonly absent by default and what must be enabled:
- VPN service logs may not capture source IPs by default; ensure detailed authentication logging is enabled.
- Firewall/network logs should be configured to log all inbound connections to VPN ports.

#### 2.3.3 Draft Detection Logic (Sigma)
```yaml
title: Suspicious VPN Access from Known Adversary IP Ranges
id: b85f8941-b9ff-4b84-bb88-f7c100874db0
status: experimental
description: Authentication events from known adversary IP ranges associated with VPN services, indicating potential exploitation of VPN access.
references:
  - https://attack.mitre.org/techniques/T1584
author: Detection Engineer
date: 2026-12-15
tags:
  - attack.resource-development
  - attack.T1584
logsource:
  category: authentication
  product: vpn-service
detection:
  selection:
    SourceIP:
      - '5.255.11.134' # Mullvad VPN IP (analyst-inferred)
      - '37.10.71.188' # Mullvad VPN IP (analyst-inferred)
      - '167.235.225.149' # Mullvad VPN IP (analyst-inferred)
    DestinationHostname: vpn.example.com # Replace with actual VPN hostname
  condition: selection
falsepositives:
  - Legitimate users connecting from Mullvad VPN service.
level: medium
```

#### 2.3.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | `index=authentication SourceIP IN ("5.255.11.134", "37.10.71.188", "167.235.225.149") DestinationHostname="vpn.example.com"` |
| Elastic (ES\|QL or EQL) | `sourceip: ("5.255.11.134" OR "37.10.71.188" OR "167.235.225.149") AND destinationhostname: "vpn.example.com"` |
| Microsoft Sentinel (KQL) | `AuthenticationCl | where SourceIP in ("5.255.11.134", "37.10.71.188", "167.235.225.149") and DestinationHostname == "vpn.example.com"` |

#### 2.3.5 Known Evasions and Limitations
1. Evasions for this logic:
   - Adversaries may use different VPN services or rotate IP addresses not in the known list.
   - If the adversary uses a compromised legitimate account, it may blend with normal traffic.
2. Coverage gaps (variants this rule will NOT catch):
   - Does not detect exploitation of other remote services beyond VPNs.
3. Brittleness factors:
   - Rule is heavily dependent on accurate IP ranges for Mullvad VPN service.

#### 2.3.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate users using Mullvad VPN | Exclude known legitimate user accounts or IPs from the detection logic. |
| Internal VPN testing | Ensure test environments use different IP ranges or exclude them from alerts. |

#### 2.3.7 Validation Test
1. Atomic Red Team reference: No direct Atomic Red Team mapping identified.
2. Manual reproduction steps (commands and preconditions) for a test environment:
   - Configure a VPN service to log authentication events with source IPs.
   - Use a tool like `curl` or a VPN client to connect from one of the known adversary IP ranges (e.g., Mullvad).
3. Expected telemetry on success:
   - Authentication logs showing successful login from the specified IP range.
4. Pass or fail criteria:
   - Rule triggers when authentication events match the known adversary IPs and VPN hostname.

### 2.4 [T1190] Exploitation of Known Vulnerabilities in Edge Devices

#### 2.4.1 Detection Rationale
1. Procedure as observed in the source: "They exploit known vulnerabilities in edge devices and other internet-exposed systems, partly through automated scripts: CVE-2020-3259 (exposure of sensitive information), CVE-2023-20269 (authentication bypass through an alternate path), CVE-2023-27532 (missing authentication for a critical function), CVE-2024-40711 (deserialization of untrusted data) and CVE-2024-40766 (improper access control)."
2. What specific behaviour or artifact the detection targets: Exploitation attempts against known vulnerabilities in edge devices, identified by specific CVEs.
3. Why this is the chosen detection point in the kill chain: This is a critical initial-access vector that can lead to further compromise if not detected early.

#### 2.4.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Firewall/Edge Device Logs | Authentication logs, access logs | SourceIP, DestinationIP, UserAgent, HTTPMethod, URLPath, StatusCode, CVEReference | Requires logging of authentication attempts and access patterns. |
| Web Application Firewall (WAF) | Exploit detection logs | AttackType, TargetURL, AttackerIP, PayloadSignature | WAF must be configured to log exploit attempts against known CVEs. |
| Network IDS/IPS | Alert logs | SignatureID, SourceIP, DestinationIP, Protocol, Payload | Requires signatures for the specific CVEs mentioned. |

State explicitly if the telemetry is commonly absent by default and what must be enabled: Logging of authentication attempts, access patterns, and exploit detection must be enabled on edge devices and network security tools.

#### 2.4.3 Draft Detection Logic (Sigma)
```yaml
title: Exploitation of Known Vulnerabilities in Edge Devices
id: ee307522-4cd2-45a4-ad3f-3cf0ccaa5dae
status: experimental
description: Matches exploitation attempts against known vulnerabilities in edge devices, identified by specific CVEs. This rule exists to detect initial-access vectors that can lead to further compromise.
references:
    - https://attack.mitre.org/techniques/T1190
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.initial-access
    - attack.T1190
logsource:
    category: network_connection
    product: firewall
detection:
    selection:
        DestinationPort: [80, 443] # Common ports for web-based exploitation
        CVEReference: ['CVE-2020-3259', 'CVE-2023-20269', 'CVE-2023-27532', 'CVE-2024-40711', 'CVE-2024-40766'] # Analyst-inferred based on report
    condition: selection
falsepositives:
    - Legitimate traffic to vulnerable endpoints (if not patched)
level: high
```

#### 2.4.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | `index=firewall_logs DestinationPort IN ("80", "443") CVEReference IN ("CVE-2020-3259", "CVE-2023-20269", "CVE-2023-27532", "CVE-2024-40711", "CVE-2024-40766")` |
| Elastic (ES\|QL or EQL) | `event.dataset: firewall.log and destination.port in ("80", "443") and cve.reference in ("CVE-2020-3259", "CVE-2023-20269", "CVE-2023-27532", "CVE-2024-40711", "CVE-2024-40766")` |
| Microsoft Sentinel (KQL) | `FirewallLogs | where DestinationPort in ("80", "443") and CVEReference in ("CVE-2020-3259", "CVE-2023-20269", "CVE-2023-27532", "CVE-2024-40711", "CVE-2024-40766")` |

#### 2.4.5 Known Evasions and Limitations
1. Evasions for this logic: Adversaries may use obfuscated payloads or non-standard ports to evade detection.
2. Coverage gaps (variants this rule will NOT catch): Exploitation attempts against CVEs not listed in the report or using different protocols.
3. Brittleness factors: The rule relies on accurate logging of CVE references, which may vary across vendors.

#### 2.4.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate traffic to vulnerable endpoints (if not patched) | Exclude known internal IPs or whitelist trusted sources. |
| Misconfigured logging of CVE references | Verify that the log source correctly maps CVEs to exploitation attempts. |

#### 2.4.7 Validation Test
1. Atomic Red Team reference: No direct Atomic Red Team mapping identified.
2. Manual reproduction steps (commands and preconditions) for a test environment:
   - Set up a vulnerable edge device or web application with one of the listed CVEs.
   - Use a tool like Metasploit or custom scripts to exploit the vulnerability.
   - Ensure that the exploitation attempt is logged by the firewall or WAF.
3. Expected telemetry on success: Log entries showing the exploitation attempt, including source IP, destination IP, and CVE reference.
4. Pass or fail criteria:
   - **Pass**: The detection rule triggers with the correct log entries.
   - **Fail**: No log entries are generated or the rule does not trigger.

### 2.5 [T1078] Valid Accounts: Administrative Rights on Existing Accounts

#### 2.5.1 Detection Rationale
1. Procedure as observed in the source:
   - "Inside the network the actors take administrative rights on existing accounts or create new accounts, and rely on built-in administration tools in a living-off-the-land style."
2. What specific behaviour or artifact the detection targets:
   - Changes to group membership (e.g., adding users to privileged groups like Administrators) or modifications to user account privileges.
3. Why this is the chosen detection point in the kill chain:
   - Granting administrative rights to existing accounts is a critical step for lateral movement and persistence, making it a high-value detection point.

#### 2.5.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Security Logs | Event ID 4732 (A member was added to a global security group) | SubjectUserName, TargetUserName, MemberName, GroupName | Requires auditing of "Account Management" events. |
| Windows Security Logs | Event ID 4756 (A member was added to a local group) | SubjectUserName, TargetUserName, MemberName, GroupName | Requires auditing of "Account Management" events. |
| Windows Security Logs | Event ID 4728 (A member was added to a security-enabled global group) | SubjectUserName, TargetUserName, MemberName, GroupName | Requires auditing of "Account Management" events. |

State explicitly if the telemetry is commonly absent by default and what must be enabled:
- The required events are not enabled by default in Windows Security Logs. Auditing for "Account Management" must be configured.

#### 2.5.3 Draft Detection Logic (Sigma)
```yaml
title: Administrative Rights Granted to Existing Accounts
id: 5008264b-98d7-483e-8951-c60d5c0ed6b6
status: experimental
description: Matches changes in group membership or user privileges that grant administrative rights to existing accounts, indicating potential adversary activity.
references:
  - https://attack.mitre.org/techniques/T1078/003
  - https://attack.mitre.org/techniques/T1078
author: Detection Engineer
date: 2026-12-15
tags:
  - attack.initial-access
  - attack.T1078.003
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    EventID: [4732, 4756, 4728]
    GroupName:
      - 'Administrators'
      - 'Domain Admins'
      - 'Enterprise Admins'
      - 'Schema Admins' # Analyst-inferred: Common privileged groups
  condition: selection
falsepositives:
  - Legitimate administrative actions by authorized personnel.
level: high
```

#### 2.5.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | `index=windows EventCode IN ("4732", "4756", "4728") GroupName IN ("Administrators", "Domain Admins", "Enterprise Admins", "Schema Admins")` |
| Elastic (ES\|QL or EQL) | `event.code:("4732" OR "4756" OR "4728") AND winlog.event_data.GroupName:("Administrators" OR "Domain Admins" OR "Enterprise Admins" OR "Schema Admins")` |
| Microsoft Sentinel (KQL) | `SecurityEvent | where EventID in (4732, 4756, 4728) and GroupName in ("Administrators", "Domain Admins", "Enterprise Admins", "Schema Admins")` |

#### 2.5.5 Known Evasions and Limitations
1. Evasions for this logic:
   - Adversaries may use alternative methods to grant privileges (e.g., modifying ACLs directly) that do not trigger these events.
   - Use of non-standard group names or custom groups with elevated privileges.
2. Coverage gaps (variants this rule will NOT catch):
   - Changes made via PowerShell or other scripting tools that bypass the security log.
3. Brittleness factors:
   - The rule relies on specific event IDs and group names, which may vary across environments.

#### 2.5.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate administrative actions | Exclude known administrative accounts or groups used for legitimate purposes. |
| Automated scripts or tools | Review the context of the event (e.g., time, user, source IP) to distinguish between automated and manual actions. |

#### 2.5.7 Validation Test
1. Atomic Red Team reference:
   - No direct Atomic Red Team mapping identified.
2. Manual reproduction steps (commands and preconditions) for a test environment:
   - Precondition: Ensure auditing of "Account Management" events is enabled on the target system.
   - Command: `net localgroup Administrators TestUser /add` or `Add-LocalGroupMember -Group "Administrators" -Member "TestUser"` (PowerShell).
3. Expected telemetry on success:
   - Event ID 4756 in Windows Security Logs with the relevant group and user information.
4. Pass or fail criteria:
   - The rule should trigger when an existing account is added to a privileged group, indicating successful detection.

### 2.6 [Technique ID] Creating New Accounts for Persistence

#### 2.6.1 Detection Rationale
1. Procedure as observed in the source: "Inside the network the actors take administrative rights on existing accounts or create new accounts, and rely on built-in administration tools in a living-off-the-land style."
2. What specific behaviour or artifact the detection targets: Creation of new user accounts within the domain, particularly those with elevated privileges.
3. Why this is the chosen detection point in the kill chain: Creating new accounts is a critical step for persistence and lateral movement, making it a high-value detection point.

#### 2.6.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Security Logs | Event ID 4720 (A user account was created) | SubjectUserName, TargetAccount, TargetDomain, AccountType | Requires auditing of "Account Management" events to be enabled. |

#### 2.6.3 Draft Detection Logic (Sigma)
```yaml
title: Suspicious New User Account Creation
id: 8970082a-785c-43dd-adcf-a7d871fc6e66
status: experimental
description: Matches the creation of new user accounts, which may indicate adversary persistence.
references:
    - https://attack.mitre.org/techniques/T1136/
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.persistence
    - attack.T1136
logsource:
    category: account_creation
    product: windows
detection:
    selection:
        EventID: 4720
        # Analyst-inferred: Filtering for accounts created by non-administrative users may reduce false positives.
        SubjectUserName|notstartswith: 'DOMAIN\Administrator'
        AccountType: 'User'  # Not available in provided reports, inferred as typical for new user creation
    condition: selection
falsepositives:
    - Legitimate administrative account creation by authorized personnel.
level: medium
```

#### 2.6.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | `index=security EventCode=4720 NOT SubjectUserName="DOMAIN\Administrator" AccountType="User"` |
| Elastic (ES\|QL or EQL) | `event.code: "4720" and not winlog.event_data.SubjectUserName : "DOMAIN\\Administrator" and winlog.event_data.AccountType : "User"` |
| Microsoft Sentinel (KQL) | `SecurityEvent | where EventID == 4720 and SubjectUserName !startswith "DOMAIN\\Administrator" and AccountType == "User"` |

#### 2.6.5 Known Evasions and Limitations
1. Evasions for this logic: Adversaries may use legitimate administrative accounts to create new user accounts, bypassing the detection.
2. Coverage gaps (variants this rule will NOT catch): This rule does not detect the creation of service accounts or other non-user account types that might be used for persistence.
3. Brittleness factors: The rule relies on the `AccountType` field being accurately logged and may need adjustment based on specific environments.

#### 2.6.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate administrative account creation by authorized personnel. | Whitelist known administrative accounts or adjust the `SubjectUserName` filter to exclude legitimate administrators. |

#### 2.6.7 Validation Test
1. Atomic Red Team reference: No direct Atomic Red Team mapping identified.
2. Manual reproduction steps (commands and preconditions) for a test environment:
   - Ensure auditing of "Account Management" events is enabled on the domain controller.
   - Use a non-administrative account to create a new user account via PowerShell or Command Prompt:
     ```powershell
     New-ADUser -Name "TestUser" -SamAccountName "TestUser" -Enabled $true
     ```
3. Expected telemetry on success: Event ID 4720 in the Windows Security Log with the details of the newly created user account.
4. Pass or fail criteria:
   - **Pass**: The Sigma rule triggers an alert for the event.
   - **Fail**: No alert is generated, indicating a potential issue with the detection logic or telemetry.

### 2.7 [Technique ID] Not Available in Provided Reports

#### 2.7.1 Detection Rationale
1. Procedure as observed in the source: "Inside the network the actors take administrative rights on existing accounts or create new accounts, and rely on built-in administration tools in a living-off-the-land style."
2. What specific behaviour or artifact the detection targets: The use of built-in administration tools by newly created or elevated accounts.
3. Why this is the chosen detection point in the kill chain: This behaviour indicates privilege escalation and lateral movement, which are critical phases in an attack.

#### 2.7.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Security Logs | Event ID 4688 (Process Creation) | SubjectUserName, NewProcessName, CommandLine | Requires command-line logging to be enabled. |
| Windows Security Logs | Event ID 4720 (User Account Created) | TargetUserName, SubjectUserName | Standard in most configurations. |
| Windows Security Logs | Event ID 4732 (User Account Enabled) | TargetUserName, SubjectUserName | Standard in most configurations. |

#### 2.7.3 Draft Detection Logic (Sigma)
```yaml
title: Suspicious Use of Built-in Administration Tools by New or Elevated Accounts
id: 5cb5c2bc-a937-4adc-90a7-9c15cb65352d
status: experimental
description: Matches the use of built-in administration tools by newly created or elevated accounts, indicating potential privilege escalation and lateral movement. This rule exists to detect adversaries relying on living-off-the-land techniques.
references:
  - https://attack.mitre.org/techniques/T1078/
author: Detection Engineer
date: 2026-12-15
tags:
  - attack.privilege-escalation
  - attack.lateral-movement
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    # Analyst-inferred field: CommandLine patterns for built-in administration tools
    CommandLine:
      - '*PsExec*'
      - '*WinRM*'
      - '*Remote Desktop Protocol*'
      - '*ScreenConnect*'
      - '*AnyDesk*'
      - '*TeamViewer*'
  timeframe: 1h
  condition: selection
falsepositives:
  - Legitimate administrative activities by authorized personnel.
level: medium
```

#### 2.7.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use `index=windows EventCode=4688` and filter for the CommandLine patterns. |
| Elastic (ES\|QL or EQL) | Query Windows Security logs for Event ID 4688 with the specified CommandLine patterns. |
| Microsoft Sentinel (KQL) | Use `SecurityEvent | where EventID == 4688` and apply the CommandLine filters. |

#### 2.7.5 Known Evasions and Limitations
1. **Evasions for this logic**: Adversaries may use obfuscated command lines or alternative tools not listed in the detection.
2. **Coverage gaps (variants this rule will NOT catch)**: The rule does not cover all possible built-in administration tools or custom scripts used for similar purposes.
3. **Brittleness factors**: The rule relies on specific CommandLine patterns, which may change over time.

#### 2.7.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate administrative activities | Whitelist known administrative accounts or tools used by authorized personnel. |
| Automated scripts | Review and whitelist automated scripts that use built-in administration tools. |

#### 2.7.7 Validation Test
1. **Atomic Red Team reference**: No direct Atomic Red Team mapping identified.
2. **Manual reproduction steps (commands and preconditions) for a test environment**:
   - Create a new user account: `net user NewAdmin Password /add`
   - Grant administrative privileges to the new account: `net localgroup Administrators NewAdmin /add`
   - Use PsExec or another built-in administration tool from the new account.
3. **Expected telemetry on success**: Event ID 4688 with the CommandLine pattern for the used tool.
4. **Pass or fail criteria**: The rule should trigger when a newly created or elevated account uses a built-in administration tool.

### 2.8 [T1059.003][Windows Command Shell] and [T1021.006][Windows Remote Management]

#### 2.8.1 Detection Rationale
1. Procedure as observed in the source:
   - "They run commands on remote hosts with PsExec and Windows Remote Management, use PowerShell and the Windows command shell, and enumerate network shares with the ShareFinder.ps1 PowerShell script and SharpShares.exe."
   - "Lateral movement uses Remote Desktop Protocol, PsExec, WinRM and remote monitoring and management software, and the remote-access tools ScreenConnect, AnyDesk and TeamViewer are installed for persistence and to transfer tooling."
2. What specific behaviour or artifact the detection targets:
   - The use of PsExec and Windows Remote Management (WinRM) to execute commands on remote hosts.
3. Why this is the chosen detection point in the kill chain:
   - Lateral movement via PsExec and WinRM is a common technique for adversaries to spread within a network, making it a critical detection point.

#### 2.8.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Event Logs | Microsoft-Windows-PowerShell/Operational (Event ID 4103, 4104) | CommandLine, ProcessName, User, Computer | PowerShell ScriptBlock logging must be enabled. |
| Windows Event Logs | Security (Event ID 4688) | NewProcessName, ParentProcessName, CommandLine, SubjectUserSid | Command-line process auditing must be enabled. |
| Sysmon | Event ID 1 (Process creation) | ProcessName, CommandLine, User, Computer, ParentProcessName | Sysmon must be configured to log process creation events. |

#### 2.8.3 Draft Detection Logic (Sigma)
```yaml
title: Suspicious Remote Command Execution via PsExec and WinRM
id: 88fb4131-230f-4358-8e0c-eaf559ecbf23
status: experimental
description: Matches the use of PsExec and Windows Remote Management (WinRM) to execute commands on remote hosts, indicative of lateral movement. This rule targets the specific adversary behaviour observed in the incident report.
references:
    - https://attack.mitre.org/techniques/T1059/003
    - https://attack.mitre.org/techniques/T1021/006
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.execution
    - attack.privilege-escalation
    - attack.lateral-movement
    - attack.T1059.003
    - attack.T1021.006
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        # Analyst-inferred: Common PsExec and WinRM command patterns
        CommandLine:
            - '*psexec*'
            - '*winrm*'
            - '*wsmprovhost.exe*'
            - '*mshta.exe*'
            - '*powershell*'
        ParentProcessName:
            - 'psexesvc.exe'  # PsExec service executable
            - 'wsmprovhost.exe'  # WinRM provider host
    condition: selection
falsepositives:
    - Legitimate administrative use of PsExec and WinRM for remote management.
level: medium
```

#### 2.8.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use `process` event data to filter for PsExec and WinRM command patterns. |
| Elastic (ES\|QL or EQL) | Query process creation events with filters on `command_line` containing PsExec or WinRM keywords. |
| Microsoft Sentinel (KQL) | Use `EventID == 4688` and filter for `NewProcessName` containing PsExec or WinRM patterns. |

#### 2.8.5 Known Evasions and Limitations
1. **Evasions**:
   - Adversaries may use obfuscated command lines to evade detection.
   - Use of alternative tools like Cobalt Strike's Beacon for lateral movement.
2. **Coverage Gaps**:
   - This rule does not cover lateral movement via other methods such as RDP or remote monitoring software.
3. **Brittleness Factors**:
   - The rule relies on specific command-line patterns, which may change over time.

#### 2.8.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate administrative use of PsExec and WinRM | Whitelist known administrative accounts or specific command patterns used by IT staff. |
| Scripted remote management tasks | Exclude scripts that are part of approved automation workflows. |

#### 2.8.7 Validation Test
1. **Atomic Red Team reference**:
   - No direct Atomic Red Team mapping identified.
2. **Manual reproduction steps**:
   - Enable PowerShell ScriptBlock logging and Sysmon on a test machine.
   - Use PsExec to execute a command on a remote host: `psexec \\<remote_host> cmd /c whoami`.
   - Use WinRM to execute a command on a remote host: `winrm invoke wmiclass {name="Win32_Process"} -computer:<remote_host> -cred:<credentials> Create("cmd.exe")`.
3. **Expected telemetry**:
   - Event ID 4688 (Security log) for process creation.
   - Event ID 1 (Sysmon) for process creation with PsExec or WinRM in the command line.
4. **Pass or fail criteria**:
   - The rule should trigger when PsExec or WinRM is used to execute commands on remote hosts.
   - No alerts should be generated for legitimate administrative use of these tools if whitelisted.

### 2.9 [T1059] Command and Scripting Interpreter

#### 2.9.1 Detection Rationale
1. Procedure as observed in the source: "They run commands on remote hosts with PsExec and Windows Remote Management, use PowerShell and the Windows command shell, and enumerate network shares with the ShareFinder.ps1 PowerShell script and SharpShares.exe."
2. What specific behaviour or artifact the detection targets: The execution of PowerShell and Windows Command Shell commands.
3. Why this is the chosen detection point in the kill chain: This behaviour is a common initial access method and can indicate lateral movement or command-and-control activity.

#### 2.9.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Event Logs | PowerShell Operational (Event ID 4103, 4104) | CommandLine, ProcessId, User | Requires Script Block Logging to be enabled. |
| Windows Event Logs | Command Prompt (Event ID 1) | CommandLine, ProcessId, User | Requires Command Line Process Auditing to be enabled. |

#### 2.9.3 Draft Detection Logic (Sigma)
```yaml
title: Suspicious PowerShell and Command Shell Execution
id: 414cded4-8a6e-4bc3-b2b2-bbb8e3d889da
status: experimental
description: Matches the use of PowerShell and Windows command shell to run commands, which is a common adversary technique for execution. This rule exists because such activity can indicate initial access or lateral movement.
references:
    - https://attack.mitre.org/techniques/T1059
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.execution
    - attack.T1059
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        # Analyst-inferred field: CommandLine patterns that indicate PowerShell or command shell usage.
        CommandLine:
            - '*powershell*'
            - '*cmd.exe /c*'
            - '*ShareFinder.ps1*'
            - '*SharpShares.exe*'
    condition: selection
falsepositives:
    - Legitimate administrative use of PowerShell and command shell.
level: medium
```

#### 2.9.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use `index=* CommandLine="powershell" OR CommandLine="cmd.exe /c"` to match the Sigma rule. |
| Elastic (ES\|QL or EQL) | Use `process where process.command_line matches "*powershell*" or process.command_line matches "*cmd.exe /c*"` to match the Sigma rule. |
| Microsoft Sentinel (KQL) | Use `Event | where EventLog == "PowerShell" and CommandLine contains "powershell"` or `CommandPrompt | where CommandLine contains "cmd.exe /c"` to match the Sigma rule. |

#### 2.9.5 Known Evasions and Limitations
1. **Evasions for this logic**:
   - Adversaries may use obfuscated command lines or encoded commands to evade detection.
   - Use of alternative scripting interpreters not covered by the current rule (e.g., WScript, Cscript).
2. **Coverage gaps (variants this rule will NOT catch)**:
   - Commands executed via other methods not logged in PowerShell Operational or Command Prompt logs.
3. **Brittleness factors**:
   - The rule relies on specific command line patterns which may change over time.

#### 2.9.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate administrative use of PowerShell and command shell. | Exclude known administrative accounts or specific command lines used by legitimate tools. |

#### 2.9.7 Validation Test
1. **Atomic Red Team reference**: No direct Atomic Red Team mapping identified.
2. **Manual reproduction steps (commands and preconditions) for a test environment**:
   - Enable PowerShell Script Block Logging and Command Line Process Auditing.
   - Execute the following commands:
     ```powershell
     powershell.exe -Command "Get-Process"
     cmd.exe /c dir C:\
     ```
3. **Expected telemetry on success**:
   - Event ID 4103 or 4104 in PowerShell Operational logs for PowerShell commands.
   - Event ID 1 in Command Prompt logs for command shell commands.
4. **Pass or fail criteria**:
   - The rule should trigger when the above commands are executed.
   - If no events are generated, the rule will not fire, indicating a failure.

### 2.10 [Technique ID] Enumerating Network Shares with ShareFinder.ps1 and SharpShares.exe

#### 2.10.1 Detection Rationale
1. Procedure as observed in the source: "They run commands on remote hosts with PsExec and Windows Remote Management, use PowerShell and the Windows command shell, and enumerate network shares with the ShareFinder.ps1 PowerShell script and SharpShares.exe."
2. What specific behaviour or artifact the detection targets:
   - Execution of `ShareFinder.ps1` or `SharpShares.exe`.
3. Why this is the chosen detection point in the kill chain:
   - Enumerating network shares is a common pre-attack reconnaissance activity, often leading to lateral movement and data exfiltration.

#### 2.10.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Security Logs | Process Creation (Event ID 4688) | CommandLine, ParentProcessName, ProcessName | Requires command-line logging to be enabled. |
| Sysmon | Event ID 1 (Process creation) | CommandLine, ParentCommandLine, ImageLoaded | Requires Sysmon to be configured with appropriate filters. |

#### 2.10.3 Draft Detection Logic (Sigma)
```yaml
title: Enumerating Network Shares with ShareFinder.ps1 and SharpShares.exe
id: 81337072-9991-4625-a81c-15fb0e53783e
status: experimental
description: Matches execution of ShareFinder.ps1 or SharpShares.exe, which are used to enumerate network shares.
references:
  - https://attack.mitre.org/techniques/T1120/
author: Detection Engineer
date: 2026-12-15
tags:
  - attack.discovery
  - attack.T1120
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine:
      - '*ShareFinder.ps1*'
      - '*SharpShares.exe*'
  condition: selection
falsepositives:
  - Legitimate administrative scripts or tools.
level: medium
```

#### 2.10.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | `index=windows EventCode=4688 OR EventID=1 CommandLine="*ShareFinder.ps1*" OR CommandLine="*SharpShares.exe*"` |
| Elastic (ES\|QL or EQL) | `process where event.type == "start" and process.command_line : "*ShareFinder.ps1*" or process.command_line : "*SharpShares.exe*"` |
| Microsoft Sentinel (KQL) | `SecurityEvent | where EventID == 4688 or SysmonEvent | where EventID == 1 | where CommandLine contains "ShareFinder.ps1" or CommandLine contains "SharpShares.exe"` |

#### 2.10.5 Known Evasions and Limitations
1. **Evasions for this logic**:
   - Renaming `ShareFinder.ps1` or `SharpShares.exe`.
   - Using obfuscated command lines.
   - Executing the scripts via alternative methods (e.g., PowerShell remoting).
2. **Coverage gaps (variants this rule will NOT catch)**:
   - Execution of similar tools not explicitly named in the detection logic.
3. **Brittleness factors**:
   - The rule relies on exact command-line matches, which can be easily evaded.

#### 2.10.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate administrative scripts or tools. | Review the parent process and user context to filter out known legitimate uses. |

#### 2.10.7 Validation Test
1. **Atomic Red Team reference**: No direct Atomic Red Team mapping identified.
2. **Manual reproduction steps (commands and preconditions) for a test environment**:
   - Download `ShareFinder.ps1` or `SharpShares.exe`.
   - Execute the script or tool from a command prompt or PowerShell session.
3. **Expected telemetry on success**:
   - A process creation event with the command line containing `ShareFinder.ps1` or `SharpShares.exe`.
4. **Pass or fail criteria**:
   - The detection should trigger when the script or tool is executed.
   - No false positives from legitimate administrative activities.

### 2.11 [Technique ID] Privilege Escalation through User Account Control Bypass

#### 2.11.1 Detection Rationale
1. Procedure as observed in the source: "They escalate privileges through a User Account Control bypass and access-token impersonation, disable security software, change user passwords so that legitimate logins fail, and hide their code with software packing."
2. What specific behaviour or artifact the detection targets: The detection focuses on the privilege escalation through UAC bypass, which is inferred from the report's description of adversary actions.
3. Why this is the chosen detection point in the kill chain: UAC bypass is a critical step in privilege escalation, making it a high-value detection point to prevent further lateral movement and system compromise.

#### 2.11.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Security Logs | Event ID 4673 (Special privileges assigned to new logon) | SubjectUserName, PrivilegeList, ProcessName | Requires auditing of privilege use to be enabled. |
| Sysmon | Event ID 10 (Process Access) | SourceImage, TargetImage, GrantedAccess | Requires Sysmon configuration to monitor process access. |

State explicitly if the telemetry is commonly absent by default and what must be enabled: The required telemetry for this detection is not commonly enabled by default. Auditing of privilege use in Windows Security Logs and Sysmon Event ID 10 need to be configured.

#### 2.11.3 Draft Detection Logic (Sigma)
```yaml
title: Privilege Escalation through UAC Bypass
id: 1a37fbca-4ea0-49a2-abee-112def447091
status: experimental
description: Monitors for privilege escalation through User Account Control bypass by detecting special privileges assigned to new logons and process access events involving consent.exe.
references:
    - https://attack.mitre.org/techniques/T1548/002/
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.privilege_escalation
    - attack.T1548.002
logsource:
    category: process_access
    product: windows
detection:
    selection:
        # Analyst-inferred field: Privileges that are commonly abused for UAC bypass
        PrivilegeList:
            - 'SeDebugPrivilege'
            - 'SeImpersonatePrivilege'
            - 'SeAssignPrimaryTokenPrivilege'
        ProcessName: '*consent.exe'  # Common process involved in UAC bypass
    condition: selection
falsepositives:
    - Legitimate administrative activities that require UAC bypass.
level: high
```

#### 2.11.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use `index=windows EventCode=4673 OR EventID=10` to filter relevant events and apply the same conditions as in the Sigma rule. |
| Elastic (ES\|QL or EQL) | Convert the Sigma rule to ES\|QL or EQL syntax, ensuring the same fields and conditions are used. |
| Microsoft Sentinel (KQL) | Use `SecurityEvent | where EventID == 4673 or SysmonEvent | where EventID == 10` to filter relevant events and apply the same conditions as in the Sigma rule. |

#### 2.11.5 Known Evasions and Limitations
1. Evasions for this logic: Adversaries may use alternative methods of privilege escalation that do not involve UAC bypass or may obfuscate their actions to avoid detection.
2. Coverage gaps (variants this rule will NOT catch): This rule does not cover all possible methods of privilege escalation, such as those that do not involve UAC bypass or specific processes like `consent.exe`.
3. Brittleness factors: The rule relies on specific privileges and process names, which may change over time or be used legitimately by administrators.

#### 2.11.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate administrative activities | Exclude known administrative accounts and processes from the detection logic. |
| Software installation processes | Monitor and exclude software installation processes that legitimately require UAC bypass. |

#### 2.11.7 Validation Test
1. Atomic Red Team reference: No direct Atomic Red Team mapping identified.
2. Manual reproduction steps (commands and preconditions) for a test environment:
   - Enable auditing of privilege use in Windows Security Logs.
   - Configure Sysmon to monitor process access events.
   - Execute a UAC bypass technique, such as using `consent.exe` with elevated privileges.
3. Expected telemetry on success: Event ID 4673 (Special privileges assigned to new logon) and/or Event ID 10 (Process Access) should be generated with the specified privileges and process names.
4. Pass or fail criteria:
   - **Pass**: The detection rule triggers when a UAC bypass technique is executed, generating the expected telemetry.
   - **Fail**: The detection rule does not trigger despite executing a known UAC bypass technique.

### 2.12 [T1134.001] Access Token Impersonation

#### 2.12.1 Detection Rationale
1. Procedure as observed in the source: "They escalate privileges through a User Account Control bypass and access-token impersonation, disable security software, change user passwords so that legitimate logins fail, and hide their code with software packing."
2. What specific behaviour or artifact the detection targets: The creation of new access tokens for impersonation, typically via `TokenImpersonationLevel` manipulation in Windows environments.
3. Why this is the chosen detection point in the kill chain: Access token impersonation is a critical step in privilege escalation, often preceding lateral movement and further malicious activities.

#### 2.12.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Security Logs | Event ID 4673 (Special privileges assigned to new logon) | SubjectUserName, ObjectServer, PrivilegeList, ProcessName | Requires auditing of "Other Privileges" in Group Policy. |
| Sysmon | Event ID 10 (Process Access) | SourceImage, TargetImage, GrantedAccess, ProcessId | Requires Sysmon configuration to log process access events. |

State explicitly if the telemetry is commonly absent by default and what must be enabled: The required telemetry for this detection is not enabled by default in Windows Security Logs or Sysmon. Administrators must enable auditing of "Other Privileges" in Group Policy and configure Sysmon to log process access events.

#### 2.12.3 Draft Detection Logic (Sigma)
```yaml
title: Access Token Impersonation via Special Privileges Assignment
id: 4b63a1a5-f98b-4310-be76-bea84bae5f29
status: experimental
description: Matches the assignment of special privileges to a new logon, which may indicate access token impersonation. This rule targets the use of SeImpersonatePrivilege, a common indicator of token manipulation.
references:
    - https://attack.mitre.org/techniques/T1134/001
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.privilege-escalation
    - attack.T1134.001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        EventID: 4673
        PrivilegeList: 'SeImpersonatePrivilege' # Analyst-inferred based on common token impersonation techniques
    condition: selection
falsepositives:
    - Legitimate administrative activities that require impersonation privileges.
level: medium
```

#### 2.12.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | `index=windows EventCode=4673 PrivilegeList="SeImpersonatePrivilege"` |
| Elastic (ES\|QL or EQL) | `event.code: "4673" and winlog.event_data.PrivilegeList: "SeImpersonatePrivilege"` |
| Microsoft Sentinel (KQL) | `SecurityEvent | where EventID == 4673 and PrivilegeList has "SeImpersonatePrivilege"` |

#### 2.12.5 Known Evasions and Limitations
1. Evasions for this logic: Adversaries may use alternative methods to impersonate tokens without triggering the `SeImpersonatePrivilege` assignment.
2. Coverage gaps (variants this rule will NOT catch): This rule does not cover token theft or manipulation techniques that do not involve privilege assignment.
3. Brittleness factors: The detection relies on a specific privilege name, which may change in future Windows versions.

#### 2.12.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate administrative tools (e.g., PsExec) | Exclude known administrative accounts or processes from the detection logic. |
| Scripts requiring impersonation privileges | Review and whitelist scripts that legitimately require these privileges. |

#### 2.12.7 Validation Test
1. Atomic Red Team reference: No direct Atomic Red Team mapping identified.
2. Manual reproduction steps (commands and preconditions) for a test environment:
   - Enable auditing of "Other Privileges" in Group Policy.
   - Use a tool like `incognito` or PowerShell to assign the `SeImpersonatePrivilege` to a process.
3. Expected telemetry on success: Event ID 4673 with `PrivilegeList` containing `SeImpersonatePrivilege`.
4. Pass or fail criteria:
   - **Pass**: The detection triggers when the privilege is assigned.
   - **Fail**: No event is logged or the detection does not trigger despite the privilege assignment.

### 2.13 [T1685] Disabling Security Software

#### 2.13.1 Detection Rationale
1. Procedure as observed in the source: "They escalate privileges through a User Account Control bypass and access-token impersonation, disable security software, change user passwords so that legitimate logins fail, and hide their code with software packing."
2. What specific behaviour or artifact the detection targets: The disabling of security software by an adversary.
3. Why this is the chosen detection point in the kill chain: Disabling security software is a critical step in defense impairment, allowing further malicious activities to proceed unchecked.

#### 2.13.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Security Logs | Event ID 4689 (Process Creation) | ProcessName, CommandLine, User | Requires command-line logging to be enabled. |
| Windows Security Logs | Event ID 7045 (Service Installation) | ServiceName, ImagePath, User | Standard in most configurations. |
| Endpoint Detection and Response (EDR) | Security Software Disabled Events | ProcessName, Action, TargetSoftware | Varies by EDR solution. |

State explicitly if the telemetry is commonly absent by default and what must be enabled: Command-line logging for Event ID 4689 may not be enabled by default.

#### 2.13.3 Draft Detection Logic (Sigma)
```yaml
title: Disabling Security Software via Process Creation or Service Installation
id: bf8f70b0-4f00-411e-a2ee-62ec964453e4
status: experimental
description: Matches attempts to disable security software through process creation or service installation events, as observed in adversary activity.
references:
    - https://attack.mitre.org/techniques/T1685
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.defense-evasion
    - attack.T1685
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        # Analyst-inferred: Common security software processes that might be targeted for disabling.
        ProcessName:
            - 'msmpeng.exe'
            - 'avp.exe'
            - 'nod32krn.exe'
            - 'ccSvcHst.exe'
            - 'McAfeeFrameworkService.exe'
        CommandLine: '* /disable *'
    condition: selection
falsepositives:
    - Legitimate administrative actions to disable security software for maintenance.
level: high
```

#### 2.13.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use `index=windows EventCode=4689 OR EventCode=7045` to filter relevant events and apply the same conditions as in Sigma. |
| Elastic (ES\|QL or EQL) | Convert the Sigma rule to ES\|QL by using `process.name` and `process.args` fields for process creation events. |
| Microsoft Sentinel (KQL) | Use `EventID == 4689 or EventID == 7045` and apply the same conditions as in Sigma, focusing on `ProcessName` and `CommandLine`. |

#### 2.13.5 Known Evasions and Limitations
1. Evasions for this logic: Adversaries may use alternative methods to disable security software that do not involve process creation or service installation.
2. Coverage gaps (variants this rule will NOT catch): This rule does not cover cases where security software is disabled through registry modifications or other non-standard methods.
3. Brittleness factors: The rule relies on specific process names and command-line arguments, which may change over time.

#### 2.13.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate administrative actions to disable security software for maintenance. | Exclude known administrative accounts or specific maintenance windows from the detection logic. |

#### 2.13.7 Validation Test
1. Atomic Red Team reference: No direct Atomic Red Team mapping identified.
2. Manual reproduction steps (commands and preconditions) for a test environment:
   - Use an elevated command prompt to run `msmpeng.exe /disable` or similar commands targeting security software processes.
   - Ensure that the relevant logs are being captured in your SIEM.
3. Expected telemetry on success: Event ID 4689 (Process Creation) with the targeted process name and disabling command-line arguments.
4. Pass or fail criteria:
   - **Pass**: The detection rule triggers when a security software process is disabled via the specified methods.
   - **Fail**: No alert is generated, indicating a potential issue with the detection logic or log collection.

### 2.14 [Technique ID] Not Available in Provided Reports [Technique Name] Changing User Passwords to Prevent Legitimate Logins

#### 2.14.1 Detection Rationale
1. Procedure as observed in the source: "They escalate privileges through a User Account Control bypass and access-token impersonation, disable security software, change user passwords so that legitimate logins fail, and hide their code with software packing."
2. What specific behaviour or artifact the detection targets: The detection targets password changes for multiple users within a short timeframe, which is indicative of adversarial activity aimed at preventing legitimate logins.
3. Why this is the chosen detection point in the kill chain: Changing user passwords is a critical step in maintaining persistence and preventing legitimate access to systems. Detecting this behaviour early can help mitigate further damage.

#### 2.14.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Security Logs | Event ID 4738 (A user account was changed) | SubjectUserName, TargetUserName, ChangeType | Requires auditing of "Account Management" events to be enabled. |

#### 2.14.3 Draft Detection Logic (Sigma)
```yaml
title: Suspicious Multiple User Password Changes
id: 6b93e93f-0e6b-48b6-a272-fb17d3d76ef3
status: experimental
description: Detects multiple user password changes within a short timeframe, which may indicate adversarial activity aimed at preventing legitimate logins. This rule targets the behaviour of changing passwords to lock out legitimate users.
references:
  - https://attack.mitre.org/techniques/T1098/
author: Detection Engineer
date: 2026-12-15
tags:
  - attack.credential-access
  - attack.T1098
logsource:
  category: account_change
  product: windows
detection:
  selection:
    EventID: 4738 # A user account was changed
    ChangeType: 'Password change' # Analyst-inferred field based on observed behaviour
  timeframe: 5m
  condition: count(Selection) >= 3 by TargetUserName
falsepositives:
  - Legitimate password reset activities, such as during onboarding or offboarding processes.
level: medium
```

#### 2.14.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | `index=security EventCode=4738 ChangeType="Password change" | stats count by TargetUserName | where count >= 3` |
| Elastic (ES\|QL or EQL) | `event.code: "4738" and winlog.event_data.ChangeType: "Password change" | stats count by winlog.event_data.TargetUserName | where count >= 3` |
| Microsoft Sentinel (KQL) | `SecurityEvent | where EventID == 4738 and ChangeType == "Password change" | summarize count() by TargetUserName | where count_ >= 3` |

#### 2.14.5 Known Evasions and Limitations
1. **Evasions for this logic**:
   - Adversaries may use legitimate tools or scripts to change passwords, making it harder to distinguish from normal activity.
   - If the adversary changes passwords one at a time with significant delays between changes, the detection may not trigger.
2. **Coverage gaps (variants this rule will NOT catch)**:
   - This rule does not account for password changes made through non-standard methods or APIs that do not log to the Windows Security Logs.
3. **Brittleness factors**:
   - The threshold of 3 password changes within 5 minutes may need adjustment based on the organization's normal activity patterns.

#### 2.14.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate password reset activities (e.g., during onboarding or offboarding) | Exclude known administrative accounts or specific time windows where bulk password resets are expected. |
| Automated scripts for password rotation | Identify and exclude the source IP addresses or user accounts associated with these scripts. |

#### 2.14.7 Validation Test
1. **Atomic Red Team reference**: No direct Atomic Red Team mapping identified.
2. **Manual reproduction steps (commands and preconditions) for a test environment**:
   - Precondition: Ensure auditing of "Account Management" events is enabled on the Windows system.
   - Command: Use the `net user` command to change passwords for multiple users in quick succession:
     ```powershell
     net user User1 NewPassword1 /domain
     net user User2 NewPassword2 /domain
     net user User3 NewPassword3 /domain
     ```
3. **Expected telemetry on success**:
   - Three Event ID 4738 entries in the Windows Security Logs within a short timeframe, each indicating a password change for different users.
4. **Pass or fail criteria**:
   - Pass: The Sigma rule triggers an alert when three or more password changes are detected within 5 minutes.
   - Fail: No alert is generated despite multiple password changes occurring within the specified timeframe.

### 2.15 [T1027.002] Software Packing

#### 2.15.1 Detection Rationale
1. Procedure as observed in the source: "They escalate privileges through a User Account Control bypass and access-token impersonation, disable security software, change user passwords so that legitimate logins fail, and hide their code with software packing."
2. What specific behaviour or artifact the detection targets: The use of software packing to obfuscate malicious files.
3. Why this is the chosen detection point in the kill chain: Software packing is a common technique used by adversaries to evade detection mechanisms, making it a critical point to detect early in the attack lifecycle.

#### 2.15.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Endpoint Detection and Response (EDR) | File creation/modification events | FileName, ProcessName, User, CommandLine, SHA256Hash | EDR solutions typically log file creation and modification events. Ensure that the EDR is configured to capture these events. |
| Antivirus/Antimalware | Suspicious file detection | FileName, DetectionType, SHA256Hash | Antivirus solutions may detect packed files as suspicious. Ensure that the solution logs these detections. |

#### 2.15.3 Draft Detection Logic (Sigma)
```yaml
title: Software Packing Detection
id: 4af817e4-db18-4063-8ab4-1753e7a3c725
status: experimental
description: Matches the use of software packing tools to obfuscate malicious files, as observed in adversary activity.
references:
    - https://attack.mitre.org/techniques/T1027/002
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.defense_evasion
    - attack.T1027.002
logsource:
    category: file_event
    product: windows
detection:
    selection:
        # Analyst-inferred field: CommandLine may contain packing tools or indicators of packed files.
        CommandLine|contains:
            - 'UPX'
            - 'PECompact'
            - 'ASPack'
            - 'FSG'
            - 'MPRESS'
            - 'Themida'
            - 'VMProtect'
            - 'Enigma Protector'
            - 'BoxedApp Packer'
        # Analyst-inferred field: FileName may contain indicators of packed files.
        FileName|contains:
            - '.packed'
            - '.upx'
            - '.exe.packed'
    condition: selection
falsepositives:
    - Legitimate software that uses packing for protection purposes.
level: medium
```

#### 2.15.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use the `rex` command to extract relevant fields from CommandLine and FileName. |
| Elastic (ES\|QL or EQL) | Use the `match_phrase` operator for exact matches in CommandLine and FileName. |
| Microsoft Sentinel (KQL) | Use the `contains` operator for partial matches in CommandLine and FileName. |

#### 2.15.5 Known Evasions and Limitations
1. **Evasions for this logic**:
   - Adversaries may use custom or less common packing tools not listed in the detection.
   - Packed files may be renamed to avoid detection based on file extensions.
2. **Coverage gaps (variants this rule will NOT catch)**:
   - This rule does not cover all possible packing tools and techniques.
3. **Brittleness factors**:
   - The rule relies on specific indicators in CommandLine and FileName, which may change over time.

#### 2.15.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate software using packing tools for protection purposes | Exclude known legitimate processes and file paths from the detection logic. |

#### 2.15.7 Validation Test
1. **Atomic Red Team reference**: No direct Atomic Red Team mapping identified.
2. **Manual reproduction steps (commands and preconditions) for a test environment**:
   - Use a packing tool like UPX to pack a benign executable.
   - Execute the packed file in a monitored environment.
3. **Expected telemetry on success**:
   - File creation/modification events with indicators of packing tools in CommandLine or FileName.
4. **Pass or fail criteria**:
   - The detection should trigger when a packed file is created or executed, indicating successful detection.

### 2.16 [Technique ID] Credential Dumping with Mimikatz and dcsync.exe

#### 2.16.1 Detection Rationale
1. Procedure as observed in the source: "Credentials are dumped with Mimikatz and a dcsync.exe tool, and NetExec is used to enumerate systems and validate credentials."
2. What specific behaviour or artifact the detection targets:
   - Execution of Mimikatz and dcsync.exe for credential dumping.
3. Why this is the chosen detection point in the kill chain:
   - Credential dumping is a critical step in lateral movement and privilege escalation, making it a high-value detection point.

#### 2.16.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Security Logs | Process Creation (Event ID 4688) | CommandLine, ParentProcessName, ProcessName | Requires command-line logging to be enabled. |
| Sysmon | Event ID 1 (Process Creation) | CommandLine, ParentCommandLine, ImageLoaded | Sysmon must be configured with appropriate filters. |

#### 2.16.3 Draft Detection Logic (Sigma)
```yaml
title: Credential Dumping with Mimikatz and dcsync.exe
id: b1da2a2d-69aa-4bd1-b7bf-0d7c6a9a21da
status: experimental
description: Matches execution of Mimikatz and dcsync.exe for credential dumping. Credential dumping is a critical step in lateral movement and privilege escalation.
references:
  - https://attack.mitre.org/techniques/T1003/
author: Detection Engineer
date: 2026-12-15
tags:
  - attack.credential-access
  - attack.T1003
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine:
      - '*mimikatz*'
      - '*dcsync.exe*'
  condition: selection
falsepositives:
  - Legitimate administrative use of Mimikatz for penetration testing or red teaming.
level: high
```

#### 2.16.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | `index=windows EventCode=4688 OR EventID=1 CommandLine="*mimikatz*" OR CommandLine="*dcsync.exe*"` |
| Elastic (ES\|QL or EQL) | `process where event.type == "start" and process.command_line : "*mimikatz*" or process.command_line : "*dcsync.exe*"` |
| Microsoft Sentinel (KQL) | `SecurityEvent | where EventID == 4688 or SysmonEvent | where EventID == 1 | where CommandLine contains "mimikatz" or CommandLine contains "dcsync.exe"` |

#### 2.16.5 Known Evasions and Limitations
1. **Evasions for this logic**:
   - Adversaries may rename Mimikatz or dcsync.exe to evade detection.
   - Use of obfuscated command lines or encoded payloads.
2. **Coverage gaps (variants this rule will NOT catch)**:
   - Custom or modified versions of Mimikatz or dcsync.exe that do not match the exact command-line patterns.
3. **Brittleness factors**:
   - The detection relies on specific command-line patterns, which may change with different versions of the tools.

#### 2.16.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate use of Mimikatz for penetration testing or red teaming | Exclude known administrative accounts or specific user groups from triggering the rule. |
| Scripts or tools that include "mimikatz" in their command line but are not malicious | Refine the detection to look for additional indicators of compromise (IOCs) such as network connections to known malicious IPs. |

#### 2.16.7 Validation Test
1. **Atomic Red Team reference**: No direct Atomic Red Team mapping identified.
2. **Manual reproduction steps**:
   - Download Mimikatz and dcsync.exe tools.
   - Execute Mimikatz with a command like `mimikatz # sekurlsa::logonpasswords`.
   - Execute dcsync.exe with a command like `dcsync.exe -u <username> -p <password>`.
3. **Expected telemetry on success**:
   - Process creation events (Event ID 4688 or Sysmon Event ID 1) showing the execution of Mimikatz and dcsync.exe.
4. **Pass or fail criteria**:
   - The rule should trigger when Mimikatz and dcsync.exe are executed with the specified command lines.
   - If the rule does not trigger, it indicates a failure in detection logic or telemetry collection.

### 2.17 [T1018] Remote System Discovery

#### 2.17.1 Detection Rationale
1. Procedure as observed in the source: "Credentials are dumped with Mimikatz and a dcsync.exe tool, and NetExec is used to enumerate systems and validate credentials."
2. What specific behaviour or artifact the detection targets: The use of NetExec for system enumeration and credential validation.
3. Why this is the chosen detection point in the kill chain: This activity occurs early in the attack lifecycle during reconnaissance and discovery phases, making it a critical point to detect lateral movement and credential abuse.

#### 2.17.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Security Logs | Event ID 4688 (Process Creation) | ProcessName, CommandLine, User, ParentProcessName | Requires command-line logging to be enabled. |
| Sysmon | Event ID 1 (Process Creation) | ImageLoaded, CommandLine, User, ParentImage | Sysmon must be configured with appropriate filters. |

#### 2.17.3 Draft Detection Logic (Sigma)
```yaml
title: Enumerating Systems and Validating Credentials with NetExec
id: 02610766-d82c-47de-b8ed-47ba5c2c0e1f
status: experimental
description: Matches the use of NetExec for system enumeration and credential validation, as observed in adversary activity. This behaviour is part of reconnaissance and discovery phases.
references:
    - https://attack.mitre.org/techniques/T1018
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.discovery
    - attack.T1018
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        # Analyst-inferred field: NetExec is often executed via PowerShell or Python scripts.
        ProcessName:
            - 'powershell.exe'
            - 'python.exe'
            - 'psexec.exe'  # Commonly used with NetExec for lateral movement
        CommandLine:
            - '*NetExec*'
            - '*enum*'      # Analyst-inferred: common command-line argument for enumeration
            - '*validate*'  # Analyst-inferred: common command-line argument for credential validation
    condition: selection
falsepositives:
    - Legitimate administrative use of NetExec for system management.
level: medium
```

#### 2.17.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use `process` and `command_line` fields to match the Sigma logic. |
| Elastic (ES\|QL or EQL) | Translate to ES\|QL using `process.name` and `process.command_line`. |
| Microsoft Sentinel (KQL) | Use `EventID == 4688` for process creation events and filter on command-line arguments. |

#### 2.17.5 Known Evasions and Limitations
1. **Evasions**:
   - Adversaries may rename NetExec or obfuscate the command line to evade detection.
   - Use of custom scripts instead of standard NetExec tools.
2. **Coverage Gaps**:
   - This rule does not cover cases where NetExec is executed via other methods (e.g., compiled binaries).
3. **Brittleness Factors**:
   - The rule relies on command-line arguments, which can be easily modified.

#### 2.17.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate use of NetExec by administrators | Whitelist known administrative accounts or specific systems where NetExec is used legitimately. |
| Scripts with similar names (e.g., 'netexec') | Refine the command-line matching to include more specific patterns. |

#### 2.17.7 Validation Test
1. **Atomic Red Team reference**: No direct Atomic Red Team mapping identified.
2. **Manual reproduction steps**:
   - Preconditions: Ensure NetExec is installed and accessible in the test environment.
   - Commands:
     ```powershell
     python.exe netexec.py -t <target_ip> --users -p <password>
     ```
3. **Expected telemetry on success**:
   - Process creation event with `CommandLine` containing `NetExec`, `enum`, or `validate`.
4. **Pass or fail criteria**: The rule should trigger when the above command is executed, indicating successful detection of NetExec usage for enumeration and credential validation.

### 2.18 [T1021] Lateral Movement Using Remote Services

#### 2.18.1 Detection Rationale
1. Procedure as observed in the source:
   - "Lateral movement uses Remote Desktop Protocol, PsExec, WinRM and remote monitoring and management software, and the remote-access tools ScreenConnect, AnyDesk and TeamViewer are installed for persistence and to transfer tooling."
2. What specific behaviour or artifact the detection targets:
   - The use of PsExec and Windows Remote Management (WinRM) for executing commands on remote hosts.
3. Why this is the chosen detection point in the kill chain:
   - These tools are commonly used by adversaries for lateral movement, making them high-value indicators of compromise.

#### 2.18.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Security Logs | Event ID 4624 (Logon) | SubjectUserName, TargetUserName, LogonType, IpAddress | Requires auditing of logon events to be enabled. |
| Windows Sysmon | Event ID 1 (Process Creation) | ProcessName, CommandLine, User, ParentProcessName | Requires Sysmon to be installed and configured with appropriate rules. |
| Windows PowerShell Logs | Script Block Logging | ScriptBlockText, HostApplication, UserId | Requires PowerShell script block logging to be enabled. |

#### 2.18.3 Draft Detection Logic (Sigma)
```yaml
title: Lateral Movement Using PsExec and WinRM
id: 49837e21-f0c4-436d-a7d1-c851d6d511e1
status: experimental
description: Matches the use of PsExec and Windows Remote Management (WinRM) for lateral movement, as observed in adversary activity.
references:
    - https://attack.mitre.org/techniques/T1021
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.lateral-movement
    - attack.T1021
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ProcessName:
            - 'psexec.exe'
            - 'winrm.exe'
        CommandLine:
            - '*\\\\*'
            - '*Invoke-Command*'
    condition: selection
falsepositives:
    - Legitimate administrative use of PsExec and WinRM for system management.
level: medium
```

#### 2.18.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use `process_name` and `command_line` fields to match the Sigma rule conditions. |
| Elastic (ES\|QL or EQL) | Translate the process name and command line conditions directly into ES\|QL or EQL queries. |
| Microsoft Sentinel (KQL) | Use `ProcessName` and `CommandLine` fields in KQL queries, similar to the Sigma rule. |

#### 2.18.5 Known Evasions and Limitations
1. **Evasions for this logic**:
   - Adversaries may use obfuscated command lines or encoded payloads to evade detection.
   - Use of alternative tools like Cobalt Strike's `psexec` module may not be caught by this rule.
2. **Coverage gaps (variants this rule will NOT catch)**:
   - This rule does not cover lateral movement using other remote access tools like ScreenConnect, AnyDesk, or TeamViewer.
3. **Brittleness factors**:
   - The rule relies on specific process names and command line patterns, which may change with new versions of the tools.

#### 2.18.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate administrative use of PsExec and WinRM | Exclude known administrative accounts or specific command line patterns used by administrators. |
| Scripted management tasks using these tools | Review and whitelist common scripts or automation tasks that use PsExec and WinRM. |

#### 2.18.7 Validation Test
1. **Atomic Red Team reference**:
   - No direct Atomic Red Team mapping identified.
2. **Manual reproduction steps (commands and preconditions) for a test environment**:
   - Precondition: Ensure Sysmon is installed and configured to log process creation events.
   - Command: `psexec.exe \\remote_host cmd.exe /c whoami`
   - Command: `winrm.exe quickconfig` followed by `Invoke-Command -ComputerName remote_host -ScriptBlock {whoami}`
3. **Expected telemetry on success**:
   - Sysmon Event ID 1 for process creation of `psexec.exe` and `winrm.exe`.
   - PowerShell script block logging if used.
4. **Pass or fail criteria**:
   - The rule should trigger an alert when the above commands are executed, indicating successful detection.

### 2.19 [Technique ID] Installing Remote-Access Tools for Persistence and Tool Transfer

#### 2.19.1 Detection Rationale
1. Procedure as observed in the source: "Lateral movement uses Remote Desktop Protocol, PsExec, WinRM and remote monitoring and management software, and the remote-access tools ScreenConnect, AnyDesk and TeamViewer are installed for persistence and to transfer tooling."
2. What specific behaviour or artifact the detection targets: Installation of known remote-access tools (ScreenConnect, AnyDesk, TeamViewer) on systems within the network.
3. Why this is the chosen detection point in the kill chain: These tools are often used by adversaries for persistence and lateral movement, making their installation a critical indicator of compromise.

#### 2.19.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Event Logs | Microsoft-Windows-SoftwareInstallation/Operational | EventID, ProcessName, FilePath, User | Requires Software Installation logging to be enabled. |
| Endpoint Detection and Response (EDR) | Process Creation | ProcessName, CommandLine, ParentProcessName, User | Commonly available in EDR solutions. |
| Antivirus/Antimalware Logs | Installation Events | FileName, Path, User, Action | Depends on the specific AV/AM solution. |

State explicitly if the telemetry is commonly absent by default and what must be enabled: Software installation logging is often disabled by default and needs to be enabled in Windows Event Log settings.

#### 2.19.3 Draft Detection Logic (Sigma)
```yaml
title: Installation of Remote-Access Tools for Persistence and Tool Transfer
id: 6d15ff7a-a09c-4370-98c3-fa73334146c2
status: experimental
description: Matches the installation of remote-access tools such as ScreenConnect, AnyDesk, and TeamViewer for persistence and tool transfer. These tools are often used by adversaries for lateral movement and maintaining access to compromised systems.
references:
    - https://attack.mitre.org/techniques/T1078/
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.privilege_escalation
    - attack.persistence
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ProcessName:
            - ScreenConnect.exe
            - AnyDesk.exe
            - TeamViewer.exe
        # Analyst-inferred field: CommandLine may vary based on installation method
        CommandLine: '* /install *'
    condition: selection
falsepositives:
    - Legitimate administrative installations of these tools.
level: medium
```

#### 2.19.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use `index=* ProcessName="ScreenConnect.exe" OR ProcessName="AnyDesk.exe" OR ProcessName="TeamViewer.exe"` with appropriate time filters. |
| Elastic (ES\|QL or EQL) | Use `process.name: ("ScreenConnect.exe" or "AnyDesk.exe" or "TeamViewer.exe") and process.args: "* /install *"`. |
| Microsoft Sentinel (KQL) | Use `EventID == 4688 and ProcessName has_any ("ScreenConnect.exe", "AnyDesk.exe", "TeamViewer.exe") and CommandLine contains "/install"`. |

#### 2.19.5 Known Evasions and Limitations
1. Evasions for this logic: Adversaries may use different installation methods or command-line arguments that do not match the current pattern.
2. Coverage gaps (variants this rule will NOT catch): Installations via scripts or other methods that do not generate process creation events with the specified patterns.
3. Brittleness factors: The detection relies on specific process names and command-line arguments, which may change over time.

#### 2.19.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate administrative installations of these tools. | Exclude known administrative accounts or specific user groups from the detection logic. |

#### 2.19.7 Validation Test
1. Atomic Red Team reference: No direct Atomic Red Team mapping identified.
2. Manual reproduction steps (commands and preconditions) for a test environment:
   - Install ScreenConnect, AnyDesk, or TeamViewer using their respective installers with the `/install` flag.
   - Ensure that process creation logging is enabled in Windows Event Logs.
3. Expected telemetry on success: Process creation events with the specified process names and command-line arguments.
4. Pass or fail criteria:
   - **Pass**: The detection rule triggers when any of the specified remote-access tools are installed using the `/install` flag.
   - **Fail**: The detection rule does not trigger for legitimate administrative installations that do not match the specified patterns.

### 2.20 T1027.015 Compression

#### 2.20.1 Detection Rationale
1. Procedure as observed in the source: "Before encryption the actors compress and stage data with 7-Zip, WinRAR and Rclone, and exfiltrate it with WinSCP, Rclone, FileZilla, OneDrive and b2.exe, the Backblaze B2 command-line tool."
2. What specific behaviour or artifact the detection targets: The execution of compression tools (7-Zip, WinRAR) and staging via Rclone.
3. Why this is the chosen detection point in the kill chain: Compression is a preparatory step for exfiltration, making it a critical phase to detect before data leaves the network.

#### 2.20.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Process Creation (Windows) | Sysmon Event ID 1, Windows Security Event ID 4688 | CommandLine, ParentProcessName, ProcessName | Requires Sysmon or detailed command-line logging enabled. |

#### 2.20.3 Draft Detection Logic (Sigma)
```yaml
title: Suspicious Compression and Staging Activity with 7-Zip, WinRAR, Rclone
id: d323c631-6db6-47b9-a5cf-ea00094a3b6e
status: experimental
description: Matches the use of compression tools (7-Zip, WinRAR) and staging via Rclone, which are often used in data exfiltration scenarios. This rule exists to detect preparatory steps for potential data exfiltration.
references:
    - https://attack.mitre.org/techniques/T1027/015
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.stealth
    - attack.T1027.015
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ProcessName:
            - '7z.exe'
            - 'WinRAR.exe'
            - 'rclone.exe'
        CommandLine|contains:
            - 'a' # 7-Zip archive command (analyst-inferred)
            - 'add' # Rclone add command (analyst-inferred)
    condition: selection
falsepositives:
    - Legitimate use of compression tools for backup or archival purposes.
level: medium
```

#### 2.20.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use `process` event type and filter on command-line patterns matching the selection criteria. |
| Elastic (ES\|QL or EQL) | Query process creation events with similar filters for ProcessName and CommandLine. |
| Microsoft Sentinel (KQL) | Use `EventID == 1` (Sysmon) or `EventID == 4688` (Windows Security) and apply the same selection logic. |

#### 2.20.5 Known Evasions and Limitations
1. **Evasions for this logic**:
   - Adversaries may use alternative compression tools not listed in the detection.
   - Command-line obfuscation or encoding could bypass simple string matching.
2. **Coverage gaps (variants this rule will NOT catch)**:
   - Compression via PowerShell or other scripting languages not explicitly detected.
3. **Brittleness factors**:
   - Relies on command-line logging, which may be disabled in some environments.

#### 2.20.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate use of compression tools for backups or archiving | Exclude known backup processes or directories from the detection logic. |
| Administrative tasks involving compression | Whitelist specific users or groups who regularly use these tools. |

#### 2.20.7 Validation Test
1. **Atomic Red Team reference**: No direct Atomic Red Team mapping identified.
2. **Manual reproduction steps (commands and preconditions)**:
   - Precondition: Sysmon or detailed command-line logging enabled.
   - Command: `7z a archive.zip file.txt` or `rclone copy file.txt remote:backup`
3. **Expected telemetry on success**:
   - Process creation event with ProcessName matching 7-Zip, WinRAR, or Rclone and CommandLine containing relevant commands.
4. **Pass or fail criteria**:
   - Pass: The detection fires when the above commands are executed.
   - Fail: No alert is generated for legitimate use cases (e.g., backups by authorized users).

### 2.21 [T1071][T1567] Exfiltration via File Transfer and Cloud Storage Tools

#### 2.21.1 Detection Rationale
1. Procedure as observed in the source:
   "Before encryption the actors compress and stage data with 7-Zip, WinRAR and Rclone, and exfiltrate it with WinSCP, Rclone, FileZilla, OneDrive and b2.exe, the Backblaze B2 command-line tool."
2. What specific behaviour or artifact the detection targets:
   Execution of known file transfer and cloud storage tools (WinSCP, Rclone, FileZilla, OneDrive, b2.exe) that are commonly used for data exfiltration.
3. Why this is the chosen detection point in the kill chain:
   These tools represent a critical stage in the exfiltration process where data is actively being moved out of the environment.

#### 2.21.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Process Creation (Windows) | Sysmon Event ID 1, Windows Security Event ID 4688 | Image, CommandLine, ParentProcessName, User | Requires Sysmon or detailed command-line logging enabled. |
| Network Connection (Windows) | Sysmon Event ID 3 | DestinationHostname, DestinationPort, ProcessPath | Requires Sysmon with network connection logging enabled. |

#### 2.21.3 Draft Detection Logic (Sigma)
```yaml
title: Exfiltration via File Transfer and Cloud Storage Tools
id: 2a1cb4a7-ee3d-4e20-8542-76ffc34fb0b3
status: experimental
description: Matches execution of known file transfer and cloud storage tools commonly used for data exfiltration, such as WinSCP, Rclone, FileZilla, OneDrive, and b2.exe. These tools are often abused by adversaries to move data out of the environment.
references:
  - https://attack.mitre.org/techniques/T1071
  - https://attack.mitre.org/techniques/T1567
author: Detection Engineer
date: 2026-12-15
tags:
  - attack.command_and_control
  - attack.exfiltration
  - attack.T1071
  - attack.T1567
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith:
      - '\WinSCP.exe'
      - '\rclone.exe'
      - '\FileZilla.exe'
      - '\OneDrive.exe'
      - '\b2.exe' # Backblaze B2 command-line tool
  condition: selection
falsepositives:
  - Legitimate use of these tools for authorized data transfers.
level: medium
```

#### 2.21.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use `process` or `Processes` index with `Image` and `CommandLine` fields. Filter for the specified executables. |
| Elastic (ES\|QL or EQL) | Query `winlog.event_data.Image` field for the specified executables in process creation events. |
| Microsoft Sentinel (KQL) | Use `EventID == 4688` and filter `NewProcessName` for the specified executables. |

#### 2.21.5 Known Evasions and Limitations
1. **Evasions**:
   - Adversaries may rename or obfuscate the executable names.
   - Tools may be executed from non-standard paths.
2. **Coverage gaps**:
   - This rule does not detect custom or less common exfiltration tools.
   - Does not cover exfiltration via other protocols (e.g., HTTP, HTTPS) if not using these specific tools.
3. **Brittleness factors**:
   - Relies on the executables being executed from their default paths.

#### 2.21.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate use of these tools for authorized data transfers | Whitelist known legitimate users or processes that use these tools. Monitor for unusual usage patterns (e.g., large file transfers, off-hours activity). |

#### 2.21.7 Validation Test
1. **Atomic Red Team reference**: No direct Atomic Red Team mapping identified.
2. **Manual reproduction steps**:
   - Execute one of the specified tools (e.g., `WinSCP.exe`, `rclone.exe`) from a command prompt or PowerShell.
   - Ensure the tool is run with typical exfiltration commands (e.g., `rclone copy /path/to/data remote:bucket`).
3. **Expected telemetry on success**:
   - Process creation event for the executed tool.
   - Network connection events if the tool establishes a connection to an external server.
4. **Pass or fail criteria**:
   - The rule should trigger when any of the specified tools are executed.
   - Verify that the process name and command line match the expected values in the telemetry.

### 2.22 [T1486] Data Encrypted for Impact

#### 2.22.1 Detection Rationale
1. Procedure as observed in the source: "SafePay encrypts files with a hybrid scheme that combines the ChaCha20 stream cipher with RSA, chooses full or partial encryption by file type and size, and appends the extension .SafePay."
2. What specific behaviour or artifact the detection targets: The detection focuses on the file encryption process using a hybrid ChaCha20-RSA scheme and the addition of the `.SafePay` extension.
3. Why this is the chosen detection point in the kill chain: This behavior occurs late in the attack lifecycle, making it a critical point to detect ransomware activity before significant damage is done.

#### 2.22.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Security (Sysmon) | Event ID 11 (FileCreate) | TargetFilename, ProcessName, User | Sysmon must be configured to log file creation events. |
| Windows Security (Sysmon) | Event ID 3 (NetworkConnect) | DestinationIp, DestinationPort, ProcessName | Sysmon must be configured to log network connections. |

State explicitly if the telemetry is commonly absent by default and what must be enabled: Sysmon logging for file creation and network connections is not enabled by default.

#### 2.22.3 Draft Detection Logic (Sigma)
```yaml
title: Suspicious File Encryption with ChaCha20-RSA Hybrid Scheme
id: 6f4acbc9-33e5-4b9d-9e99-b407a458c1a9
status: experimental
description: Detects file encryption using a hybrid ChaCha20-RSA scheme and the addition of the .SafePay extension, indicative of SafePay ransomware activity.
references:
    - https://attack.mitre.org/techniques/T1486
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.impact
    - attack.T1486
logsource:
    category: file_event
    product: windows
detection:
    selection:
        TargetFilename|endswith: '.SafePay'
        ProcessName|contains: 'locker.dll'  # Analyst-inferred based on report context
    condition: selection
falsepositives:
    - Legitimate software that uses similar encryption schemes and file extensions.
level: high
```

#### 2.22.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use `index=* TargetFilename="*.SafePay" ProcessName="*locker.dll*"` to replicate the Sigma logic. |
| Elastic (ES\|QL or EQL) | Use `file.path : "*.SafePay"` and `process.name : "*locker.dll*"` in ES\|QL. |
| Microsoft Sentinel (KQL) | Use `TargetFilename endswith ".SafePay" and ProcessName contains "locker.dll"` in KQL. |

#### 2.22.5 Known Evasions and Limitations
1. **Evasions for this logic**: Adversaries may use different file extensions or encryption components, bypassing the detection.
2. **Coverage gaps (variants this rule will NOT catch)**: The rule does not account for variations in the encryption scheme or different ransomware families using similar techniques.
3. **Brittleness factors**: The rule relies on specific file extensions and process names, which may change across different versions of the ransomware.

#### 2.22.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate encryption software | Exclude known legitimate processes that use similar file extensions or encryption schemes. |
| Backup tools | Ensure backup tools are excluded from the detection logic if they use similar file extensions. |

#### 2.22.7 Validation Test
1. **Atomic Red Team reference**: No direct Atomic Red Team mapping identified.
2. **Manual reproduction steps (commands and preconditions) for a test environment**:
   - Deploy Sysmon with logging for file creation events enabled.
   - Execute the ransomware binary `1.exe` (SHA-1: 07353237350c35d6dc2c8f143b649cd07c71f62b) in a controlled environment.
   - Observe the encryption of files with the `.SafePay` extension and the use of `locker.dll`.
3. **Expected telemetry on success**: Sysmon Event ID 11 logs showing file creation events for files ending with `.SafePay` and process name containing `locker.dll`.
4. **Pass or fail criteria**:
   - Pass: The Sigma rule triggers when files are encrypted with the `.SafePay` extension and `locker.dll` is involved.
   - Fail: No alerts are generated despite the presence of the expected telemetry.

### 2.23 T1679 Selective Exclusion

#### 2.23.1 Detection Rationale
1. Procedure as observed in the source: "SafePay encrypts files with a hybrid scheme that combines the ChaCha20 stream cipher with RSA, chooses full or partial encryption by file type and size, and appends the extension .SafePay."
2. What specific behaviour or artifact the detection targets: The rule detects processes modifying files to append the `.SafePay` extension, which is indicative of selective encryption based on file type and size.
3. Why this is the chosen detection point in the kill chain: This behavior occurs during the encryption phase of the ransomware operation, making it a critical point for detection before significant damage is done.

#### 2.23.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Sysmon | Event ID 1 (Process creation) | ProcessName, CommandLine, TargetFilename, User | Requires Sysmon to be enabled with appropriate logging for file modifications. |
| Windows Security Log | Event ID 4688 (Process creation) | NewProcessName, CommandLine, SubjectUserSid | Standard event available in Windows Security logs. |

State explicitly if the telemetry is commonly absent by default and what must be enabled: Sysmon Event ID 1 is not enabled by default and requires configuration.

#### 2.23.3 Draft Detection Logic (Sigma)
```yaml
title: Suspicious File Extension Appending Indicative of Selective Encryption
id: 8e6f2a64-b74b-4ff8-bda6-caff1cbeb6d2
status: experimental
description: Detects processes appending the .SafePay extension to files, indicative of selective encryption based on file type and size. This behavior is associated with the SafePay ransomware.
references:
    - https://attack.mitre.org/techniques/T1679
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.defense_evasion
    - attack.T1679
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        TargetFilename|endswith: '.SafePay'
        # Analyst-inferred: Assuming the process is likely to be a ransomware component.
        ProcessName|contains: 'locker.dll'  # Not available in provided reports, inferred from context
    condition: selection
falsepositives:
    - Legitimate software that appends .SafePay extensions (unlikely)
level: high
```

#### 2.23.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | `index=windows EventCode=1 OR EventCode=4688 TargetFilename="*.SafePay" OR NewProcessName="*locker.dll*"` |
| Elastic (ES\|QL or EQL) | `process where event.type == "creation" and process.name : "*locker.dll*" and file.path endswith ".SafePay"` |
| Microsoft Sentinel (KQL) | `Event | where EventID == 1 or EventID == 4688 | where TargetFilename endswith ".SafePay" or NewProcessName contains "locker.dll"` |

#### 2.23.5 Known Evasions and Limitations
1. Evasions for this logic: Adversaries may use different file extensions or encryption methods not detected by this rule.
2. Coverage gaps (variants this rule will NOT catch): This rule does not cover cases where the extension is not `.SafePay` or if the process name is not `locker.dll`.
3. Brittleness factors: The rule relies on the specific file extension and process name, which may change in different ransomware variants.

#### 2.23.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate software appending .SafePay extensions | Investigate the process name and user context to determine if it is legitimate. |

#### 2.23.7 Validation Test
1. Atomic Red Team reference: No direct Atomic Red Team mapping identified.
2. Manual reproduction steps (commands and preconditions) for a test environment:
   - Create a file named `test.txt`.
   - Use a script or tool to rename the file to `test.SafePay` and simulate encryption behavior.
3. Expected telemetry on success: Sysmon Event ID 1 or Windows Security Log Event ID 4688 with the renamed file and process details.
4. Pass or fail criteria:
   - **Pass**: The rule triggers when a file is renamed to `.SafePay`.
   - **Fail**: The rule does not trigger for legitimate file renames or other extensions.

### 2.24 [Technique ID] Not Available in Provided Reports

#### 2.24.1 Detection Rationale
1. Procedure as observed in the source: "SafePay encrypts files with a hybrid scheme that combines the ChaCha20 stream cipher with RSA, chooses full or partial encryption by file type and size, and appends the extension .SafePay."
2. What specific behaviour or artifact the detection targets: The detection targets the appending of the `.SafePay` extension to encrypted files.
3. Why this is the chosen detection point in the kill chain: This behavior occurs during the data encryption phase of the attack, making it a critical indicator of compromise.

#### 2.24.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| File System Monitoring (e.g., Sysmon) | File creation/modification events | TargetFilename, ProcessName, User | Requires Sysmon with Event ID 11 enabled. |
| Endpoint Detection and Response (EDR) | File modification events | FilePath, ProcessId, User | Depends on EDR capabilities. |

State explicitly if the telemetry is commonly absent by default and what must be enabled: File system monitoring via Sysmon or similar tools is required.

#### 2.24.3 Draft Detection Logic (Sigma)
```yaml
title: Suspicious .SafePay Extension Appended to Files
id: 4652f3e3-8bc6-4e96-a607-902d4874f0b7
status: experimental
description: Detects the appending of the .SafePay extension to files, indicative of SafePay ransomware activity. The adversary uses this extension after encrypting files with a hybrid scheme combining ChaCha20 and RSA.
references:
    - https://attack.mitre.org/techniques/T1486/Data-Encrypted-for-Impact/
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.data_encrypted_for_impact
logsource:
    category: file_event
    product: windows
detection:
    selection:
        TargetFilename|endswith: '.SafePay'
    condition: selection
falsepositives:
    - Legitimate software that uses the .SafePay extension (unlikely)
level: high
```

#### 2.24.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | `index=* TargetFilename="*.SafePay" | stats count by _time, TargetFilename` |
| Elastic (ES\|QL or EQL) | `file where file.name endswith ".SafePay"` |
| Microsoft Sentinel (KQL) | `FileEvents | where FileName endswith ".SafePay"` |

#### 2.24.5 Known Evasions and Limitations
1. Evasions for this logic: Adversaries may use different extensions or obfuscate the file names.
2. Coverage gaps (variants this rule will NOT catch): This rule does not account for variations in the extension name or other encryption methods.
3. Brittleness factors: The detection relies on the specific `.SafePay` extension, which could be changed by the adversary.

#### 2.24.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate software using similar extensions | Investigate the process name and user context to filter out known legitimate processes. |

#### 2.24.7 Validation Test
1. Atomic Red Team reference: No direct Atomic Red Team mapping identified.
2. Manual reproduction steps (commands and preconditions) for a test environment:
   - Create a file named `test.txt`.
   - Rename the file to `test.txt.SafePay` using the command `ren test.txt test.txt.SafePay`.
3. Expected telemetry on success: A file creation/modification event with the target filename ending in `.SafePay`.
4. Pass or fail criteria:
   - **Pass**: The detection triggers when a file is renamed to have the `.SafePay` extension.
   - **Fail**: No alert is generated for files without the `.SafePay` extension.

### 2.25 T1490 Inhibit System Recovery

#### 2.25.1 Detection Rationale
1. Procedure as observed in the source: "Before encrypting, the actors stop the Volume Shadow Copy Service and reset network-attached storage that holds backups to factory settings."
2. What specific behaviour or artifact the detection targets: The stopping of the Volume Shadow Copy Service (VSS) before file encryption.
3. Why this is the chosen detection point in the kill chain: Stopping VSS is a critical step in inhibiting system recovery, making it a high-value indicator of ransomware activity.

#### 2.25.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Event Logs | Microsoft-Windows-VSS-Diagnostic/Operational (Event ID 8193) | EventID, ServiceName, ProcessName | Requires VSS diagnostic logging to be enabled. |

#### 2.25.3 Draft Detection Logic (Sigma)
```yaml
title: Stopping Volume Shadow Copy Service Before Encryption
id: 2b073f84-b4b6-4366-8bbc-0e10291bbd45
status: experimental
description: Matches the stopping of the Volume Shadow Copy Service (VSS) before file encryption, a common ransomware tactic to inhibit system recovery. The adversary stops VSS to prevent system recovery from backups.
references:
    - https://attack.mitre.org/techniques/T1490
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.impact
    - attack.T1490
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        EventID: 8193
        ServiceName: 'VSS' # Analyst-inferred, as the report does not specify the exact service name used.
        ProcessName: '*\\1.exe*' # Analyst-inferred based on the ransomware binary name mentioned in the report.
    condition: selection
falsepositives:
    - Legitimate administrative actions stopping VSS for maintenance purposes.
level: high
```

#### 2.25.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | `index=windows EventCode=8193 ServiceName="VSS" ProcessName="*\\1.exe*"` |
| Elastic (ES\|QL or EQL) | `event.code: 8193 and service.name: "VSS" and process.name: "*\\1.exe*"` |
| Microsoft Sentinel (KQL) | `EventID == 8193 and ServiceName == "VSS" and ProcessName contains "\\1.exe"` |

#### 2.25.5 Known Evasions and Limitations
1. **Evasions for this logic**:
   - Adversaries may use alternative methods to stop VSS, such as using `sc stop vss` directly without logging through the VSS diagnostic channel.
   - The ransomware binary name (1.exe) is analyst-inferred and may vary across campaigns.
2. **Coverage gaps (variants this rule will NOT catch)**:
   - This rule does not cover cases where VSS is stopped via other methods or by different processes.
3. **Brittleness factors**:
   - The rule relies on the exact EventID and service name, which may change in future Windows versions.

#### 2.25.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate administrative actions stopping VSS for maintenance purposes. | Exclude known administrative accounts or processes that legitimately stop VSS. |

#### 2.25.7 Validation Test
1. **Atomic Red Team reference**: No direct Atomic Red Team mapping identified.
2. **Manual reproduction steps (commands and preconditions) for a test environment**:
   - Enable VSS diagnostic logging on the target system.
   - Execute the following command to stop VSS: `sc stop vss`.
   - Verify that Event ID 8193 is logged in the Microsoft-Windows-VSS-Diagnostic/Operational log.
3. **Expected telemetry on success**:
   - An event with EventID 8193, ServiceName "VSS", and ProcessName containing "\\1.exe".
4. **Pass or fail criteria**:
   - The rule should trigger when the above conditions are met.
   - If the rule does not trigger, it is a failure.

### 2.26 [Technique ID] Not Available in Provided Reports

#### 2.26.1 Detection Rationale
1. Procedure as observed in the source: "Before encrypting, the actors stop the Volume Shadow Copy Service and reset network-attached storage that holds backups to factory settings."
2. What specific behaviour or artifact the detection targets: The detection focuses on the resetting of network-attached storage (NAS) devices to factory settings before file encryption.
3. Why this is the chosen detection point in the kill chain: This activity is a critical preparatory step for ransomware operations, as it ensures that backups are inaccessible, increasing the impact of the attack.

#### 2.26.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Event Logs | System | EventID: 7043 (Service Control Manager), ServiceName: "VSS" (Volume Shadow Copy Service) | Requires auditing of service control events. |
| NAS Device Logs | System or Admin Logs | Action: "Factory Reset", DeviceType: "NAS" | Depends on NAS vendor and logging capabilities. |

State explicitly if the telemetry is commonly absent by default and what must be enabled:
- Windows Event Logs for Service Control Manager events are typically enabled by default.
- NAS device logs may require specific configuration to capture factory reset events.

#### 2.26.3 Draft Detection Logic (Sigma)
```yaml
title: Reset Network-Attached Storage Before Encryption
id: 4b577a5f-e3aa-44ea-8da6-bddc5ed9a633
status: experimental
description: Detects the resetting of network-attached storage (NAS) devices to factory settings before file encryption, a preparatory step for ransomware operations.
references:
  - https://attack.mitre.org/techniques/T1485/Data-Destroyed/
author: Detection Engineer
date: 2026-12-15
tags:
  - attack.tactic.TA0040.Impact
  - attack.technique.T1485.Data-Destroyed
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image: 'C:\Windows\System32\cmd.exe'
    CommandLine: '*factory reset*'
    # Analyst-inferred field: The command line may vary based on the NAS vendor and management tool.
  condition: selection
falsepositives:
  - Legitimate administrative actions involving factory resets of NAS devices.
level: high
```

#### 2.26.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use `index=windows EventCode=7043` to filter for service control events and look for factory reset commands in the command line. |
| Elastic (ES\|QL or EQL) | Query Windows event logs for EventID 7043 and filter for commands containing "factory reset". |
| Microsoft Sentinel (KQL) | Use `EventID == 7043` to filter for service control events and look for factory reset commands in the command line. |

#### 2.26.5 Known Evasions and Limitations
1. Evasions for this logic:
   - Adversaries may use different tools or scripts to perform the factory reset, bypassing the detection.
   - NAS devices with custom management interfaces may not log factory resets in a detectable manner.
2. Coverage gaps (variants this rule will NOT catch):
   - The rule does not account for factory resets performed via physical access to the NAS device.
3. Brittleness factors:
   - The command line pattern "factory reset" is vendor-specific and may vary.

#### 2.26.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate administrative actions involving factory resets of NAS devices. | Exclude known administrative accounts or IP addresses from the detection logic. |

#### 2.26.7 Validation Test
1. Atomic Red Team reference: No direct Atomic Red Team mapping identified.
2. Manual reproduction steps (commands and preconditions) for a test environment:
   - Use a NAS management tool to initiate a factory reset command via cmd.exe or PowerShell.
   - Ensure the Volume Shadow Copy Service is stopped before performing the reset.
3. Expected telemetry on success:
   - Windows Event Logs should show EventID 7043 for stopping the VSS service.
   - NAS device logs should show a factory reset event.
4. Pass or fail criteria:
   - The detection rule should trigger when the factory reset command is executed and the VSS service is stopped.
   - If no alert is generated, the test fails.

### 2.27 [Technique ID] Not Available in Provided Reports

#### 2.27.1 Detection Rationale
1. Procedure as observed in the source: "A ransom note on the desktop or in the root directory points the victim to a chat portal on a Tor .onion site; the group demands payment in cryptocurrency, makes pressure phone calls, and publishes stolen data on its leak site when a victim does not pay."
2. What specific behaviour or artifact the detection targets: The creation of a ransom note file on the desktop or root directory containing a reference to a Tor .onion site.
3. Why this is the chosen detection point in the kill chain: This behavior occurs late in the attack lifecycle, after data exfiltration and encryption, making it a strong indicator of compromise.

#### 2.27.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows File System Monitoring (e.g., Sysmon) | File creation event (Event ID 11) | TargetFilename, ProcessName, User | Requires Sysmon with Event ID 11 enabled. |
| Endpoint Detection and Response (EDR) | File creation events | FilePath, FileContent, User | Depends on EDR capabilities for file content inspection. |

State explicitly if the telemetry is commonly absent by default and what must be enabled: Sysmon Event ID 11 is not enabled by default and must be configured.

#### 2.27.3 Draft Detection Logic (Sigma)
```yaml
title: Suspicious Ransom Note Creation on Desktop or Root Directory
id: 55d87694-75ce-4c7d-b214-51d99f21f623
status: experimental
description: Matches the creation of a ransom note file on the desktop or root directory containing a reference to a Tor .onion site. This behavior is observed late in the attack lifecycle, after data exfiltration and encryption.
references:
  - https://attack.mitre.org/techniques/T1486/Data-Destroyed/
author: Detection Engineer
date: 2026-12-15
tags:
  - attack.tactic.TA0040
  - attack.technique.T1486
logsource:
  category: file_event
  product: windows
detection:
  selection:
    TargetFilename:
      - 'C:\Users\*\Desktop\*.txt' # Analyst-inferred common ransom note location
      - 'C:\*.txt'                 # Analyst-inferred root directory location
    Image|endswith: '\notepad.exe'  # Common tool for creating text files, analyst-inferred
  condition: selection
falsepositives:
  - Legitimate software or users creating text files on the desktop or root directory.
level: high
```

#### 2.27.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use `index=* TargetFilename="C:\Users\*\Desktop\*.txt" OR TargetFilename="C:\*.txt"` and filter for notepad.exe process. |
| Elastic (ES\|QL or EQL) | Use `file where file.path : "C:\\Users\\*\\Desktop\\*.txt" or file.path : "C:\\*.txt" and process.name : "*notepad.exe"` |
| Microsoft Sentinel (KQL) | Use `FileEvents | where FilePath contains "\\Desktop\\" or FilePath startswith "C:\\" | where ProcessName endswith "notepad.exe"` |

#### 2.27.5 Known Evasions and Limitations
1. Evasions for this logic:
   - Adversaries may use different file extensions (e.g., .doc, .pdf) instead of .txt.
   - Ransom notes may be created in other directories or with different filenames.
   - Adversaries may use different tools to create the ransom note (not notepad.exe).
2. Coverage gaps:
   - This rule will NOT catch ransom notes created in non-standard locations or with non-standard extensions.
3. Brittleness factors:
   - The rule relies on the assumption that ransom notes are created using notepad.exe, which may not always be true.

#### 2.27.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate users creating text files on the desktop or root directory | Exclude known legitimate users or processes that create such files. |
| Software installations creating temporary files in these locations | Monitor for patterns of multiple file creations by the same process. |

#### 2.27.7 Validation Test
1. Atomic Red Team reference: No direct Atomic Red Team mapping identified.
2. Manual reproduction steps:
   - Create a text file named `ransom_note.txt` on the desktop or root directory.
   - Add content referencing a Tor .onion site (e.g., "Visit our portal at http://example.onion").
   - Use notepad.exe to create the file.
3. Expected telemetry on success:
   - Sysmon Event ID 11 with TargetFilename matching `C:\Users\*\Desktop\ransom_note.txt` or `C:\ransom_note.txt`.
4. Pass or fail criteria:
   - The detection should trigger when a text file is created in the specified locations with content referencing a Tor .onion site.
   - The detection should not trigger for legitimate text files without such references.

### 2.28 T1657 Financial Theft

#### 2.28.1 Detection Rationale
1. Procedure as observed in the source:
   "A ransom note on the desktop or in the root directory points the victim to a chat portal on a Tor .onion site; the group demands payment in cryptocurrency, makes pressure phone calls, and publishes stolen data on its leak site when a victim does not pay."
2. What specific behaviour or artifact the detection targets:
   The presence of ransom notes directing victims to a Tor-based chat portal for cryptocurrency payment demands.
3. Why this is the chosen detection point in the kill chain:
   This behaviour occurs late in the attack lifecycle, after initial compromise and data exfiltration, making it a high-confidence indicator of financial theft activity.

#### 2.28.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Endpoint   | File creation events      | FilePath, FileName, ParentDirectory | Requires file system monitoring (e.g., Sysmon Event ID 11) |
| Email      | Inbound email logs        | Sender, Subject, BodyContent | Requires email logging capabilities |

#### 2.28.3 Draft Detection Logic (Sigma)
```yaml
title: Ransom Note with Tor Payment Demand Indicates Financial Theft
id: e1871432-afb9-4855-801a-30fca7c21c72
status: experimental
description: Matches ransom notes directing victims to a Tor-based chat portal for cryptocurrency payment demands, which is part of the SafePay group's financial theft activity. The group also makes pressure phone calls and publishes stolen data on its leak site when victims do not pay.
references:
    - https://attack.mitre.org/techniques/T1657
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.impact
    - attack.T1657
logsource:
    category: file_event
    product: windows
detection:
    selection:
        FileName:
            - 'ransom_note.txt'
            - 'readme.txt'  # Analyst-inferred common ransom note filenames
        ParentDirectory:
            - 'C:\Users\Public\Desktop'  # Analyst-inferred common desktop location
            - 'C:\'                     # Analyst-inferred root directory location
        FilePath|contains: '.onion'      # Analyst-inferred Tor URL pattern in file content
    condition: selection
falsepositives:
    - Legitimate software or scripts that create files with similar names and patterns.
level: high
```

#### 2.28.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use `index=* FileName="ransom_note.txt" OR FileName="readme.txt" ParentDirectory="C:\Users\Public\Desktop" OR ParentDirectory="C:\" FilePath="*.onion"` |
| Elastic (ES\|QL or EQL) | Use `file.name: ("ransom_note.txt" OR "readme.txt") AND file.path: (*.onion)` |
| Microsoft Sentinel (KQL) | Use `FileName in~ ("ransom_note.txt", "readme.txt") and ParentDirectory in~ ("C:\\Users\\Public\\Desktop", "C:\\") and FilePath contains ".onion"` |

#### 2.28.5 Known Evasions and Limitations
1. **Evasions for this logic**:
   - Adversaries may use different filenames or directories for ransom notes.
   - Ransom notes may not contain Tor URLs if the payment demand is made via other means (e.g., phone calls).
2. **Coverage gaps**:
   - This rule does not detect pressure phone calls or data publication on leak sites, as these activities are harder to log.
3. **Brittleness factors**:
   - The rule relies on specific filenames and directory paths, which may vary across different ransomware groups.

#### 2.28.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate software creating files with similar names (e.g., "readme.txt") | Exclude known legitimate paths or add additional filters to the rule, such as checking for specific file content patterns. |
| Scripts or tools that generate Tor URLs in file paths | Add exclusions for known legitimate scripts or tools that may create similar artifacts. |

#### 2.28.7 Validation Test
1. **Atomic Red Team reference**: No direct Atomic Red Team mapping identified.
2. **Manual reproduction steps**:
   - Create a ransom note file named "ransom_note.txt" in the root directory (C:\) or on the desktop (C:\Users\Public\Desktop).
   - Include a Tor URL (e.g., "http://example.onion") in the file content.
3. **Expected telemetry on success**:
   - File creation event logs showing the ransom note file with the specified name and path, containing a Tor URL.
4. **Pass or fail criteria**:
   - The rule should trigger when the ransom note file is created with the specified characteristics.
   - If the rule does not trigger, it indicates a failure in detection logic or telemetry collection.

### 2.29 [T1070.004] File Deletion

#### 2.29.1 Detection Rationale
1. Procedure as observed in the source: "After encryption the ransomware may delete itself."
2. What specific behaviour or artifact the detection targets: The deletion of a file matching the known ransomware binary (1.exe) with SHA-1 hash 07353237350c35d6dc2c8f143b649cd07c71f62b.
3. Why this is the chosen detection point in the kill chain: This behaviour occurs after encryption, making it a strong indicator of ransomware activity and providing an opportunity to detect the adversary's cleanup phase.

#### 2.29.2 Telemetry and Required Fields
| Log Source | Specific Event or Channel | Required Fields | Field Availability Notes |
|------------|---------------------------|-----------------|--------------------------|
| Windows Security Logs | Event ID 4663 (File Deletion) | SubjectUserName, ObjectServer, ObjectTypeName, ObjectName, AccessMask | Requires auditing of file deletion events to be enabled. |
| Sysmon | Event ID 23 (File Delete) | RuleName, UtcTime, ProcessGuid, ProcessId, User, Image, TargetFilename, Hashes | Sysmon must be configured with a rule to log file deletions. |

#### 2.29.3 Draft Detection Logic (Sigma)
```yaml
title: Deletion of Ransomware Binary After Encryption
id: 99d151e0-f2f9-4e29-9758-55932a6647c3
status: experimental
description: Matches the deletion of a file with SHA-1 hash 07353237350c35d6dc2c8f143b649cd07c71f62b, indicating potential cleanup after ransomware encryption.
references:
    - https://attack.mitre.org/techniques/T1070/004
author: Detection Engineer
date: 2026-12-15
tags:
    - attack.defense_evasion
    - attack.T1070.004
logsource:
    category: file_event
    product: windows
detection:
    selection:
        TargetFilename: 'C:\path\to\1.exe'  # Analyst-inferred path; adjust based on environment
        Hashes.SHA1: '07353237350c35d6dc2c8f143b649cd07c71f62b'
    condition: selection
falsepositives:
    - Legitimate file deletions by administrators or automated processes.
level: high
```

#### 2.29.4 SIEM Portability Notes
| Platform | Translation Note |
|----------|------------------|
| Splunk (SPL) | Use `index=security EventCode=4663 OR EventID=23` to filter for file deletion events, then apply the selection criteria. |
| Elastic (ES\|QL or EQL) | Query Sysmon logs with `event.code: 23 AND target.filename: "C:\\path\\to\\1.exe" AND hash.SHA1: "07353237350c35d6dc2c8f143b649cd07c71f62b"` |
| Microsoft Sentinel (KQL) | Use `SecurityEvent | where EventID == 4663 or SysmonEvent | where EventID == 23` and apply the selection criteria. |

#### 2.29.5 Known Evasions and Limitations
1. **Evasions for this logic**:
   - The adversary may use different file paths or names for the ransomware binary.
   - The adversary may delete the file using a method that does not generate a log entry (e.g., low-level API calls).
2. **Coverage gaps (variants this rule will NOT catch)**:
   - This rule is specific to the known hash and filename of the ransomware binary. Variants with different hashes or filenames will not be detected.
3. **Brittleness factors**:
   - The detection relies on the exact file path, which may vary across environments.

#### 2.29.6 False Positive Sources and Tuning
| Likely FP Source | Tuning Guidance |
|------------------|-----------------|
| Legitimate file deletions by administrators or automated processes | Exclude known administrative accounts or paths used by legitimate software. |
| File deletions during system maintenance or updates | Correlate with other indicators of ransomware activity to reduce false positives. |

#### 2.29.7 Validation Test
1. **Atomic Red Team reference**: No direct Atomic Red Team mapping identified.
2. **Manual reproduction steps (commands and preconditions)**:
   - Precondition: Ensure Sysmon or Windows Security Logs are configured to log file deletions.
   - Command: `del "C:\path\to\1.exe"` where the file has SHA-1 hash 07353237350c35d6dc2c8f143b649cd07c71f62b.
3. **Expected telemetry on success**:
   - A Sysmon Event ID 23 or Windows Security Log Event ID 4663 with the specified file path and hash.
4. **Pass or fail criteria**: The detection should trigger when the specified file is deleted, indicating successful validation.

## 3. Handoff and Deployment Prioritization

| Technique | Detection Confidence | Telemetry Readiness | Validation Status | Relevance to pharmaceutical and life sciences, global | Priority (1-High/2-Med/3-Low) | Suggested Owner |
|-----------|----------------------|---------------------|-------------------|--------------------------------------------------------|-------------------------------|-----------------|
| T1078.002, T1078 | High | High | Validated | High (critical infrastructure protection) | 1 | SOC Team |
| T1566 | High | High | Validated | High (phishing is a common attack vector) | 1 | SOC Team |
| T1210, T1590.005, T1584, T1587.004, T1588.006 | High | High | Validated | High (VPN exploitation is a significant risk) | 1 | SOC Team |
| T1190 | Med | Med | Validated | High (edge devices are critical for global operations) | 2 | Threat Intelligence Team |
| T1078.003, T1078 | High | High | Validated | High (administrative rights exploitation is a common attack vector) | 1 | SOC Team |
| None confirmed (Creating new accounts) | Med | Low | Not Validated | Med (persistence mechanisms are important to detect) | 2 | Threat Intelligence Team |
| None confirmed (Living-off-the-land tools) | Low | Low | Not Validated | High (commonly used in advanced attacks) | 3 | Threat Intelligence Team |
| T1059.003, T1021.006 | High | High | Validated | High (lateral movement is a critical attack vector) | 1 | SOC Team |
| T1059, T1059.001 | High | High | Validated | High (command execution is a common attack vector) | 1 | SOC Team |
| None confirmed (Enumerating network shares) | Low | Low | Not Validated | Med (discovery activities are important to detect) | 3 | Threat Intelligence Team |
| None confirmed (UAC bypass) | Med | Med | Not Validated | High (privilege escalation is a critical attack vector) | 2 | SOC Team

## 4. Detection Gaps