## 1. Threat Actor TTP Mapping

### SafePay Ransomware Group

| MITRE Tactic | Technique ID & Name |
|--------------|---------------------|
| Reconnaissance | [T1590 - Gather Victim Network Information](https://attack.mitre.org/techniques/T1590) |
| Reconnaissance | [T1590.005 - IP Addresses](https://attack.mitre.org/techniques/T1590/005) |
| Resource Development | [T1584 - Compromise Infrastructure](https://attack.mitre.org/techniques/T1584) |
| Resource Development | [T1587 - Develop Capabilities](https://attack.mitre.org/techniques/T1587) |
| Resource Development | [T1587.004 - Exploits](https://attack.mitre.org/techniques/T1587/004) |
| Resource Development | [T1588 - Obtain Capabilities](https://attack.mitre.org/techniques/T1588) |
| Resource Development | [T1588.006 - Vulnerabilities](https://attack.mitre.org/techniques/T1588/006) |
| Initial Access | [T1078 - Valid Accounts](https://attack.mitre.org/techniques/T1078) |
| Initial Access | [T1078.002 - Domain Accounts](https://attack.mitre.org/techniques/T1078/002) |
| Initial Access | [T1078.003 - Local Accounts](https://attack.mitre.org/techniques/T1078/003) |
| Initial Access | [T1190 - Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190) |
| Initial Access | [T1566 - Phishing](https://attack.mitre.org/techniques/T1566) |
| Execution | [T1059 - Command and Scripting Interpreter](https://attack.mitre.org/techniques/T1059) |
| Execution | [T1059.001 - PowerShell](https://attack.mitre.org/techniques/T1059/001) |
| Execution | [T1059.003 - Windows Command Shell](https://attack.mitre.org/techniques/T1059/003) |
| Privilege Escalation | [T1134 - Access Token Manipulation](https://attack.mitre.org/techniques/T1134) |
| Privilege Escalation | [T1134.001 - Token Impersonation/Theft](https://attack.mitre.org/techniques/T1134/001) |
| Stealth | [T1027 - Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027) |
| Stealth | [T1027.002 - Software Packing](https://attack.mitre.org/techniques/T1027/002) |
| Stealth | [T1027.015 - Compression](https://attack.mitre.org/techniques/T1027/015) |
| Stealth | [T1070 - Indicator Removal](https://attack.mitre.org/techniques/T1070) |
| Stealth | [T1070.004 - File Deletion](https://attack.mitre.org/techniques/T1070/004) |
| Stealth | [T1679 - Selective Exclusion](https://attack.mitre.org/techniques/T1679) |
| Discovery | [T1018 - Remote System Discovery](https://attack.mitre.org/techniques/T1018) |
| Lateral Movement | [T1021 - Remote Services](https://attack.mitre.org/techniques/T1021) |
| Lateral Movement | [T1021.001 - Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001) |
| Lateral Movement | [T1021.006 - Windows Remote Management](https://attack.mitre.org/techniques/T1021/006) |
| Lateral Movement | [T1210 - Exploitation of Remote Services](https://attack.mitre.org/techniques/T1210) |
| Command And Control | [T1071 - Application Layer Protocol](https://attack.mitre.org/techniques/T1071) |
| Command And Control | [T1071.002 - File Transfer Protocols](https://attack.mitre.org/techniques/T1071/002) |
| Command And Control | [T1219 - Remote Access Tools](https://attack.mitre.org/techniques/T1219) |
| Command And Control | [T1219.002 - Remote Desktop Software](https://attack.mitre.org/techniques/T1219/002) |
| Exfiltration | [T1048 - Exfiltration Over Alternative Protocol](https://attack.mitre.org/techniques/T1048) |
| Exfiltration | [T1567 - Exfiltration Over Web Service](https://attack.mitre.org/techniques/T1567) |
| Exfiltration | [T1567.002 - Exfiltration to Cloud Storage](https://attack.mitre.org/techniques/T1567/002) |
| Impact | [T1486 - Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486) |
| Impact | [T1490 - Inhibit System Recovery](https://attack.mitre.org/techniques/T1490) |
| Impact | [T1657 - Financial Theft](https://attack.mitre.org/techniques/T1657) |
| Defense-Impairment | [T1685 - Disable or Modify Tools](https://attack.mitre.org/techniques/T1685) |

## 2. Emerging TTP Analysis

1. **Techniques shared across multiple actors:** Not applicable. This bundle has a single actor; this analysis activates automatically once a second actor is added.

2. **Most prevalent techniques (by number of actors using them):**
   - [T1018 - Remote System Discovery](https://attack.mitre.org/techniques/T1018) - 1 actor(s)
   - [T1021 - Remote Services](https://attack.mitre.org/techniques/T1021) - 1 actor(s)
   - [T1021.001 - Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001) - 1 actor(s)
   - [T1021.006 - Windows Remote Management](https://attack.mitre.org/techniques/T1021/006) - 1 actor(s)
   - [T1027 - Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027) - 1 actor(s)
   - [T1027.002 - Software Packing](https://attack.mitre.org/techniques/T1027/002) - 1 actor(s)
   - [T1027.015 - Compression](https://attack.mitre.org/techniques/T1027/015) - 1 actor(s)
   - [T1048 - Exfiltration Over Alternative Protocol](https://attack.mitre.org/techniques/T1048) - 1 actor(s)

3. **Defensive gaps:** measured in the *Threat Hunt Hypotheses* section, which maps each technique to log sources and Event IDs; a gap is any technique there with no telemetry or detection in your environment.

## 3. Recommendations

1. **Priority techniques to detect (by prevalence, then kill-chain order):**
   - [T1590 - Gather Victim Network Information](https://attack.mitre.org/techniques/T1590) (Reconnaissance)
   - [T1590.005 - IP Addresses](https://attack.mitre.org/techniques/T1590/005) (Reconnaissance)
   - [T1584 - Compromise Infrastructure](https://attack.mitre.org/techniques/T1584) (Resource Development)
   - [T1587 - Develop Capabilities](https://attack.mitre.org/techniques/T1587) (Resource Development)
   - [T1587.004 - Exploits](https://attack.mitre.org/techniques/T1587/004) (Resource Development)
   - [T1588 - Obtain Capabilities](https://attack.mitre.org/techniques/T1588) (Resource Development)
   - [T1588.006 - Vulnerabilities](https://attack.mitre.org/techniques/T1588/006) (Resource Development)
   - [T1078 - Valid Accounts](https://attack.mitre.org/techniques/T1078) (Initial Access)

2. **Defensive improvements aligned to observed TTPs:** build detections for the priority techniques above (see the *Red Team Emulation* and *Threat Hunt Hypotheses* sections), and re-run this table as more actors are tracked to surface shared TTPs.