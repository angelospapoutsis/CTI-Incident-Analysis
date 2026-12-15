## 1. Attack Workflow Analysis

### 1.1 Attack Chain Overview
1. **Stage 1: Reconnaissance**
   - [T1590](https://attack.mitre.org/techniques/T1590) Gather Victim Network Information; [T1590.005](https://attack.mitre.org/techniques/T1590/005) IP Addresses
   - SafePay actors gather information about victim networks, including IP addresses used for exfiltration.
   - **IOCs**: 5.255.11.134
   - **Transition**: The gathered network information is used to develop infrastructure and capabilities for initial access.

2. **Stage 2: Resource Development**
   - [T1584](https://attack.mitre.org/techniques/T1584) Compromise Infrastructure; [T1587](https://attack.mitre.org/techniques/T1587) Develop Capabilities; [T1587.004](https://attack.mitre.org/techniques/T1587/004) Exploits; [T1588](https://attack.mitre.org/techniques/T1588) Obtain Capabilities; [T1588.006](https://attack.mitre.org/techniques/T1588/006) Vulnerabilities
   - SafePay actors develop capabilities by exploiting known vulnerabilities and compromising infrastructure, including IP addresses used for exfiltration.
   - **IOCs**: 5.255.11.134
   - **Transition**: The developed capabilities are used to gain initial access into victim networks.

3. **Stage 3: Initial Access**
   - [T1078](https://attack.mitre.org/techniques/T1078) Valid Accounts; [T1078.002](https://attack.mitre.org/techniques/T1078/002) Domain Accounts; [T1078.003](https://attack.mitre.org/techniques/T1078/003) Local Accounts; [T1190](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application; [T1566](https://attack.mitre.org/techniques/T1566) Phishing
   - SafePay actors gain initial access through exposed or brute-forced credentials, phished accounts, VPN access, and exploitation of known vulnerabilities in edge devices.
   - **IOCs**: 5.255.11.134
   - **Transition**: Once inside the network, the actors execute commands to maintain persistence.

4. **Stage 4: Execution**
   - [T1059](https://attack.mitre.org/techniques/T1059) Command and Scripting Interpreter; [T1059.001](https://attack.mitre.org/techniques/T1059/001) PowerShell; [T1059.003](https://attack.mitre.org/techniques/T1059/003) Windows Command Shell
   - SafePay actors use PowerShell and the Windows command shell to execute commands on compromised systems.
   - **IOCs**: Not available in provided reports
   - **Transition**: The executed commands help the actors escalate privileges within the network.

5. **Stage 5: Persistence**
   - [T1078](https://attack.mitre.org/techniques/T1078) Valid Accounts; [T1078.003](https://attack.mitre.org/techniques/T1078/003) Local Accounts
   - SafePay actors create new local accounts or take administrative rights on existing ones to maintain persistence.
   - **IOCs**: Not available in provided reports
   - **Transition**: The actors use these privileges to escalate their access further.

6. **Stage 6: Privilege Escalation**
   - [T1078](https://attack.mitre.org/techniques/T1078) Valid Accounts; [T1078.003](https://attack.mitre.org/techniques/T1078/003) Local Accounts; [T1134](https://attack.mitre.org/techniques/T1134) Access Token Manipulation; [T1134.001](https://attack.mitre.org/techniques/T1134/001) Token Impersonation/Theft
   - SafePay actors escalate privileges through User Account Control bypass and access-token impersonation.
   - **IOCs**: Not available in provided reports
   - **Transition**: The elevated privileges allow the actors to perform stealthy activities within the network.

7. **Stage 7: Stealth**
   - [T1027](https://attack.mitre.org/techniques/T1027) Obfuscated Files or Information; [T1027.002](https://attack.mitre.org/techniques/T1027/002) Software Packing; [T1027.015](https://attack.mitre.org/techniques/T1027/015) Compression; [T1070](https://attack.mitre.org/techniques/T1070) Indicator Removal; [T1070.004](https://attack.mitre.org/techniques/T1070/004) File Deletion; [T1078](https://attack.mitre.org/techniques/T1078) Valid Accounts; [T1078.002](https://attack.mitre.org/techniques/T1078/002) Domain Accounts; [T1078.003](https://attack.mitre.org/techniques/T1078/003) Local Accounts; [T1679](https://attack.mitre.org/techniques/T1679) Selective Exclusion
   - SafePay actors hide their activities by packing software, compressing files, deleting indicators, and changing user passwords to prevent legitimate logins.
   - **IOCs**: Not available in provided reports
   - **Transition**: The stealth techniques allow the actors to perform discovery activities undetected.

8. **Stage 8: Discovery**
   - [T1018](https://attack.mitre.org/techniques/T1018) Remote System Discovery
   - SafePay actors enumerate network shares and systems using tools like ShareFinder.ps1 and SharpShares.exe.
   - **IOCs**: Not available in provided reports
   - **Transition**: The discovered systems are used for lateral movement within the network.

9. **Stage 9: Lateral Movement**
   - [T1021](https://attack.mitre.org/techniques/T1021) Remote Services; [T1021.001](https://attack.mitre.org/techniques/T1021/001) Remote Desktop Protocol; [T1021.006](https://attack.mitre.org/techniques/T1021/006) Windows Remote Management; [T1210](https://attack.mitre.org/techniques/T1210) Exploitation of Remote Services
   - SafePay actors move laterally using RDP, PsExec, WinRM, and remote monitoring and management software.
   - **IOCs**: Not available in provided reports
   - **Transition**: The lateral movement allows the actors to establish command and control channels.

10. **Stage 10: Command And Control**
    - [T1071](https://attack.mitre.org/techniques/T1071) Application Layer Protocol; [T1071.002](https://attack.mitre.org/techniques/T1071/002) File Transfer Protocols; [T1219](https://attack.mitre.org/techniques/T1219) Remote Access Tools; [T1219.002](https://attack.mitre.org/techniques/T1219/002) Remote Desktop Software
    - SafePay actors use remote-access tools like ScreenConnect, AnyDesk, and TeamViewer to maintain control over compromised systems.
    - **IOCs**: Not available in provided reports
    - **Transition**: The command and control channels are used to exfiltrate data from the network.

11. **Stage 11: Exfiltration**
    - [T1048](https://attack.mitre.org/techniques/T1048) Exfiltration Over Alternative Protocol; [T1567](https://attack.mitre.org/techniques/T1567) Exfiltration Over Web Service; [T1567.002](https://attack.mitre.org/techniques/T1567/002) Exfiltration to Cloud Storage
    - SafePay actors exfiltrate data using tools like WinSCP, Rclone, FileZilla, OneDrive, and b2.exe.
    - **IOCs**: 88.119.167.239
    - **Transition**: The exfiltrated data is used to demand ransom payments from the victims.

12. **Stage 12: Impact**
    - [T1486](https://attack.mitre.org/techniques/T1486) Data Encrypted for Impact; [T1490](https://attack.mitre.org/techniques/T1490) Inhibit System Recovery; [T1657](https://attack.mitre.org/techniques/T1657) Financial Theft
    - SafePay actors encrypt files using a hybrid scheme of ChaCha20 and RSA, append the .SafePay extension, and demand ransom payments.
    - **IOCs**: 327b8b61eb446cc4f710771e44484f62b804ae3d262b57a56575053e2df67917, 921df888aaabcd828a3723f4c9f5fe8b8379c6b7067d16b2ea10152300417eae
    - **Transition**: The impact stage is followed by defense-impairment activities to prevent recovery.

13. **Stage 13: Defense-Impairment**
    - [T1685](https://attack.mitre.org/techniques/T1685) Disable or Modify Tools
    - SafePay actors disable security software and reset network-attached storage to factory settings.
    - **IOCs**: Not available in provided reports
    - **Transition**: The defense-impairment activities conclude the attack chain.

### 1.2 Attack Flow Summary Table

| Stage | T-Code | Technique Name | Key IOC(s) |
|-------|--------|----------------|------------|
| 1. Reconnaissance | [T1590](https://attack.mitre.org/techniques/T1590), [T1590.005](https://attack.mitre.org/techniques/T1590/005) | Gather Victim Network Information, IP Addresses | 5.255.11.134 |
| 2. Resource Development | [T1584](https://attack.mitre.org/techniques/T1584), [T1587](https://attack.mitre.org/techniques/T1587), [T1587.004](https://attack.mitre.org/techniques/T1587/004), [T1588](https://attack.mitre.org/techniques/T1588), [T1588.006](https://attack.mitre.org/techniques/T1588/006) | Compromise Infrastructure, Develop Capabilities, Exploits, Obtain Capabilities, Vulnerabilities | 5.255.11.134 |
| 3. Initial Access | [T1078](https://attack.mitre.org/techniques/T1078), [T1078.002](https://attack.mitre.org/techniques/T1078/002), [T1078.003](https://attack.mitre.org/techniques/T1078/003), [T1190](https://attack.mitre.org/techniques/T1190), [T1566](https://attack.mitre.org/techniques/T1566) | Valid Accounts, Domain Accounts, Local Accounts, Exploit Public-Facing Application, Phishing | 5.255.11.134 |
| 4. Execution | [T1059](https://attack.mitre.org/techniques/T1059), [T1059.001](https://attack.mitre.org/techniques/T1059/001), [T1059.003](https://attack.mitre.org/techniques/T1059/003) | Command and Scripting Interpreter, PowerShell, Windows Command Shell | Not available in provided reports |
| 5. Persistence | [T1078](https://attack.mitre.org/techniques/T1078), [T1078.003](https://attack.mitre.org/techniques/T1078/003) | Valid Accounts, Local Accounts | Not available in provided reports |
| 6. Privilege Escalation | [T1078](https://attack.mitre.org/techniques/T1078), [T1078.003](https://attack.mitre.org/techniques/T1078/003), [T1134](https://attack.mitre.org/techniques/T1134), [T1134.001](https://attack.mitre.org/techniques/T1134/001) | Valid Accounts, Local Accounts, Access Token Manipulation, Token Impersonation/Theft | Not available in provided reports |
| 7. Stealth | [T1027](https://attack.mitre.org/techniques/T1027), [T1027.002](https://attack.mitre.org/techniques/T1027/002), [T1027.015](https://attack.mitre.org/techniques/T1027/015), [T1070](https://attack.mitre.org/techniques/T1070), [T1070.004](https://attack.mitre.org/techniques/T1070/004), [T1078](https://attack.mitre.org/techniques/T1078), [T1078.002](https://attack.mitre.org/techniques/T1078/002), [T1078.003](https://attack.mitre.org/techniques/T1078/003), [T1679](https://attack.mitre.org/techniques/T1679) | Obfuscated Files or Information, Software Packing, Compression, Indicator Removal, File Deletion, Valid Accounts, Domain Accounts, Local Accounts, Selective Exclusion | Not available in provided reports |
| 8. Discovery | [T1018](https://attack.mitre.org/techniques/T1018) | Remote System Discovery | Not available in provided reports |
| 9. Lateral Movement | [T1021](https://attack.mitre.org/techniques/T1021), [T1021.001](https://attack.mitre.org/techniques/T1021/001), [T1021.006](https://attack.mitre.org/techniques/T1021/006), [T1210](https://attack.mitre.org/techniques/T1210) | Remote Services, Remote Desktop Protocol, Windows Remote Management, Exploitation of Remote Services | Not available in provided reports |
| 10. Command And Control | [T1071](https://attack.mitre.org/techniques/T1071), [T1071.002](https://attack.mitre.org/techniques/T1071/002), [T1219](https://attack.mitre.org/techniques/T1219), [T1219.002](https://attack.mitre.org/techniques/T1219/002) | Application Layer Protocol, File Transfer Protocols, Remote Access Tools, Remote Desktop Software | Not available in provided reports |
| 11. Exfiltration | [T1048](https://attack.mitre.org/techniques/T1048), [T1567](https://attack.mitre.org/techniques/T1567), [T1567.002](https://attack.mitre.org/techniques/T1567/002) | Exfiltration Over Alternative Protocol, Exfiltration Over Web Service, Exfiltration to Cloud Storage | 88.119.167.239 |
| 12. Impact | [T1486](https://attack.mitre.org/techniques/T1486), [T1490](https://attack.mitre.org/techniques/T1490), [T1657](https://attack.mitre.org/techniques/T1657) | Data Encrypted for Impact, Inhibit System Recovery, Financial Theft | 327b8b61eb446cc4f710771e44484f62b804ae3d262b57a56575053e2df67917, 921df888aaabcd828a3723f4c9f5fe8b8379c6b7067d16b2ea10152300417eae |
| 13. Defense-Impairment | [T1685](https://attack.mitre.org/techniques/T1685) | Disable or Modify Tools | Not available in provided reports |