## 1. Summary of Threat Activity
1. **Threat Actor**: SafePay Ransomware Group
2. **Campaign or Attack Name**: Not available in provided reports
3. **Targeted Sectors/Industries**: Critical infrastructure sectors across North America, South America, Europe and Australia.
4. **Reported Objective**: Data exfiltration, ransomware deployment, financial theft through cryptocurrency demands.
5. **MITRE ATT&CK Tactics & Techniques**:
   - Initial Access: T1078 Valid Accounts, T1078.002 Domain Accounts, T1566 Phishing, T1190 Exploit Public-Facing Application
   - Execution: T1059 Command and Scripting Interpreter, T1059.001 PowerShell, T1059.003 Windows Command Shell, T1021.006 Windows Remote Management
   - Privilege Escalation: T1134 Access Token Manipulation, T1134.001 Token Impersonation/Theft
   - Defense Evasion: T1078 Valid Accounts, T1078.002 Domain Accounts, T1685 Disable or Modify Tools, T1027 Obfuscated Files or Information, T1027.002 Software Packing, T1027.015 Compression
   - Discovery: T1018 Remote System Discovery
   - Lateral Movement: T1219 Remote Access Tools, T1219.002 Remote Desktop Software, T1021 Remote Services, T1021.001 Remote Desktop Protocol
   - Command and Control: T1071 Application Layer Protocol, T1071.002 File Transfer Protocols, T1048 Exfiltration Over Alternative Protocol, T1567 Exfiltration Over Web Service, T1567.002 Exfiltration to Cloud Storage
   - Impact: T1486 Data Encrypted for Impact, T1490 Inhibit System Recovery, T1657 Financial Theft
   - Stealth: T1070 Indicator Removal, T1070.004 File Deletion, T1679 Selective Exclusion

6. **Tools, Malware, or Frameworks Used**:
   - SafePay Ransomware (SHA-1: 07353237350c35d6dc2c8f143b649cd07c71f62b)
   - Mimikatz
   - dcsync.exe
   - NetExec
   - PsExec
   - Windows Remote Management (WinRM)
   - PowerShell (ShareFinder.ps1, SharpShares.exe)
   - 7-Zip, WinRAR, Rclone for data compression and staging
   - WinSCP, FileZilla, OneDrive, b2.exe for exfiltration

7. **Relevant CVEs**:
   - CVE-2020-3259 (Exposure of sensitive information)
   - CVE-2023-20269 (Authentication bypass through an alternate path)
   - CVE-2023-27532 (Missing authentication for a critical function)
   - CVE-2024-40711 (Deserialization of untrusted data)
   - CVE-2024-40766 (Improper access control)

## 2. Attack Procedures (Emulation Steps)

### Behaviour: Exposed or Brute-Forced Credentials Exploitation
- **Tactic**: Initial Access
- **Technique ID and Name**: T1078 Valid Accounts, T1078.002 Domain Accounts
- **Procedure Description**: The adversary gains initial access by exploiting exposed or brute-forced credentials.
- **Emulation Plan**:
  - Use Atomic Red Team test `T1078` to simulate credential exploitation.
  - Preconditions: A vulnerable system with exposed or weak credentials.
  - Safe illustrative payload: Simulate brute-force attempts on a lab environment using tools like Hydra (with safe, non-destructive settings).
- **Environment Considerations**: Ensure the lab environment has no production data and is isolated from the main network.

### Behaviour: Phished Accounts Exploitation
- **Tactic**: Initial Access
- **Technique ID and Name**: T1566 Phishing
- **Procedure Description**: The adversary gains initial access by exploiting phished accounts.
- **Emulation Plan**:
  - Use Caldera ability `phishing` to simulate a phishing campaign.
  - Preconditions: A test email account and a controlled phishing simulation tool.
  - Safe illustrative payload: Send a mock phishing email with a benign link to a lab environment.
- **Environment Considerations**: Ensure recipients are aware of the simulation and do not interact with real credentials.

### Behaviour: VPN Access Exploitation
- **Tactic**: Lateral Movement
- **Technique ID and Name**: T1210 Exploitation of Remote Services, T1590 Gather Victim Network Information, T1590.005 IP Addresses, T1584 Compromise Infrastructure, T1587 Develop Capabilities, T1587.004 Exploits, T1588 Obtain Capabilities, T1588.006 Vulnerabilities
- **Procedure Description**: The adversary gains initial access by exploiting VPN access.
- **Emulation Plan**:
  - Use Atomic Red Team test `T1210` to simulate VPN exploitation.
  - Preconditions: A vulnerable VPN server in the lab environment.
  - Safe illustrative payload: Simulate an exploit against a known vulnerability in the VPN software (e.g., CVE-2024-40766).
- **Environment Considerations**: Ensure the VPN server is isolated and does not contain sensitive data.

### Behaviour: Exploitation of Known Vulnerabilities in Edge Devices
- **Tactic**: Initial Access
- **Technique ID and Name**: T1190 Exploit Public-Facing Application
- **Procedure Description**: The adversary exploits known vulnerabilities in edge devices and other internet-exposed systems, partly through automated scripts.
- **Emulation Plan**:
  - Use Caldera ability `exploit_public_facing_application` to simulate the exploitation of a known vulnerability (e.g., CVE-2024-40711).
  - Preconditions: A vulnerable edge device in the lab environment.
  - Safe illustrative payload: Simulate an exploit against a known vulnerability in the edge device software.
- **Environment Considerations**: Ensure the edge device is isolated and does not contain sensitive data.

### Behaviour: Running Commands on Remote Hosts with PsExec and Windows Remote Management
- **Tactic**: Execution
- **Technique ID and Name**: T1059.003 Windows Command Shell, T1021.006 Windows Remote Management
- **Procedure Description**: The adversary runs commands on remote hosts using PsExec and Windows Remote Management.
- **Emulation Plan**:
  - Use Atomic Red Team test `T1059.003` to simulate command execution via PsExec.
  - Preconditions: A lab environment with multiple Windows hosts and PsExec installed.
  - Safe illustrative payload: Run a benign command (e.g., `whoami`) on a remote host using PsExec.
- **Environment Considerations**: Ensure the lab environment is isolated and does not contain sensitive data.

### Behaviour: Using PowerShell and Windows Command Shell for Commands
- **Tactic**: Execution
- **Technique ID and Name**: T1059 Command and Scripting Interpreter, T1059.001 PowerShell
- **Procedure Description**: The adversary uses PowerShell and the Windows command shell to run commands.
- **Emulation Plan**:
  - Use Atomic Red Team test `T1059.001` to simulate PowerShell command execution.
  - Preconditions: A lab environment with PowerShell installed.
  - Safe illustrative payload: Run a benign PowerShell script (e.g., `Get-Process`) in the lab environment.
- **Environment Considerations**: Ensure the lab environment is isolated and does not contain sensitive data.

### Behaviour: Enumerating Systems and Validating Credentials with NetExec
- **Tactic**: Discovery
- **Technique ID and Name**: T1018 Remote System Discovery
- **Procedure Description**: The adversary enumerates systems and validates credentials using NetExec.
- **Emulation Plan**:
  - Use Caldera ability `remote_system_discovery` to simulate system enumeration.
  - Preconditions: A lab environment with multiple Windows hosts and NetExec installed.
  - Safe illustrative payload: Run a benign command (e.g., `nmap`) to enumerate systems in the lab environment.
- **Environment Considerations**: Ensure the lab environment is isolated and does not contain sensitive data.

### Behaviour: Lateral Movement Using Remote Desktop Protocol, PsExec, WinRM and Remote Monitoring Software
- **Tactic**: Command and Control
- **Technique ID and Name**: T1219 Remote Access Tools, T1219.002 Remote Desktop Software, T1021 Remote Services, T1021.001 Remote Desktop Protocol
- **Procedure Description**: The adversary uses Remote Desktop Protocol, PsExec, WinRM and remote monitoring software for lateral movement.
- **Emulation Plan**:
  - Use Atomic Red Team test `T1219.002` to simulate lateral movement via Remote Desktop Protocol.
  - Preconditions: A lab environment with multiple Windows hosts and Remote Desktop enabled.
  - Safe illustrative payload: Connect to a remote host using Remote Desktop in the lab environment.
- **Environment Considerations**: Ensure the lab environment is isolated and does not contain sensitive data.

### Behaviour: Exfiltrating Data with WinSCP, Rclone, FileZilla, OneDrive and b2.exe
- **Tactic**: Command and Control
- **Technique ID and Name**: T1071 Application Layer Protocol, T1071.002 File Transfer Protocols, T1048 Exfiltration Over Alternative Protocol, T1567 Exfiltration Over Web Service, T1567.002 Exfiltration to Cloud Storage
- **Procedure Description**: The adversary exfiltrates data using WinSCP, Rclone, FileZilla, OneDrive and the Backblaze B2 command-line tool b2.exe.
- **Emulation Plan**:
  - Use Caldera ability `exfiltration_over_web_service` to simulate data exfiltration.
  - Preconditions: A lab environment with internet access and the listed tools installed.
  - Safe illustrative payload: Transfer a benign file (e.g., a text document) using one of the listed tools in the lab environment.
- **Environment Considerations**: Ensure the lab environment is isolated and does not contain sensitive data.

### Behaviour: Encrypting Files with Hybrid Scheme Combining ChaCha20 and RSA
- **Tactic**: Impact
- **Technique ID and Name**: T1486 Data Encrypted for Impact
- **Procedure Description**: The adversary encrypts files using a hybrid scheme that combines the ChaCha20 stream cipher with RSA.
- **Emulation Plan**:
  - Use Atomic Red Team test `T1486` to simulate file encryption.
  - Preconditions: A lab environment with sample files and encryption tools.
  - Safe illustrative payload: Encrypt a benign file (e.g., a text document) using a safe encryption tool in the lab environment.
- **Environment Considerations**: Ensure the lab environment is isolated and does not contain sensitive data.

### Behaviour: Stopping Volume Shadow Copy Service Before Encryption
- **Tactic**: Impact
- **Technique ID and Name**: T1490 Inhibit System Recovery
- **Procedure Description**: The adversary stops the Volume Shadow Copy Service before encrypting files.
- **Emulation Plan**:
  - Use Caldera ability `inhibit_system_recovery` to simulate stopping the Volume Shadow Copy Service.
  - Preconditions: A lab environment with Windows hosts and administrative access.
  - Safe illustrative payload: Stop the Volume Shadow Copy Service using a benign command (e.g., `net stop vss`) in the lab environment.
- **Environment Considerations**: Ensure the lab environment is isolated and does not contain sensitive data.

### Behaviour: Deleting Ransomware Binary After Encryption
- **Tactic**: Stealth
- **Technique ID and Name**: T1070 Indicator Removal, T1070.004 File Deletion
- **Procedure Description**: The adversary may delete the ransomware binary after encryption.
- **Emulation Plan**:
  - Use Atomic Red Team test `T1070.004` to simulate file deletion.
  - Preconditions: A lab environment with sample files and administrative access.
  - Safe illustrative payload: Delete a benign file (e.g., a text document) using a safe command in the lab environment.
- **Environment Considerations**: Ensure the lab environment is isolated and does not contain sensitive data.

## 3. Detection Opportunities
1. **Log Sources and Event IDs**:
   - Windows Event Logs (Security, System)
   - PowerShell logs (Script Block Logging, Module Logging)
   - Network traffic logs (firewall, proxy, IDS/IPS)

2. **Telemetry Requirements**:
   - Command-line execution logs
   - Process creation events
   - Network connection logs

3. **Known Sigma Rules or Detection Samples**:
   - Sigma rule for PowerShell command execution
   - Sigma rule for PsExec usage
   - Sigma rule for data exfiltration via WinSCP, Rclone, FileZilla, OneDrive, b2.exe

4. **Blind spots or evasions observed**:
   - Use of living-off-the-land binaries (LOLBins) to evade detection.
   - Obfuscated PowerShell commands to bypass logging.

## 4. Purple Team Collaboration Opportunities
1. **Techniques that benefit from validation**:
   - T1078 Valid Accounts, T1566 Phishing, T1190 Exploit Public-Facing Application, T1219 Remote Access Tools

2. **Coordinated tests to tune detections or validate response**:
   - Simulate phishing campaigns and measure detection and response times.
   - Test the effectiveness of network segmentation in preventing lateral movement.

3. **Suggested KPIs (dwell time, detection latency, alert-to-investigation timing)**:
   - Dwell time: Time from initial access to detection.
   - Detection latency: Time from technique execution to alert generation.
   - Alert-to-investigation timing: Time from alert generation to investigation initiation.

## 5. Mitigations and Hardening
1. **Mitigations aligned to MITRE M-codes**:
   - **M1026**: Privileged Account Management (to mitigate T1078 Valid Accounts, T1219 Remote Access Tools)
   - **M1032**: Multi-factor Authentication (to mitigate T1566 Phishing, T1190 Exploit Public-Facing Application)
   - **M1040**: Behavior Prevention on Endpoint (to mitigate T1078 Valid Accounts, T1219 Remote Access Tools)
   - **M1049**: Antivirus/Antimalware (to mitigate T1566 Phishing, T1078 Valid Accounts)
   - **M1053**: Data Backup (to mitigate T1486 Data Encrypted for Impact, T1490 Inhibit System Recovery)