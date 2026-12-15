# KQL Detection Rules (Microsoft Sentinel and Defender)

Retargeted from the Sigma work to KQL for this Microsoft-centric estate. Every query is AI-drafted and unvalidated against live data: run each one in the Sentinel Logs blade or Defender advanced hunting before scheduling it as an analytics rule.
### 1. Exposed or Brute-Forced Credentials Exploitation

**Behaviour detected**: The adversary gains initial access by exploiting exposed or brute-forced credentials, often connecting from IP addresses of the Mullvad VPN service.

**ATT&CK**: T1078 Valid Accounts, T1078.002 Domain Accounts

**Table(s) read**:
- `SigninLogs` (commonly available by default)
- `AADNonInteractiveUserSignInLogs` (commonly available by default)

**Query**
```kql
// Detect sign-ins from Mullvad VPN IP ranges, which may indicate exploitation of exposed or brute-forced credentials
union withsource=SourceTable
(
    SigninLogs,
    AADNonInteractiveUserSignInLogs
)
| where TimeGenerated > ago(30d) // Adjust time range as needed
| extend ipInfo = parse_ipv4(ipaddr)
| join kind=inner (
    ipInfo
    | summarize make_set(ipaddr) by ipInfo
    | where ipInfo has "Mullvad VPN" // Mullvad VPN IP ranges (update with current ranges if available)
) on $left.ipInfo == $right.ipInfo
| project TimeGenerated, UserPrincipalName, AppDisplayName, ResultType, SourceTable, ipaddr
```

**False positives and tuning**:
- Legitimate users connecting through Mullvad VPN for privacy reasons.
- Exclude known legitimate IP addresses or user accounts that use Mullvad VPN.

**Validation**: This is AI-drafted. Run this query in the Sentinel Logs blade over a known-good time range, confirm the expected rows, then schedule as an analytics rule.

### 2. Exploitation of Known Vulnerabilities in Edge Devices

**Behaviour detected**: The adversary exploits known vulnerabilities (CVE-2020-3259, CVE-2023-20269,
CVE-2023-27532, CVE-2024-40711, and CVE-2024-40766) in edge devices and other internet-exposed
systems, partly through automated scripts.

**ATT&CK**: Tactic: TA0008 Lateral Movement; Technique: T1190 Exploit Public-Facing Application

**Table(s) read**:
- `DeviceNetworkEvents` (commonly available by default in Defender for Endpoint)
- `SecurityEvent` (commonly available by default if Windows event logs are forwarded to Sentinel)

**Query**
```kql
// Detect exploitation of known vulnerabilities in edge devices and internet-exposed systems
union withsource=SourceTable
DeviceNetworkEvents,
SecurityEvent
| where SourceTable == "DeviceNetworkEvents"
    // Look for network connections to known vulnerable services or ports associated with the CVEs
    and (DestinationPort == 80 || DestinationPort == 443 || DestinationPort == 22 || DestinationPort == 3389)
    and InitiatingProcessFileName has_any ("curl", "wget", "powershell", "python")
| where SourceTable == "SecurityEvent"
    // Look for successful logins or authentication bypass attempts
    and EventID in (4624, 4768, 4776)
    and LogonType == 10 // Remote interactive logon
| summarize ExploitAttempts = count() by SourceTable, DeviceName, InitiatingProcessFileName, DestinationPort, EventID
| where ExploitAttempts > 3 // Threshold to reduce noise from legitimate traffic
```

**False positives and tuning**:
- Exclude known legitimate administrative tools or scripts used for patching.
- Tune the threshold (currently set to 3) based on environment-specific baseline activity.
- Exclude specific IP addresses or domains that are part of approved patch management processes.

**Validation**: This query is AI-drafted. To validate, run it in the Sentinel Logs blade over a known-good time range, confirm the expected rows (e.g., legitimate patching activities), then schedule as an analytics rule if no unexpected results are observed. Adjust the threshold and exclusions based on your environment's baseline activity.

### 3. Taking Administrative Rights on Existing Accounts

**Behaviour detected**: The adversary takes administrative rights on existing accounts inside the network, relying on built-in administration tools in a living-off-the-land style.

**ATT&CK**:
- Tactic: Privilege Escalation (TA0004)
- Technique: Valid Accounts (T1078.002)

**Table(s) read**: SecurityEvent (commonly available by default if Windows event logs are forwarded to Sentinel).

```kql
SecurityEvent
| where EventID == 4732 // A member was added to a global security group.
   or EventID == 4756 // A member was added to a local group.
   or EventID == 4728 // A member was added to a privileged group.
| extend TargetUser = tostring(parse_json(tostring(Properties)).TargetUserName)
| where isnotempty(TargetUser) and TargetUser != "NT AUTHORITY\\SYSTEM" // Exclude system accounts
| summarize count() by TargetUser, bin(TimeGenerated, 1h), AccountName = tostring(parse_json(tostring(Properties)).SubjectUserName)
| where count_ > 0 // Ensure at least one event occurred
```

**False positives and tuning**:
- Legitimate administrative actions may trigger this rule. Exclude known administrators or service accounts.
- Review the `AccountName` field to ensure it is not a trusted administrator performing routine maintenance.

**Validation**: This query must be run in the Sentinel Logs blade over a known-good time range, confirming the expected rows before scheduling as an analytics rule.

### 4. Creating New Accounts for Persistence

**Behaviour detected**: The adversary creates new accounts inside the network for persistence, relying on built-in administration tools in a living-off-the-land style.

**ATT&CK**:
- Tactic: TA0003 (Persistence)
- Technique: T1136 (Create Account)

**Table(s) read**: `AuditLogs` (commonly available by default if audit logging is enabled for Azure AD).

```kql
// Detect new user account creation in Azure AD, which could indicate adversary persistence
AuditLogs
| where OperationName == "Add user" or OperationName == "Create user"
| extend InitiatedBy = tostring(parse_json(tostring(InitiatedBy)).user.userPrincipalName)
| where isnotempty(InitiatedBy) // Filter out system-generated events without an initiator
| summarize AccountCreatedCount=count() by InitiatedBy, bin(Timestamp, 1d), OperationName
| where AccountCreatedCount > 2 // Adjust threshold based on normal activity in your environment
```

**False positives and tuning**:
- Legitimate administrators creating multiple accounts for new hires or contractors.
- Automated provisioning systems that create user accounts.

To reduce false positives:
- Exclude known administrative accounts responsible for legitimate account creation.
- Adjust the threshold (currently set to > 2) based on normal activity in your environment.

**Validation**: This query is AI-drafted. To validate it, run this in the Sentinel Logs blade over a known-good time range, confirm the expected rows, then schedule as an analytics rule.

### 5. Using Built-in Administration Tools in Living-off-the-Land Style

**Behaviour detected**: The adversary relies on built-in administration tools in a living-off-the-land style, taking administrative rights on existing accounts or creating new accounts.

**ATT&CK**: Tactic: Privilege Escalation (TA0004), Technique: Abuse Elevation Control Mechanism (T1548).

**Table(s) read**: `DeviceProcessEvents` (commonly available by default in Defender for Endpoint).

**Query**
```kql
// Detect use of built-in administration tools with elevated privileges
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName has_any (
    "cmd.exe",
    "powershell.exe",
    "wmic.exe",
    "mshta.exe",
    "reg.exe",
    "net.exe",
    "schtasks.exe"
) and isnotempty(InitiatingProcessIntegrityLevel)
| where InitiatingProcessIntegrityLevel == "High" or InitiatingProcessIntegrityLevel == "System"
| summarize count() by InitiatingProcessFileName, DeviceId
```

**False positives and tuning**:
- Exclude known administrative accounts performing routine tasks.
- Tune the list of built-in administration tools based on organizational norms.
- Exclude specific devices used for administrative purposes.

**Validation**: This is AI-drafted. Run this query in the Sentinel Logs blade or Defender advanced hunting over a known-good time range, confirm the expected rows, then schedule as an analytics rule.

### 6. Running Commands on Remote Hosts with PsExec and Windows Remote Management

**Behaviour detected**: The adversary runs commands on remote hosts using PsExec and Windows Remote Management, as described in the report: "They run commands on remote hosts with PsExec and Windows Remote Management".

**ATT&CK**:
- Tactic: Lateral Movement (TA0008)
- Technique: Command and Scripting Interpreter (T1059.003) - Windows Command Shell
- Technique: Remote Services (T1021.006) - Windows Remote Management

**Table(s) read**: `DeviceProcessEvents` (commonly available by default in Microsoft Defender for Endpoint).

**Query**
```kql
// Detect PsExec and WinRM command execution on remote hosts
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("psexec.exe", "winrm.exe") // PsExec and Windows Remote Management executables
| extend CommandLine = tostring(parse_json(tostring(CommandLine)))
| where CommandLine contains "-u" or CommandLine contains "-h" // Common PsExec flags for remote execution
   or CommandLine contains "winrs" or CommandLine contains "Invoke-Command" // WinRM-related commands
| project Timestamp, DeviceName, FileName, AccountName = tostring(InitiatingProcessAccountName),
           CommandLine, InitiatingProcessFileName = tostring(InitiatingProcessFileName)
```

**False positives and tuning**:
1. Legitimate administrative use of PsExec or WinRM for remote management.
   - Exclude known administrative accounts or devices used for legitimate remote administration.
2. Scripted or automated tasks that use these tools.
   - Review the CommandLine field to identify patterns specific to malicious activity.

**Validation**: This query is AI-drafted and must be run in the Sentinel Logs blade over a known-good time range (e.g., last 30 days) to confirm it returns expected results before scheduling as an analytics rule. Adjust the time range and filters based on your environment's baseline activity.

### 7. Using PowerShell and Windows Command Shell for Commands

**Behaviour detected**: The adversary uses PowerShell and the Windows command shell to run commands, as evidenced by their use of these interpreters in conjunction with other tools like PsExec.

**ATT&CK**:
- Tactic: Execution (TA0002)
- Technique: Command and Scripting Interpreter (T1059)
  - Sub-technique: PowerShell (T1059.001)

**Table(s) read**: `DeviceProcessEvents` (commonly available by default in Microsoft Defender for Endpoint).

**Query**
```kql
// Detects the use of PowerShell and Windows Command Shell to run commands
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "cmd.exe")
| summarize StartTime=make_datetime(min(TimeGenerated)), EndTime=make_datetime(max(TimeGenerated)), EventCount=count() by DeviceId, FileName
| project-away TimeGenerated
```

**False positives and tuning**:
- Legitimate administrative use of PowerShell or cmd.exe may trigger this rule.
  - Exclude known administrative accounts or devices where such usage is expected.
- Scripts or automation tools that use these interpreters legitimately.
  - Add exclusions for specific scripts or paths used by approved tools.

**Validation**: This query is AI-drafted and must be run in the Sentinel Logs blade over a known-good time range to confirm it returns the expected results before scheduling as an analytics rule.

### 8. Enumerating Network Shares with ShareFinder.ps1 and SharpShares.exe

**Behaviour detected**: The adversary enumerates network shares using the ShareFinder.ps1 PowerShell script and SharpShares.exe.

**ATT&CK**:
- Tactic: Discovery (TA0007)
- Technique: Remote System Discovery (T1018)

**Table(s) read**: DeviceProcessEvents (commonly available by default in Defender for Endpoint).

**Query**
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("ShareFinder.ps1", "SharpShares.exe")
| summarize StartTime = min(Timestamp), EndTime = max(Timestamp) by DeviceId, FileName, InitiatingProcessFileName, AccountName
| project-away StartTime, EndTime
```

**False positives and tuning**:
- Legitimate administrators may use these tools for network management.
  - Exclude known administrative accounts or devices where this activity is expected.
- Ensure the query does not trigger on benign PowerShell scripts with similar names.

**Validation**: This is AI-drafted. Run in the Sentinel Logs blade over a known-good time range, confirm the expected rows, then schedule as an analytics rule.

### 9. Privilege Escalation through User Account Control Bypass

**Behaviour detected**: The adversary escalates privileges through a User Account Control bypass and access-token impersonation.

**ATT&CK**: Tactic: Privilege Escalation (TA0004), Technique: Not available in provided reports.

**Table(s) read**: `DeviceProcessEvents` (commonly available by default with Defender for Endpoint).

**Query**
```kql
// Detect UAC bypass through process creation patterns indicative of token impersonation
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe")
| where ProcessCommandLine has_any (
    "/c start mshta vbscript:createobject(""shell.application"").shellexecute(""",
    "runas /user:Administrator cmd /c ",
    "schtasks /create /tn \\Microsoft\\Windows\\UpdateSessionAgent /tr \"cmd.exe /c "
)
| summarize count() by DeviceId, FileName, ProcessCommandLine
```

**False positives and tuning**:
- Exclude known administrative tools or scripts that legitimately use UAC bypass techniques.
- Review the `ProcessCommandLine` patterns to ensure they are not part of approved software deployment processes.

**Validation**: This is AI-drafted. Run this query in the Sentinel Logs blade over a known-good time range, confirm the expected rows, then schedule as an analytics rule.

### 10. Privilege Escalation through Access-Token Impersonation

**Behaviour detected**: The adversary escalates privileges by impersonating access tokens, as part of a broader attack chain involving UAC bypass and disabling security software.

**ATT&CK**:
- Tactic: Privilege Escalation (TA0004)
- Technique: Access Token Manipulation (T1134.001)

**Table(s) read**: `DeviceProcessEvents` (commonly available by default in Defender for Endpoint).

**Query**
```kql
// Detect potential access token impersonation through process execution patterns
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("seclogon.exe", "runas.exe") // Common tools used for token manipulation
| where InitiatingProcessFileName has_any ("cmd.exe", "powershell.exe", "wscript.exe") // Likely command-line execution
| summarize EventCount = count() by DeviceId, AccountName, FileName, InitiatingProcessFileName
| where EventCount > 1 // Multiple attempts may indicate malicious activity
```

**False positives and tuning**:
- Legitimate administrative tasks using `seclogon.exe` or `runas.exe`.
- Exclude known administrative accounts performing routine maintenance.
- Tune the query to focus on unexpected devices or users.

**Validation**: This is AI-drafted. Run this query in the Sentinel Logs blade over a known-good time range, confirm the expected rows, then schedule as an analytics rule.

### 11. Disabling Security Software

**Behaviour detected**: The adversary disables security software, as evidenced by the report stating "They escalate privileges through a User Account Control bypass and access-token impersonation, disable security software".

**ATT&CK**:
- Tactic: Defense Evasion (TA0005)
- Technique: Disable or Modify Tools (T1685)

**Table(s) read**: `DeviceProcessEvents` (commonly available by default in Microsoft Defender for Endpoint).

**Query**
```kql
// Detect processes disabling security software via command line patterns
DeviceProcessEvents
| where ProcessName has_any ("cmd.exe", "powershell.exe")
| where CommandLine has_any (
    "/c sc stop", // Stop service
    "/c net stop", // Net stop service
    "-Command Disable-Service", // PowerShell disable-service command
    "Disable-ItemProperty -Path" // Disable security software properties
)
| where FileName has_any ("msmpeng.exe", "avp.exe", "nortonsecurity.exe") // Common AV processes
| summarize count() by ComputerName, ProcessName, CommandLine, Timestamp
```

**False positives and tuning**:
- Legitimate administrative actions may trigger this rule. Exclude known administrative accounts or specific command lines used for maintenance.
- Review the list of common AV processes and adjust based on the organization's security software.

**Validation**: This query is AI-drafted. Run it in the Sentinel Logs blade over a known-good time range, confirm the expected rows, then schedule as an analytics rule.

### 12. Changing User Passwords to Prevent Legitimate Logins

**Behaviour detected**: The adversary changes user passwords so that legitimate logins fail, preventing authorized access.

**ATT&CK**: Tactic: Privilege Escalation (TA0004), Technique: Modify Registry (T1547)

**Table(s) read**: `AuditLogs` for directory password change events. This telemetry is commonly available by default in Microsoft Sentinel and Defender.

**Query**
```kql
// Detect password changes that could prevent legitimate logins
AuditLogs
| where OperationName == "Reset user password (with or without approval)"
| extend InitiatedBy = tostring(parse_json(tostring(InitiatedBy)).user.userPrincipalName)
| extend TargetUser = tostring(parse_json(tostring(TargetResources[0])).userPrincipalName)
// Filter for cases where the initiator is not the target user
| where InitiatedBy != TargetUser
// Exclude service accounts or automated processes that legitimately change passwords
| where InitiatedBy !startswith "svc_"
| where InitiatedBy !endswith "@onmicrosoft.com" // Not available in provided reports - assuming service accounts often end with this domain
| summarize count() by InitiatedBy, TargetUser, OperationName, TimeGenerated
```

**False positives and tuning**:
1. Legitimate password resets by helpdesk or administrators.
2. Automated processes that reset passwords (e.g., service accounts).
3. Password changes during onboarding/offboarding procedures.

Tuning steps:
- Exclude known legitimate password reset actors (helpdesk, admin teams) from the `InitiatedBy` field.
- Add exceptions for automated processes or service accounts that legitimately change passwords.
- Review and adjust the time window to avoid catching routine maintenance activities.

**Validation**: This query is AI-drafted. To validate it, run in the Sentinel Logs blade over a known-good time range (e.g., last 30 days), confirm the expected rows (password changes by non-target users), then schedule as an analytics rule if results are accurate.

### 13. Hiding Code with Software Packing

**Behaviour detected**: The adversary hides their code using software packing techniques to evade detection.

**ATT&CK**:
- Tactic: Defense Evasion (TA0005)
- Technique: Obfuscated Files or Information (T1027.002)

**Table(s) read**: `DeviceProcessEvents` (commonly available by default in Microsoft Defender for Endpoint).

**Query**
```kql
// Detect processes associated with software packing tools that may be used to hide malicious code
DeviceProcessEvents
| where Timestamp > ago(30d)
| extend ProcessName = tolower(tostring(FileName))
| where ProcessName has_any ("upx", "mpress", "aspack", "fsg", "pecompact", "themida", "vmprotect")
| summarize count() by DeviceId, FileName, InitiatingProcessFileName
```

**False positives and tuning**:
- Legitimate software developers may use packing tools for benign purposes.
  - Exclude known developer machines or specific user accounts that are authorized to use these tools.
- Some security products or legitimate applications might include packed components.
  - Review the list of processes and exclude any that are part of approved software.

**Validation**: This query is AI-drafted. To validate, run it in the Sentinel Logs blade over a known-good time range (e.g., last 30 days) to confirm the expected rows. Adjust the process names or exclusions as needed before scheduling as an analytics rule.

### 14. Dumping Credentials with Mimikatz and dcsync.exe Tool

**Behaviour detected**: The adversary dumps credentials using Mimikatz and a dcsync.exe tool.

**ATT&CK**:
- Tactic: Credential Access (TA0006)
- Technique: OS Credential Dumping (T1003)

**Table(s) read**: DeviceProcessEvents (commonly available by default in Defender for Endpoint).

**Query**
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("mimikatz.exe", "dcsync.exe") // Analyst assumption: these are the exact filenames used
| summarize arg_max(Timestamp, *) by DeviceId, FileName
```

**False positives and tuning**:
- Legitimate use of Mimikatz or dcsync.exe for administrative purposes.
- Exclude known administrative devices or users who have legitimate reasons to run these tools.

**Validation**: This is AI-drafted. Run this query in the Sentinel Logs blade over a known-good time range, confirm the expected rows, then schedule as an analytics rule.

### 15. Enumerating Systems and Validating Credentials with NetExec

**Behaviour detected**: The adversary enumerates systems and validates credentials using NetExec, as confirmed by the report stating "Credentials are dumped with Mimikatz and a dcsync.exe tool, and NetExec is used to enumerate systems and validate credentials."

**ATT&CK**:
- Tactic: Discovery (TA0007)
- Technique: Remote System Discovery (T1018)

**Table(s) read**: `DeviceProcessEvents` (commonly available by default in Microsoft Defender for Endpoint).

**Query**
```kql
// Detect NetExec process execution which is used to enumerate systems and validate credentials
DeviceProcessEvents
| where ProcessName has "netexec" or FileName has "netexec"
| extend CommandLine = iff(isnotempty(CommandLine), CommandLine, "")
| where CommandLine contains "enum" or CommandLine contains "validate" // Analyst assumption: NetExec commands often include these keywords for enumeration and validation
| project TimeGenerated, DeviceId, DeviceName, FileName, ProcessName, AccountName, CommandLine
```

**False positives and tuning**:
- Exclude legitimate administrative use of NetExec by authorized personnel.
- Tune the query to exclude specific users or devices known to perform such activities.

**Validation**: This is AI-drafted. Run this query in the Sentinel Logs blade over a known-good time range, confirm the expected rows, then schedule it as an analytics rule.

### 16. Lateral Movement Using Remote Desktop Protocol, PsExec, WinRM and Remote Monitoring Software

**Behaviour detected**: The adversary uses Remote Desktop Protocol, PsExec, Windows Remote Management (WinRM), and remote monitoring software for lateral movement.

**ATT&CK**:
- Tactic: Lateral Movement
- Techniques:
  - [T1219](https://attack.mitre.org/techniques/T1219) Remote Access Tools
    - [T1219.002](https://attack.mitre.org/techniques/T1219/002) Remote Desktop Software
  - [T1021](https://attack.mitre.org/techniques/T1021) Remote Services
    - [T1021.001](https://attack.mitre.org/techniques/T1021/001) Remote Desktop Protocol

**Table(s) read**:
- `DeviceProcessEvents` (commonly available by default with Defender for Endpoint)
- `SecurityEvent` (commonly available if Windows event logs are forwarded to Sentinel)

**Query**
```kql
// Detect lateral movement using RDP, PsExec, WinRM, and remote monitoring software
union withsource=TableName
(
    // RDP connections (Event ID 4624)
    SecurityEvent
    | where EventID == 4624
    | where LogonType == 10 // Remote Interactive logon
    | extend AccountName = tostring(parse_xml(tostring(LogonProcessName)).LogonProcessName),
              ProcessName = tostring(parse_xml(tostring(NewProcessName)).NewProcessName)
    | where AccountName contains "lsass" or ProcessName contains "mstsc.exe"
    | project TimeGenerated, Computer, AccountName, ProcessName
    | distinct Computer, AccountName, ProcessName,

    // PsExec usage (common process names and command lines)
    DeviceProcessEvents
    | where FileName has_any ("psexec.exe", "PsExec64.exe")
    | extend CommandLine = tostring(parse_xml(tostring(CommandLine)).CommandLine)
    | where CommandLine contains "-u" or CommandLine contains "-p"
    | project TimeGenerated, DeviceName, FileName, AccountName, CommandLine
    | distinct DeviceName, AccountName, CommandLine,

    // WinRM usage (Event ID 91 for WinRM listener and Event ID 82 for WinRM command execution)
    SecurityEvent
    | where EventID in (91, 82)
    | extend ProcessName = tostring(parse_xml(tostring(NewProcessName)).NewProcessName),
              CommandLine = tostring(parse_xml(tostring(CommandLine)).CommandLine)
    | where ProcessName contains "winrm" or CommandLine contains "winrm"
    | project TimeGenerated, Computer, ProcessName, CommandLine
    | distinct Computer, ProcessName, CommandLine,

    // Remote monitoring software (ScreenConnect, AnyDesk, TeamViewer)
    DeviceProcessEvents
    | where FileName has_any ("ScreenConnect.exe", "AnyDesk.exe", "TeamViewer.exe")
    | project TimeGenerated, DeviceName, FileName, AccountName
    | distinct DeviceName, AccountName, FileName
)
| summarize arg_max(TimeGenerated, *) by Computer, AccountName, ProcessName, CommandLine, FileName
```

**False positives and tuning**:
- Exclude known administrative accounts or devices used for legitimate remote management.
- Review the list of allowed remote monitoring software and adjust the query accordingly.
- Tune the query to exclude specific command lines or processes that are part of normal operations.

**Validation**: This is an AI-drafted query. To validate, run it in the Sentinel Logs blade over a known-good time range (e.g., last 7 days) and confirm the expected rows. Adjust the query as needed before scheduling it as an analytics rule.

### 17. Installing Remote-Access Tools for Persistence and Tool Transfer

**Behaviour detected**: The adversary installs remote-access tools such as ScreenConnect, AnyDesk and TeamViewer for persistence and to transfer tooling.

**ATT&CK**:
- Tactic: Persistence (TA0003)
- Technique: Remote Access Software (T1219)

**Table(s) read**: `DeviceProcessEvents` (commonly available by default in Defender for Endpoint).

**Query**
```kql
// Detect installation of ScreenConnect, AnyDesk or TeamViewer remote-access tools
DeviceProcessEvents
| where FileName in~ ("ScreenConnect.exe", "AnyDesk.exe", "TeamViewer.exe")
| where InitiatingProcessFileName == "msiexec.exe" // Assumption: these tools are installed via MSI packages
| summarize StartTime = make_set(StartTime), DeviceId = make_set(DeviceId) by FileName, ProcessCommandLine
| project StartTime, DeviceId, FileName, ProcessCommandLine
```

**False positives and tuning**:
- Legitimate software installations may trigger this rule. Exclude known administrative accounts or devices where these tools are approved.
- Review the `ProcessCommandLine` field to ensure it matches expected installation commands.

**Validation**: This is AI-drafted KQL. Run in the Sentinel Logs blade over a known-good time range, confirm the expected rows, then schedule as an analytics rule.

### 18. Compressing and Staging Data with 7-Zip, WinRAR and Rclone

**Behaviour detected**: The adversary compresses and stages data using 7-Zip, WinRAR and Rclone before exfiltration.

**ATT&CK**:
- Tactic: Exfiltration (TA0010)
- Technique: Data Compressed (T1560.003)

**Table(s) read**: `DeviceProcessEvents` (commonly available by default in Defender for Endpoint).

**Query**
```kql
// Detects processes related to 7-Zip, WinRAR and Rclone that may indicate data compression and staging.
DeviceProcessEvents
| where ProcessCommandLine has "7z" or ProcessCommandLine has "WinRAR" or ProcessCommandLine has "rclone"
| extend ParentProcessName = tostring(split(ParentProcessFileName, "\\")[-1])
| where ParentProcessName != "explorer.exe" // Exclude common parent processes like explorer.exe
| summarize count() by bin(TimeGenerated, 5m), DeviceId, ProcessCommandLine, InitiatingProcessAccountName
```

**False positives and tuning**:
- Exclude known legitimate administrative accounts or processes that use these tools.
- Tune the query to exclude specific devices or users where these tools are used legitimately.

**Validation**: This is AI-drafted. Run this query in the Sentinel Logs blade over a known-good time range, confirm the expected rows, then schedule it as an analytics rule.

### 19. Exfiltrating Data with WinSCP, Rclone, FileZilla, OneDrive and b2.exe

**Behaviour detected**: The adversary exfiltrates data using WinSCP, Rclone, FileZilla, OneDrive and the Backblaze B2 command-line tool b2.exe.

**ATT&CK**:
- Tactic: Exfiltration (TA0010)
- Technique: Application Layer Protocol (T1071.002), Exfiltration Over Alternative Protocol (T1048), Exfiltration to Cloud Storage (T1567.002)

**Table(s) read**: DeviceProcessEvents, DeviceNetworkEvents and OfficeActivity.
DeviceProcessEvents is commonly available by default in Defender for Endpoint.

**Query**
```kql
// Detect process execution of known data exfiltration tools: WinSCP, Rclone, FileZilla, OneDrive and b2.exe (Backblaze B2 command-line tool)
DeviceProcessEvents
| where ProcessName has_any ("winscp.exe", "rclone.exe", "filezilla.exe", "onedrive.exe", "b2.exe")
| extend AccountName = tostring(InitiatingProcessAccountName), AccountDomain = tostring(InitiatingProcessAccountDomain)
| summarize StartTime=make_set(StartTime), InitiatingProcessCommandLine=make_set(InitiatingProcessCommandLine) by DeviceId, AccountName, AccountDomain, ProcessName
| join kind=inner (
    // Detect network connections from these processes to external IP addresses or domains
    DeviceNetworkEvents
    | where InitiatingProcessFileName has_any ("winscp.exe", "rclone.exe", "filezilla.exe", "onedrive.exe", "b2.exe")
    | extend RemoteIP = tostring(RemoteIp), RemoteUrl = tostring(RemoteUrl)
    | summarize NetworkConnections=make_set(RemoteIP), RemoteUrls=make_set(RemoteUrl) by DeviceId, InitiatingProcessFileName
) on DeviceId
| project StartTime, AccountName, AccountDomain, ProcessName, InitiatingProcessCommandLine, NetworkConnections, RemoteUrls
// Detect OneDrive sync activity that might indicate exfiltration
union withsource=SourceTable (
    // Detect OneDrive sync activity
    OfficeActivity
    | where Operation == "FileSyncDownloaded" or Operation == "FileSyncUploaded"
    | extend UserId = tostring(UserId), FileName = tostring(FileName)
    | summarize SyncEvents=make_set(Operation) by DeviceId, UserId, FileName
),
(
    // Detect OneDrive sync activity from the previous query
    DeviceProcessEvents
    | where ProcessName == "onedrive.exe"
    | extend AccountName = tostring(InitiatingProcessAccountName), AccountDomain = tostring(InitiatingProcessAccountDomain)
    | summarize StartTime=make_set(StartTime), InitiatingProcessCommandLine=make_set(InitiatingProcessCommandLine) by DeviceId, AccountName, AccountDomain, ProcessName
)
| project StartTime, AccountName, AccountDomain, ProcessName, InitiatingProcessCommandLine, NetworkConnections, RemoteUrls, SyncEvents, FileName
```

**False positives and tuning**:
- Exclude known legitimate use of these tools (e.g., IT administrators using WinSCP for file transfers).
- Exclude internal IP addresses or domains in the network connections.
- Exclude OneDrive sync activity from trusted users or devices.

**Validation**: This is AI-drafted. Run this query in the Sentinel Logs blade over a known-good time range, confirm the expected rows, then schedule it as an analytics rule.

### 20. Encrypting Files with Hybrid Scheme Combining ChaCha20 and RSA

**Behaviour detected**: The adversary encrypts files using a hybrid scheme that combines the ChaCha20 stream cipher with RSA, choosing full or partial encryption by file type and size, and appends the extension .SafePay.

**ATT&CK**:
- Tactic: [Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486) (TA0040)
- Technique: [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486)

**Table(s) read**: `DeviceFileEvents` (commonly available by default in Microsoft Defender for Endpoint).

**Query**
```kql
// Detect file encryption with .SafePay extension and potential ChaCha20/RSA usage
DeviceFileEvents
| where FileName endswith ".SafePay" // Analyst assumption: .SafePay is the only extension used
| extend ProcessCommandLine = tostring(ProcessCommandLine)
| where ProcessCommandLine contains "Chacha20" or ProcessCommandLine contains "RSA" // Not available in provided reports, but included as likely indicators
| summarize StartTime=make_datetime(min(TimeGenerated)), EndTime=make_datetime(max(TimeGenerated)), FileCount=dcount(FileName), DeviceCount=dcount(DeviceId) by InitiatingProcessFileName, InitiatingProcessAccountName
| where FileCount > 5 // Tuning: Adjust threshold based on environment baseline
```

**False positives and tuning**:
- Legitimate encryption tools using similar algorithms (adjust the command line contains logic or exclude known good processes).
- Backup operations that might use similar file extensions (exclude backup directories or processes).

**Validation**: This query is AI-drafted. Run it in the Sentinel Logs blade over a known-good time range, confirm the expected rows, then schedule as an analytics rule.

### 21. Choosing Full or Partial Encryption by File Type and Size

**Behaviour detected**: The adversary chooses full or partial encryption based on file type and size, as evidenced by the ransomware SafePay encrypting files with a hybrid scheme that combines ChaCha20 stream cipher with RSA.

**ATT&CK**:
- Tactic: Impact (TA0040)
- Technique: Selective Exclusion (T1679)

**Table(s) read**: DeviceFileEvents (commonly available by default in Microsoft Defender for Endpoint).

**Query**
```kql
DeviceFileEvents
| where FileName endswith ".SafePay" // Assumption: The ransomware appends the extension .SafePay to encrypted files.
| summarize count() by DeviceId, FileName, FolderPath
```

**False positives and tuning**:
- Exclude legitimate software that uses similar file extensions for encryption purposes.
- Verify that the detected files are indeed related to malicious activity by checking the context of the events.

**Validation**: This query is AI-drafted. To validate it, run in the Sentinel Logs blade or Defender advanced hunting over a known-good time range, confirm the expected rows, then schedule as an analytics rule.

### 22. Appending .SafePay Extension to Encrypted Files

**Behaviour detected**: The adversary appends the extension `.SafePay` to encrypted files.

**ATT&CK**: Tactic: Impact (TA0040), Technique: Data Encrypted for Impact (T1486).

**Table(s) read**: `DeviceFileEvents` (commonly available by default in Defender for Endpoint).

**Query**
```kql
// Detects file modifications where the .SafePay extension is appended to files
DeviceFileEvents
| where ActionType == "FileModified"
| extend FileExtension = case(
    endswith(FileName, ".SafePay"), ".SafePay",
    endswith(tolower(FileName), ".safePay"), ".SafePay",
    endswith(tolower(FileName), ".safepay"), ".SafePay",
    ""
)
| where isnotempty(FileExtension) and FileExtension == ".SafePay"
| summarize count() by DeviceId, FileName, FilePath
```

**False positives and tuning**:
- Exclude legitimate software that uses the `.SafePay` extension for non-malicious purposes.
- Tune based on known legitimate processes or users that might append this extension.

**Validation**: This query is AI-drafted. Run it in the Sentinel Logs blade over a known-good time range, confirm the expected rows, then schedule as an analytics rule.

### 23. Stopping Volume Shadow Copy Service Before Encryption

**Behaviour detected**: The adversary stops the Volume Shadow Copy Service before encrypting files, as confirmed by the report stating "Before encrypting, the actors stop the Volume Shadow Copy Service and reset network-attached storage that holds backups to factory settings."

**ATT&CK**:
- Tactic: Impact (TA0040)
- Technique: Inhibit System Recovery (T1490)

**Table(s) read**: `DeviceProcessEvents` (commonly available by default in Microsoft Defender for Endpoint).

**Query**
```kql
// Detect stopping of Volume Shadow Copy Service before file encryption activities
DeviceProcessEvents
| where ProcessName has "vssadmin.exe" and CommandLine has "delete shadows"
    or ProcessName has "net.exe" and CommandLine has "stop vss"
| extend Timestamp = TimeGenerated
| join kind=inner (
    DeviceProcessEvents
    | where ProcessName endswith ".SafePay.exe" // Assumption: SafePay is the ransomware executable name
) on $left.DeviceId == $right.DeviceId, $left.Timestamp between ($right.Timestamp .. (1h after $right.Timestamp))
| project TimeGenerated, DeviceName, AccountName, ProcessName, CommandLine
```

**False positives and tuning**:
- Exclude legitimate administrative activities where Volume Shadow Copy Service is stopped for maintenance.
- Tune the time window (currently 1 hour) between stopping VSS and running SafePay to reduce false positives.

**Validation**: This query is AI-drafted. To validate, run it in the Sentinel Logs blade or Defender advanced hunting over a known-good time range, confirm the expected rows, then schedule as an analytics rule if appropriate.

### 24. Resetting Network-Attached Storage to Factory Settings Before Encryption

**Behaviour detected**: The adversary resets network-attached storage that holds backups to factory settings before encrypting files.

**ATT&CK**: Tactic: Impact (TA0040), Technique: Data Destruction (T1485).

**Table(s) read**:
- `DeviceProcessEvents` (Microsoft Defender for Endpoint)
- `SecurityEvent` (Windows Event Logs via Sentinel)

**Query**
```kql
// Detect processes resetting network-attached storage to factory settings before encryption activities
DeviceProcessEvents
| where Timestamp > ago(30d) // Adjust time range as needed
| where FileName in~ ("factoryreset.exe", "nasreset.exe") // Analyst assumption: common reset tools
| where ProcessCommandLine contains "reset" and ProcessCommandLine contains "storage"
| join kind=inner (
    DeviceProcessEvents
    | where Timestamp > ago(30d)
    | where FileName endswith ".SafePay" // Detects the encryption extension mentioned in the report
) on DeviceId, $left.Timestamp < $right.Timestamp and $left.Timestamp > ago(1h) by $right.Timestamp
| project Timestamp, DeviceName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessParentFileName
```

**False positives and tuning**:
- Exclude legitimate administrative activities (e.g., scheduled maintenance scripts).
- Verify that the processes detected are not part of approved backup or storage management tools.
- Tune the time window between reset actions and encryption events to reduce noise.

**Validation**: This query is AI-drafted. Run it in the Sentinel Logs blade over a known-good time range, confirm the expected rows, then schedule as an analytics rule. Adjust the process names and command line patterns based on actual observed behavior in your environment.

### 25. Leaving Ransom Note on Desktop or Root Directory

**Behaviour detected**: The adversary leaves a ransom note on the desktop or in the root directory, pointing victims to a chat portal on a Tor .onion site.

**ATT&CK**: T1486 (Data Encrypted for Impact) - this behaviour is commonly associated with ransomware operations but no specific technique is confirmed.

**Table(s) read**: `DeviceFileEvents` - this table records file creation, modification and deletion events on endpoints. It is available by default in Microsoft Defender for Endpoint.

```kql
// Detects the creation of a ransom note on the desktop or root directory with a .onion reference
DeviceFileEvents
| where ActionType == "FileCreated" // File was created, not modified or deleted
| where FolderPath endswith @"\Desktop\" or FolderPath == @"C:\" // Desktop or root directory
| where FileName has ".txt" or FileName has ".rtf" // Common ransom note file types
| where FileContent contains ".onion" // Contains reference to Tor .onion site
| summarize count() by DeviceId, FolderPath, FileName, FileContent
```

**False positives and tuning**:
- Exclude known legitimate applications or scripts that create files with similar characteristics.
- Review the `FileContent` field for false positives from other file types that might contain ".onion" references.

**Validation**: This query is AI-drafted. Run it in the Sentinel Logs blade over a known-good time range to confirm the expected rows, then schedule as an analytics rule if the results are accurate.

### 26. Demanding Payment in Cryptocurrency and Making Pressure Phone Calls

**Behaviour detected**: The adversary demands payment in cryptocurrency, makes pressure phone calls to victims, and publishes stolen data on its leak site when a victim does not pay.

**ATT&CK**:
- Tactic: Financial Theft (TA0041)
- Technique: Financial Theft (T1657)

**Table(s) read**: DeviceNetworkEvents (commonly available by default in Defender for Endpoint), SecurityEvent (commonly available if Windows event logs are forwarded to Sentinel).

**Query**
```kql
// Detect outbound connections to known adversary IP addresses used for exfiltration or client login panels
DeviceNetworkEvents
| where ActionType == "OutboundConnection"
| where RemoteIp in ("5.255.11.134", "37.10.71.188", "167.235.225.149", "77.37.49.40")
| summarize StartTime=make_datetime(min(TimeGenerated)), EndTime=make_datetime(max(TimeGenerated)), DeviceCount=dcount(DeviceId) by RemoteIp
// Detect phone call events (assuming EventID 600 for outgoing calls in Windows event logs)
SecurityEvent
| where EventID == 600 // Not available in provided reports, assuming this is the event ID for outgoing calls
| extend CallerNumber = tostring(parse_xml(EventData).Data[1].#text) // Not available in provided reports, parsing XML data
| summarize StartTime=make_datetime(min(TimeGenerated)), EndTime=make_datetime(max(TimeGenerated)), DeviceCount=dcount(Computer)
```

**False positives and tuning**:
- Exclude known legitimate IP addresses used for business purposes.
- Verify the EventID 600 is correct for outgoing calls in your environment or adjust accordingly.
- Review the parsed XML data to ensure it correctly extracts phone numbers.

**Validation**: This query is AI-drafted. To validate, run it in the Sentinel Logs blade over a known-good time range, confirm the expected rows (outbound connections to adversary IPs and phone call events), then schedule as an analytics rule if the results are accurate.

### 27. Deleting Ransomware Binary After Encryption

**Behaviour detected**: The adversary deletes the ransomware binary after encryption, specifically targeting files like `1.exe` (SHA-1: `07353237350c35d6dc2c8f143b649cd07c71f62b`) and `locker.dll` (SHA-256: `327b8b61eb446cc4f710771e44484f62b804ae3d262b57a56575053e2df67917`).

**ATT&CK**: T1070 Indicator Removal, T1070.004 File Deletion

**Table(s) read**: `DeviceFileEvents` (commonly available by default in Defender for Endpoint).

**Query**
```kql
// Detect deletion of ransomware binaries after encryption
DeviceFileEvents
| where ActionType == "FileDelete"
| where FileName has_any ("1.exe", "locker.dll")
| where FileHash has_any (
    "07353237350c35d6dc2c8f143b649cd07c71f62b", // SHA-1 of 1.exe
    "327b8b61eb446cc4f710771e44484f62b804ae3d262b57a56575053e2df67917" // SHA-256 of locker.dll
)
| summarize count() by DeviceId, FileName, FileHash, Timestamp
```

**False positives and tuning**:
- Exclude legitimate software uninstallations or cleanup processes.
- Verify that the deleted files are indeed related to ransomware activity (e.g., check for prior encryption events).
- Tune based on known legitimate deletion patterns in your environment.

**Validation**: This query is AI-drafted. Run it in the Sentinel Logs blade over a known-good time range, confirm the expected rows, then schedule as an analytics rule if valid.