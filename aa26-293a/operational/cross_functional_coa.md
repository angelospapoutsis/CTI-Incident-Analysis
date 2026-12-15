## Cross-Functional Course of Action Brief

### 1. Situation Summary
The SafePay ransomware group has been actively targeting critical infrastructure sectors, including pharmaceutical enterprises, since August 2024. This group exploits exposed or brute-forced credentials, phished accounts, and known vulnerabilities in edge devices to gain initial access. Once inside the network, they use living-off-the-land techniques, disable security software, exfiltrate data, and encrypt files with a hybrid scheme combining ChaCha20 and RSA. The group has affected at least 600 victims across multiple continents, including North America, South America, Europe, and Australia. The indicators observed in this advisory were active between November 2024 and August 2026.

### 2. Team Action Mapping

| Team | Required Action | Intelligence Basis | Priority (Immediate / 24hr / 72hr) | Dependency (Waiting on: ... or None) |
|---|---|---|---|---|
| SOC and Incident Response | Monitor for suspicious login attempts from known malicious IPs associated with Mullvad VPN or the IOCs listed. | T1078 Valid Accounts, T1566 Phishing | Immediate | None |
| CTI | Confirm deployment and configuration of Sysmon for enhanced detection capabilities. Investigate third-party access patterns to identify potential entry points for SafePay actors. | Low Confidence Areas: Specific details on the group's zero-day exploitation capabilities. Limited visibility into third-party access and remote monitoring software usage. | 24hr | None |
| Detection Engineering | Implement detection rules for command-line activity involving PsExec or WinRM, and data transfer to known exfiltration IPs. | T1021 Remote Services, T1071 Application Layer Protocol | Immediate | None |
| Threat Hunting | Hunt for files with the .SafePay extension and ransom notes in root directories. Monitor for new or unrecognized accounts and suspicious command-line activity related to PsExec or WinRM. | T1486 Data Encrypted for Impact, T1021 Remote Services | Immediate | None |
| Vulnerability Management | Patch known exploited vulnerabilities in edge devices (CVE-2020-3259, CVE-2023-20269, CVE-2023-27532, CVE-2024-40711, CVE-2024-40766). | CVE-2020-3259, CVE-2023-20269, etc. | Immediate | None |
| Identity Engineering | Enforce multifactor authentication for VPN and privileged accounts using Microsoft Entra ID. Monitor for suspicious login attempts from known malicious IPs. | T1078 Valid Accounts, T1566 Phishing | Immediate | None |
| Network Security | Implement network segmentation to limit lateral movement between research file shares, CTMS, and manufacturing support servers. | T1021 Remote Services | 72hr | SOC and Incident Response containment confirmation |
| OT Security (GxP) | Ensure backups of CTMS, research file shares, and manufacturing support servers are stored offline and encrypted. Monitor for command-line activity involving PsExec or WinRM. | T1490 Inhibit System Recovery, T1021 Remote Services | Immediate | None |
| Legal and Privacy | Prepare for potential regulatory penalties due to data exfiltration of sensitive research or clinical trial data. | High risk of data loss and regulatory penalties. | 72hr | SOC and Incident Response containment confirmation |
| Cyber Leadership | Review the overall security posture and ensure alignment with the recommended mitigation strategies. | Joint Cybersecurity Advisory AA26-293A | 72hr | None |

### 3. Sequencing

1. **SOC and Incident Response**: Monitor for suspicious login attempts from known malicious IPs associated with Mullvad VPN or the IOCs listed.
2. **Detection Engineering**: Implement detection rules for command-line activity involving PsExec or WinRM, and data transfer to known exfiltration IPs.
3. **Threat Hunting**: Hunt for files with the .SafePay extension and ransom notes in root directories. Monitor for new or unrecognized accounts and suspicious command-line activity related to PsExec or WinRM.
4. **Vulnerability Management**: Patch known exploited vulnerabilities in edge devices (CVE-2020-3259, CVE-2023-20269, CVE-2023-27532, CVE-2024-40711, CVE-2024-40766).
5. **Identity Engineering**: Enforce multifactor authentication for VPN and privileged accounts using Microsoft Entra ID. Monitor for suspicious login attempts from known malicious IPs.
6. **OT Security (GxP)**: Ensure backups of CTMS, research file shares, and manufacturing support servers are stored offline and encrypted. Monitor for command-line activity involving PsExec or WinRM.
7. **Network Security**: Implement network segmentation to limit lateral movement between research file shares, CTMS, and manufacturing support servers.
8. **Legal and Privacy**: Prepare for potential regulatory penalties due to data exfiltration of sensitive research or clinical trial data.
9. **Cyber Leadership**: Review the overall security posture and ensure alignment with the recommended mitigation strategies.
10. **CTI**: Confirm deployment and configuration of Sysmon for enhanced detection capabilities. Investigate third-party access patterns to identify potential entry points for SafePay actors.

### 4. Shared Indicators

| Indicator | Type | All Teams: Monitor For |
|---|---|---|
| file SHA-256: 327b8b61eb446cc4f710771e44484f62b804ae3d262b57a56575053e2df67917 | File Hash | Locker.dll, encryption component. |
| file SHA-256: 921df888aaabcd828a3723f4c9f5fe8b8379c6b7067d16b2ea10152300417eae | File Hash | Soc.dll, command-and-control communication. |
| ipv4-addr: 5.255.11.134 | IP Address | Exfiltration IP address. |
| ipv4-addr: 37.10.71.188 | IP Address | Exfiltration IP address. |
| ipv4-addr: 167.235.225.149 | IP Address | Client login panel IP address. |
| ipv4-addr: 77.37.49.40 | IP Address | Seen in victim intrusions. |
| ipv4-addr: 88.119.167.239 | IP Address | Command-and-control server IP address. |

### 5. Open Items

| Item | Owner | Required By |
|---|---|---|
| Confirm deployment and configuration of Sysmon for enhanced detection capabilities. Investigate third-party access patterns to identify potential entry points for SafePay actors. | CTI | 24hr |
| Implement network segmentation to limit lateral movement between research file shares, CTMS, and manufacturing support servers. | Network Security | 72hr (Waiting on SOC and Incident Response containment confirmation) |
| Prepare for potential regulatory penalties due to data exfiltration of sensitive research or clinical trial data. | Legal and Privacy | 72hr (Waiting on SOC and Incident Response containment confirmation) |
| Review the overall security posture and ensure alignment with the recommended mitigation strategies. | Cyber Leadership | 72hr |