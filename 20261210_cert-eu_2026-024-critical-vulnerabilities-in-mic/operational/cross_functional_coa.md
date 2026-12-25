## **Cross-Functional Course of Action Brief**

---

### **1. Situation Summary**
A global threat actor is actively exploiting three critical vulnerabilities in Microsoft IIS and .NET Framework (CVE-2026-142748, CVE-2026-145705, and CVE-2026-105519) to gain remote code execution, steal credentials via machine keys, and escalate privileges on internet-facing servers. These vulnerabilities affect IIS/.NET Framework systems across Windows Server 2016–2025, including clinical trial management (CTMS), research file shares, SharePoint repositories, and engineering workstations bridging corporate/GxP networks.

**Confirmed actions so far:**
- Microsoft has released out-of-band patches for all three CVEs.
- GreyNoise and VulnCheck confirm in-the-wild exploitation of CVE-2026-142748 and CVE-2026-105519.
- Leaked machine keys from CVE-2026-145705 could enable impersonation attacks on SharePoint/M365.

**Still being assessed:**
- Whether third-party suppliers (CRO/CDMO) share vulnerable IIS/SharePoint environments with the enterprise.
- The full extent of lateral movement risk to OT/GxP systems via compromised engineering workstations.

---
### **2. Team Action Mapping**

| **Team**                     | **Required Action**                                                                                                                                                                                                 | **Intelligence Basis**                                                                                                                                                                                                 | **Priority**       | **Dependency**                                                                                     |
|------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------|----------------------------------------------------------------------------------------------------|
| **SOC and Incident Response** | Deploy the Microsoft out-of-band patches for CVE-2026-142748, CVE-2026-145705, and CVE-2026-105519 across all IIS servers running .NET Framework 3.5/4.x (Windows Server 2016–2025). Verify patch success via Windows Update logs. | Microsoft Advisory; GreyNoise confirms active exploitation of CVE-2026-142748 and CVE-2026-105519.                                                                                                      | Immediate          | None                                                                                               |
| **SOC and Incident Response** | Disable HTTP/2 and HTTP/3 in IIS via `applicationHost.config` or Group Policy to block CVE-2026-145705 over-reads. Reboot servers after changes.                                                             | iis2bleed Research; HTTP/2/3 enables the vulnerability.                                                                                                                                                     | Immediate          | None                                                                                               |
| **SOC and Incident Response** | Rotate ASP.NET machine keys, connection strings, and secrets in `web.config` for all IIS servers patched in Step 1. Use Microsoft’s guidance to generate new keys and deploy across web farms.                          | CERT-EU; leaked keys remain usable until rotated.                                                                                                                                                           | Immediate          | Waiting on SOC patch confirmation (Step 1)                                                      |
| **SOC and Incident Response** | Hunt for signs of compromise: Query EDR/SIEM for unexpected child processes of `w3wp.exe` with elevated privileges or connections to `139.59.207.218`.                                                                   | MITRE ATT&CK T1068; GreyNoise IOCs; SOC Risk Mitigation Plan.                                                                                                                                               | 24hr               | Waiting on EDR/SIEM query confirmation (Detection Engineering)                                    |
| **CTI**                      | Update threat intelligence feeds with confirmed IOCs (`ipv4-addr: 139.59.207.218`, `url: http://example.com/../%E2%80%A8`) and detection rules for IIS logs (e.g., `404 → 206` responses to `WEB~1.CON`).                     | iis2bleed Research; SOC Risk Mitigation Plan.                                                                                                                                                           | Immediate          | None                                                                                               |
| **Detection Engineering**     | Deploy SIEM/SOAR rules to detect: (1) IIS logs with URLs containing `/.../` or `%E2%80%A8` (CVE-2026-142748), and (2) sequences of `404 → 206` responses for `WEB~1.CON` (CVE-2026-145705).                          | SOC Risk Mitigation Plan; iis2bleed Research.                                                                                                                                                           | Immediate          | None                                                                                               |
| **Detection Engineering**     | Confirm EDR/Sysmon coverage for `w3wp.exe` process integrity monitoring (e.g., unexpected child processes with elevated privileges) and share findings with SOC.                                                     | MITRE ATT&CK T1068; SOC Risk Mitigation Plan.                                                                                                                                                           | 24hr               | None                                                                                               |
| **Threat Hunting**            | Correlate EDR/SIEM data to identify lateral movement from IIS servers to SharePoint/OneDrive research file shares (e.g., unauthorized access from patched but compromised IPs).                                | SOC Risk Mitigation Plan; CVE-2026-145705 machine key exposure.                                                                                                                                        | 72hr               | Waiting on SOC compromise confirmation (Step 3)                                                  |
| **Vulnerability Management** | Audit all IIS servers for unsupported Windows versions (e.g., Server 2012/2012 R2) and isolate or decommission them per CERT-EU guidance.                                                                     | Microsoft Advisory; CERT-EU recommends isolating EOL systems.                                                                                                                                               | Immediate          | None                                                                                               |
| **Identity Engineering**      | Deploy decoy credentials in SharePoint/OneDrive research file shares to detect lateral movement via stolen machine keys (monitor for unauthorized access from IIS server IPs).                                | SOC Risk Mitigation Plan; CVE-2026-145705 credential theft.                                                                                                                                            | 24hr               | None                                                                                               |
| **Network Security**          | Segment traffic between engineering workstations and corporate/GxP networks via firewall rules (e.g., block RDP/SSH from unpatched endpoints) until patches are applied.                                         | SOC Risk Mitigation Plan; low-confidence lateral movement risk to OT systems.                                                                                                                           | 72hr               | Waiting on patch confirmation for engineering workstations (SOC)                                  |
| **OT Security (GxP)**         | Validate that engineering workstations are not bridged to OT networks and confirm no shared credentials with IIS servers. Escalate any findings to Network Security.                                                      | SOC Risk Mitigation Plan; low-confidence risk of lateral movement into GxP/OT.                                                                                                                           | 72hr               | Waiting on Network Security segmentation (Step 8)                                                |
| **Legal and Privacy**         | Assess GDPR/HIPAA/FDA compliance risks for unblinded clinical trial data or preclinical research files if compromised, and prepare incident response communications with Cyber Leadership.                          | SOC Risk Mitigation Plan; potential business impact on drug development timelines.                                                                                                                       | 72hr               | Waiting on SOC compromise confirmation (Step 3)                                                  |
| **Cyber Leadership**          | Escalate to executive leadership with risk assessment for clinical trial data, research IP, and supply chain dependencies (e.g., CRO/CDMO partners). Align on communication strategy with Legal.                          | SOC Risk Mitigation Plan; potential business impact on compliance and timelines.                                                                                                                           | 72hr               | Waiting on Legal/Privacy assessment (Step 10)                                                   |

---

### **3. Sequencing**
1. **SOC and Incident Response**: Deploy Microsoft out-of-band patches for CVE-2026-142748, CVE-2026-145705, and CVE-2026-105519 across all IIS servers running .NET Framework 3.5/4.x.
   *Dependency*: None.

2. **Vulnerability Management**: Audit and isolate/decommission unsupported Windows versions (e.g., Server 2012/2012 R2).
   *Dependency*: None.

3. **SOC and Incident Response**: Disable HTTP/2 and HTTP/3 in IIS via `applicationHost.config` or Group Policy.
   *Dependency*: None.

4. **Detection Engineering**: Deploy SIEM/SOAR rules for CVE-2026-142748 (URL patterns) and CVE-2026-145705 (`404 → 206` responses).
   *Dependency*: None.

5. **CTI**: Update threat intelligence feeds with confirmed IOCs.
   *Dependency*: None.

6. **SOC and Incident Response**: Rotate ASP.NET machine keys, connection strings, and secrets in `web.config`.
   *Dependency*: Waiting on SOC patch confirmation (Step 1).

7. **Detection Engineering**: Confirm EDR/Sysmon coverage for `w3wp.exe` process integrity monitoring.
   *Dependency*: None.

8. **Network Security**: Segment traffic between engineering workstations and corporate/GxP networks via firewall rules.
   *Dependency*: Waiting on SOC patch confirmation for engineering workstations (Step 1).

9. **Threat Hunting**: Correlate EDR/SIEM data to identify lateral movement from IIS servers to SharePoint/OneDrive.
   *Dependency*: Waiting on SOC compromise confirmation (Step 6).

10. **Identity Engineering**: Deploy decoy credentials in SharePoint/OneDrive research file shares.
    *Dependency*: None.

11. **OT Security (GxP)**: Validate engineering workstations are not bridged to OT networks and confirm no shared credentials with IIS servers.
    *Dependency*: Waiting on Network Security segmentation (Step 8).

12. **Legal and Privacy**: Assess GDPR/HIPAA/FDA compliance risks for compromised data.
    *Dependency*: Waiting on SOC compromise confirmation (Step 6).

13. **Cyber Leadership**: Escalate to executive leadership with risk assessment and align on communication strategy.
    *Dependency*: Waiting on Legal/Privacy assessment (Step 12).

---

### **4. Shared Indicators**
| **Indicator**                          | **Type**       | **All Teams: Monitor For**                                                                                     |
|-----------------------------------------|----------------|---------------------------------------------------------------------------------------------------------------|
| `ipv4-addr: 139.59.207.218`             | IPv4 Address   | Connections from IIS servers to this IP (likely attacker C2).                                               |
| `url: http://example.com/../%E2%80%A8`    | URL            | Exploitation attempts targeting CVE-2026-142748 in IIS logs.                                                 |

---
### **5. Open Items**
| **Item**                                                                                     | **Owner**               | **Required By**       |
|---------------------------------------------------------------------------------------------|--------------------------|-----------------------|
| Confirm EDR/Sysmon coverage for `w3wp.exe` process integrity monitoring and share findings with SOC. | Detection Engineering    | 2026-12-15            |
| Assess third-party supplier (CRO/CDMO) IIS/SharePoint environments for shared vulnerabilities.   | CTI                     | 2026-12-17            |
| Validate if OAuth token theft is possible beyond SharePoint/M365 via machine key exposure.     | Identity Engineering     | 2026-12-18            |
| Escalate findings on engineering workstation bridging to OT networks to Cyber Leadership.      | OT Security (GxP)       | 2026-12-20            |