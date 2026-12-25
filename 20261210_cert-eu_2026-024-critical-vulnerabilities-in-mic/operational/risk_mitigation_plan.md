---
### **1. Threat Summary**
An unknown Microsoft IIS Exploiter Group is actively exploiting three critical vulnerabilities (**CVE-2026-142748, CVE-2026-145705, and CVE-2026-105519**) in **IIS/.NET Framework** to achieve remote code execution (RCE), privilege escalation (**T1068**), and credential theft via machine key exposure. The campaign is **Active**, targeting **internet-facing IIS servers hosting ASP.NET applications**, particularly those running **.NET Framework 3.5/4.x on Windows Server 2019/2022**. Highest-risk systems in your estate include **clinical trial management systems (CTMS), research file shares, and Microsoft 365 collaboration repositories** (SharePoint/OneDrive).

---

### **2. Attack Vector Analysis**
| **Attack Phase**       | **Technique Observed**                                                                                     | **Source Reference**                                                                 |
|-------------------------|----------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------|
| Initial Access          | ASP.NET Dynamic Compilation Pipeline Code Injection (**CVE-2026-142748**)                                | [Security Advisory 2026-024](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) |
| Privilege Escalation    | IIS Path Equivalence Bypass (**CVE-2026-105519**) → **T1068 Exploitation for Privilege Escalation**     | [Microsoft Blog](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519) |
| Credential Access       | HTTP.sys HTTP/2/3 Range Request Over-read (**CVE-2026-145705**) → Leak of `web.config` (machine keys)     | [iis2bleed Research](https://iis2bleed.com/)                                      |
| Lateral Movement        | Abuse of stolen machine keys to impersonate application pools in SharePoint/M365                        | Implied by CVE-2026-145705 and OAuth token risks (not explicitly mapped to ATT&CK)   |

---

### **3. Impact Assessment**
#### **Systems at Risk** (from stack summary):
| **System**                     | **Specific Risk from Reporting**                                                                                     |
|----------------------------------|-------------------------------------------------------------------------------------------------------------------|
| **Clinical Trial Management System (CTMS)** | Hosted on IIS/SharePoint; vulnerable to RCE via CVE-2026-142748 and credential theft via machine keys (CVE-2026-145705). |
| **Research File Shares**         | Accessible via IIS; compromised credentials could enable lateral movement into research data.                     |
| **Manufacturing Support Servers** | If bridged to corporate networks, could be targeted for lateral movement after initial IIS compromise.             |
| **Microsoft 365 (SharePoint/Exchange)** | OAuth tokens and SharePoint repositories are at risk of impersonation via leaked machine keys.                   |
| **Engineering Workstations**     | Bridging corporate/GxP networks; compromised workstations could enable OT/ICS lateral movement (low-confidence). |

#### **Potential Business Impact**:
- **Critical**: Compromise of **unblinded clinical trial data** or **preclinical research files**, violating **GDPR/HIPAA/FDA compliance**.
- **High**: Disruption to **drug development timelines** due to exfiltrated IP or supply chain attacks on manufacturing systems.
- **Medium**: Credential theft leading to **third-party supplier breaches** (e.g., CRO/CDMO partners via shared SharePoint).

---

### **4. Technical Indicators**
#### **CVEs Referenced**
| **CVE ID**               | **Affected Product**                          | **CVSS** | **Exploit Status**                     | **Patch Available?** |
|--------------------------|-----------------------------------------------|----------|-----------------------------------------|----------------------|
| CVE-2026-142748          | .NET Framework 3.5/4.6.2–4.8.1 on Windows 10/11, Server 2016–2025 | **9.8**   | PoC published; GreyNoise confirms in-the-wild exploitation | Yes (out-of-band)    |
| CVE-2026-145705          | HTTP.sys on Windows 10/11 (versions 1809–26H2), Server 2019–2025 | **7.5**   | No public PoC; over-read confirmed      | Yes                  |
| CVE-2026-105519          | IIS with ASP.NET Forms authentication on Windows 10/11, Server 2022/2025 | **8.1**   | Active exploitation confirmed           | Yes (out-of-band)    |

#### **MITRE ATT&CK TTPs**
| **Tactic**       | **Technique ID** | **Technique Name**                          | **Observed Usage**                                                                 |
|------------------|------------------|---------------------------------------------|------------------------------------------------------------------------------------|
| Initial Access   | Unmapped         | ASP.NET Dynamic Compilation Pipeline Code Injection (CVE-2026-142748) | Crafted URLs with encoded characters to execute attacker-controlled code.          |
| Privilege Escalation | **T1068**       | Exploitation for Privilege Escalation      | CVE-2026-105519 bypasses application access restrictions to elevate privileges.     |
| Credential Access | Unmapped         | HTTP.sys Over-read (CVE-2026-145705)        | Leaks `web.config` contents, including machine keys for impersonation.             |

#### **Indicators of Compromise**
| **Type**       | **Value**                          | **Context**                                                                                     |
|----------------|------------------------------------|------------------------------------------------------------------------------------------------|
| IPv4 Address   | `139.59.207.218`                   | Likely a scanner/attacker C2 IP; monitor for connections to this IP from compromised IIS servers. |
| URL Pattern    | `http://example.com/../%E2%80%A8`  | Exploitation of **CVE-2026-142748** (initial access).                                          |
| IIS Logs       | Sequence: `404` → `206` for `WEB~1.CON` | Indicates **CVE-2026-145705** exploitation (HTTP/2 over-read).                                |
| Process Signal | Unexpected child processes of `w3wp.exe` with SYSTEM privileges | Suggests **T1068 privilege escalation** via CVE-2026-105519.                                  |

---

### **5. Risk Mitigation Recommendations**
| **Priority**  | **Action**                                                                                     | **Specific Implementation (in Our Stack)**                                                                 | **Addresses (Finding/TTP)**                                                                 | **Owner**          |
|---------------|------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------|--------------------|
| **IMMEDIATE** | Apply Microsoft’s out-of-band updates for **CVE-2026-142748, CVE-2026-145705, and CVE-2026-105519**. | Deploy updates via **Windows Update** or **WSUS** on all IIS servers running **.NET Framework 3.5/4.x**.   | All three CVEs; blocks initial access, privilege escalation, and credential theft.          | IT Operations      |
| **IMMEDIATE** | Disable HTTP/2 and HTTP/3 in IIS to block CVE-2026-145705 over-reads.                          | Edit `applicationHost.config` or use Group Policy to disable protocols: `<protocol name="http2" enabled="false"/>` | CVE-2026-145705; prevents machine key exposure via HTTP/2/3.                                | IT Operations      |
| **IMMEDIATE** | Rotate ASP.NET machine keys, connection strings, and secrets in `web.config`.                  | Use **Microsoft’s guidance** to generate new keys and update all nodes in web farms.                 | CVE-2026-145705; mitigates impersonation attacks via leaked keys.                           | Security Operations |
| **SHORT-TERM**| Hunt for signs of compromise on IIS servers (e.g., web shells, unexpected `w3wp.exe` processes). | Query **EDR (Tier 2, unknown coverage)** for child processes of `w3wp.exe` with elevated privileges.   | T1068 privilege escalation; detect post-exploitation activity.                              | SOC Analysts       |
| **SHORT-TERM**| Deploy decoy credentials in SharePoint/OneDrive research file shares to detect lateral movement.  | Configure **Microsoft Purview** alerts for unauthorized access to decoy files from IIS IPs.           | Credential theft → lateral movement; detects exfiltration attempts.                         | Security Operations |
| **MEDIUM-TERM** | Isolate engineering workstations bridging corporate/GxP networks until patched.                | Segment traffic via **network firewall rules** (e.g., block RDP/SSH from unpatched endpoints).       | Low-confidence lateral movement risk; reduces blast radius to OT systems.                   | IT Operations      |
| **MEDIUM-TERM** | Enable **Privileged Process Integrity** for `w3wp.exe` in EDR (if Tier 2 capability confirmed).   | Configure **EDR (Tier 2, unknown coverage)** to enforce integrity constraints on `w3wp.exe`.         | T1068 privilege escalation; prevents lateral movement via compromised processes.             | SOC Analysts       |

---

### **6. Detection Opportunities**
| **Detection Method**                          | **Tool (from Our Stack)**               | **Query/Rule Logic**                                                                                     | **What It Detects**                                                                                     |
|-----------------------------------------------|-----------------------------------------|------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------|
| IIS Log Analysis for CVE-2026-142748 exploitation | **SIEM (Tier 2, unknown coverage)**     | `LogSource=IIS AND HttpMethod=GET AND UrlContains("/.../" OR "%E2%80%A8")`                              | Unusual URLs indicating **CVE-2026-142748** exploitation attempts.                                      |
| IIS Log Analysis for CVE-2026-145705 over-reads | **SIEM (Tier 2, unknown coverage)**     | `LogSource=IIS AND StatusCode=404 AND ShortName="WEB~1.CON" AND NextRequest_StatusCode=206`              | Sequence of `404 + 206` responses indicating **CVE-2026-145705** exploitation.                          |
| EDR Process Monitoring for T1068 (w3wp.exe)   | **EDR (Tier 2, unknown coverage)**      | `ProcessName="w3wp.exe" AND ParentProcessName!="IIS Worker Process" AND ParentProcessIntegrity!=High`    | Unexpected child processes of `w3wp.exe` with elevated privileges (indicates privilege escalation). |
| M365 Audit Logs for Unauthorized Access       | **Microsoft Purview**                   | `AuditLogEvent=AccessDenied OR AccessGranted AND TargetResource="SharePoint/OneDrive" AND ClientIP IN [IIS_Server_IPs]` | Lateral movement via stolen machine keys (impersonation attacks).                                    |
| **Detection of HTTP/2/3 traffic not feasible** | N/A                                     | N/A                                                                                                   | **GAP**: No tool in stack can detect HTTP/2/3 traffic; rely on protocol disablement as mitigation.     |

---
### **7. Gaps and Uncertainties**
#### **Information Not Addressed**:
- **Third-party exposure**: No confirmation that CRO/CDMO suppliers’ IIS environments are vulnerable.
- **OAuth token theft vectors**: Unclear if stolen machine keys can be used to hijack OAuth flows beyond SharePoint/M365.
- **OT/ICS impact**: Low-confidence risk of lateral movement into manufacturing systems via engineering workstations.

#### **Low Confidence Areas**:
- **Worst-case scenario probability**: Lateral movement into GxP/OT environments is possible but not explicitly confirmed in reporting.
- **EDR/SIEM coverage**: Tier 2 capabilities (e.g., EDR, Sysmon) are assumed; actual deployment/configuration unknown.

#### **Tech Stack Misalignment**:
- **Sysmon**: Not evidenced in stack; cannot detect HTTP/2/3 traffic or process integrity violations without configuration.
- **Email Security Filtering**: Not referenced but could block phishing lures targeting IIS vulnerabilities (low priority).

#### **Recommended Follow-up Intelligence Collection**:
1. Confirm deployment/configuration of **EDR/Sysmon** to validate coverage for `w3wp.exe` monitoring.
2. Assess third-party supplier environments for shared IIS/SharePoint access risks.
3. Validate if **OAuth token theft** is possible via machine key exposure beyond SharePoint/M365.

---

### **8. Source Articles Referenced**
1. [Microsoft Security Advisory 2026-024: Critical Vulnerabilities in Microsoft IIS, .NET Framework, and HTTP.sys](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
   - Primary source for CVEs, exploitation details, and mitigation guidance.
2. [iis2bleed Research: CVE-2026-145705 HTTP.sys Over-read](https://iis2bleed.com/)
   - Technical breakdown of CVE-2026-145705 and detection indicators.
3. [Microsoft Blog: Customer Guidance for CVE-2026-105519](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519)
   - Confirmation of active exploitation for CVE-2026-105519 and privilege escalation risks.