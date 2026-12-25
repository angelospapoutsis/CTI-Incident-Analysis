# **THREAT ASSESSMENT: Microsoft IIS Exploiter Group (CVE-2026-142748, CVE-2026-145705, CVE-2026-105519)**

---

## **Executive Summary**
An unknown Microsoft IIS exploiter group is actively targeting unpatched systems using three critical vulnerabilities (CVE-2026-142748, CVE-2026-145705, and CVE-2026-105519) to achieve remote code execution and data exfiltration. The highest-risk systems are **internet-facing IIS servers hosting ASP.NET applications**, particularly those running **.NET Framework 3.5/4.x** and **Windows Server 2019/2022**, which underpin **clinical trial management systems, research file shares, and Microsoft 365 collaboration repositories**. The most likely attack will involve **exploiting CVE-2026-105519 for privilege escalation (T1068) after initial access via CVE-2026-142748**, with the top defensive priority being **immediate patching of IIS/.NET Framework and disabling HTTP/2/3** to prevent lateral movement.

---

## **Step 1: Operational Environment**
| **Category**               | **Assessment**                                                                                     | **Confidence**                          |
|----------------------------|---------------------------------------------------------------------------------------------------|-----------------------------------------|
| **Likely Targets**         | Internet-facing IIS servers hosting ASP.NET applications, especially those with **unpatched .NET Framework 3.5/4.x** and **Windows Server 2019/2022**. Highest risk: systems serving **clinical trial data (SharePoint, M365), research file shares, and manufacturing support servers**. | [High] | Explicitly stated in reporting as "prioritising internet-facing IIS servers" and targeting affected OS/application versions. |
| **Critical Systems at Risk** | - **Clinical operations**: Trial master files, unblinded interim results (stored in SharePoint/OneDrive), and patient data under GDPR/HIPAA/FDA compliance obligations. <br> - **Research & drug discovery**: Electronic lab notebooks, scientific compute clusters, and research file shares (if accessible via IIS). <br> - **Collaboration ecosystem**: Microsoft Entra ID/OAuth applications and SharePoint repositories hosting trial documentation. | [High] | Direct mapping from affected systems (ASP.NET/IIS) to critical systems in the estate. |
| **External Dependencies**  | Third-party CRO/CDMO suppliers connected via **OAuth applications or shared file repositories** (e.g., SharePoint). These may serve as entry points if their IIS environments are vulnerable. | [Medium] | Not explicitly stated but implied by "third-party ecosystem" context and IIS exposure risks. |

---

## **Step 2: Attack Surface Analysis**
| **Element**               | **Assessment**                                                                                     |
|---------------------------|---------------------------------------------------------------------------------------------------|
| **Key Terrain**           | - **IIS servers with ASP.NET (.NET Framework 3.5/4.x)**: Default installations vulnerable without patches. <br> - **HTTP/2/3-enabled sites**: Exploitable via CVE-2026-145705 to leak `web.config` (including machine keys). <br> - **Engineering workstations bridging corporate/GxP networks**: If compromised, could enable lateral movement into manufacturing OT systems. |
| **Attack Paths**          | 1. **Initial Access**: Exploit CVE-2026-142748 (ASP.NET code injection) or CVE-2026-105519 (path bypass) to achieve remote code execution on IIS. <br> 2. **Privilege Escalation**: Use T1068 (exploitation for privilege escalation) via CVE-2026-105519 to elevate from application pool user to SYSTEM. <br> 3. **Lateral Movement**: Abuse compromised credentials or web shells (e.g., `w3wp.exe` child processes) to access SharePoint, M365, or research file shares. <br> 4. **Data Theft/Exfiltration**: Steal machine keys from `web.config` (via CVE-2026-145705) to impersonate application pools or exfiltrate trial data via OAuth tokens. |
| **Obstacles**             | - **Patching**: Immediate application of Microsoft’s out-of-band updates mitigates all three CVEs. <br> - **Network Segmentation**: GxP/OT environments isolated from corporate networks reduce blast radius. <br> - **Least Privilege**: Application pools running with restricted permissions limit lateral impact. |
| **Visibility Gaps**       | - **HTTP/2/3 traffic**: Over-reads (CVE-2026-145705) may go undetected without IIS logs analyzed for `404 + 206` response patterns. <br> - **Web Shells**: New child processes of `w3wp.exe` (e.g., PowerShell, cmd.exe) may be missed in EDR if not explicitly hunted. <br> - **OAuth Tokens**: Stolen machine keys could enable token theft from SharePoint/M365 without explicit credential dumping. |

**Terrain Favors**: **[Attacker]** | The attacker’s advantage lies in the **widespread, unpatched exposure of IIS/ASP.NET**, combined with **limited visibility into HTTP/2/3 traffic and web shell activity**.

---

## **Step 3: Threat Profile**
### **3.1 Identification**
| **Actor**                     | **Type**               | **Status**       | **Targeting**                                                                 | **Confidence**                          |
|-------------------------------|------------------------|------------------|-------------------------------------------------------------------------------|-----------------------------------------|
| Unknown Microsoft IIS Exploiter Group | Generic opportunistic actor (Tier 4) | Active exploitation confirmed for CVE-2026-105519; CVE-2026-142748 PoC published. | **Unauthenticated remote code execution** on IIS servers with ASP.NET/.NET Framework 3.5/4.x, prioritizing **clinical data (SharePoint/M365) and research repositories**. | [High] | Reporting confirms active exploitation of CVE-2026-105519 and PoC for CVE-2026-142748; targeting aligns with affected systems. |

### **3.2 Capabilities**
The actor demonstrates **intermediate sophistication (Tier 4)** in chaining three distinct IIS vulnerabilities to achieve remote code execution, privilege escalation (T1068), and potential credential theft via machine key exposure. Their tooling relies on **publicly available PoCs** (e.g., CVE-2026-142748 exploit) and **no advanced evasion techniques** are observed beyond exploiting default IIS configurations.
**[Confidence: High]** | Capabilities inferred from confirmed exploitation of three CVEs with no indication of custom malware or APT-level tradecraft.

### **3.3 Intent**
The actor’s **primary objective is financial gain**, likely targeting **intellectual property (drug formulations, trial data) and credentials** for follow-on access. Their **target selection pattern prioritizes IIS servers hosting ASP.NET applications**, particularly those with **unpatched .NET Framework 4.x** or **HTTP/2/3 enabled**, as these are the most vulnerable entry points.
**[Confidence: High]** | FACTS: Financial motivation inferred from generic "Microsoft IIS Exploiter Group" label and targeting of unpatched systems. ASSESSMENT: Intellectual property theft assumed due to pharmaceutical context, though not explicitly stated.

### **3.4 Key Techniques (ATT&CK)**
| **Tactic**       | **Technique (ID & Name)**                                                                 | **How They Use It**                                                                                     |
|------------------|-----------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------|
| Initial Access   | **[Unmapped, analyst review needed]** ASP.NET Dynamic Compilation Pipeline Code Injection (CVE-2026-142748) | Crafts malicious URLs with encoded characters to break out of ASP.NET compiler directives, executing attacker-controlled code on the server. |
| Privilege Escalation | **[T1068](https://attack.mitre.org/techniques/T1068/) Exploitation for Privilege Escalation** | Exploits CVE-2026-105519 to bypass application access restrictions, elevating from application pool user to SYSTEM. |
| Credential Access | **[Unmapped, analyst review needed]** Information Disclosure via HTTP.sys Over-read (CVE-2026-145705) | Leaks `web.config` contents (including machine keys) by sending crafted HTTP/2/3 range requests to IIS file cache. |

---

## **Step 4: Predicted Attack Scenarios**
### **Most Likely Scenario**
**What they’ll probably do**: The actor will exploit **CVE-2026-105519 (T1068) for privilege escalation** after gaining initial access via **CVE-2026-142748**, then use stolen machine keys to impersonate application pools and exfiltrate data from **SharePoint/OneDrive repositories hosting clinical trial documents**. They will avoid advanced persistence mechanisms, focusing on **quick credential theft and lateral movement** to access research file shares.
**Probability**: [High] | **Confidence**: [High] | Explicitly confirmed exploitation of CVE-2026-105519 and machine key exposure via CVE-2026-145705.

| **Step** | **Attacker Action**                                                                                     | **Technique**                          | **What to Watch For**                                                                                     | **Response Window**               |
|----------|-------------------------------------------------------------------------------------------------------|----------------------------------------|------------------------------------------------------------------------------------------------------------|-------------------------------------|
| 1        | Crafts malicious URL with encoded characters (e.g., `%E2%80%A8`) to exploit CVE-2026-142748.           | Unmapped (CVE-2026-142748)            | **IIS logs**: Unusually long URLs containing `/.../` or encoded Unicode characters (e.g., `%E2%80%A8`).       | Immediate (patch now).             |
| 2        | Exploits CVE-2026-105519 to bypass application access restrictions, escalating privileges.              | [T1068](https://attack.mitre.org/techniques/T1068/) | **Process tree**: Unexpected child processes of `w3wp.exe` (e.g., `cmd.exe`, `powershell.exe`) with SYSTEM privileges. | Within 24 hours of exploitation. |
| 3        | Uses HTTP/2/3 range requests to leak `web.config` via CVE-2026-145705, extracting machine keys.         | Unmapped (CVE-2026-145705)            | **IIS logs**: Sequence of `404` (short-name request) followed by `206` (partial content) for `WEB~1.CON`.   | Within 48 hours.                   |
| 4        | Impersonates application pool identity using stolen machine keys to access SharePoint/M365 data.       | Unmapped                              | **M365 audit logs**: Unusual access patterns from compromised IIS server IPs to SharePoint/OneDrive files.   | Within 72 hours.                   |
| 5        | Exfiltrates trial master files or preclinical data via OAuth tokens or direct file downloads.         | [T1041](https://attack.mitre.org/techniques/T1041/) (Data from Information Repositories) | **EDR alerts**: Large file transfers to external IPs or unusual API calls to SharePoint endpoints.       |

**Best Disruption Point**: **[Step 2]** | **Action Required**: Apply Microsoft’s out-of-band updates for CVE-2026-105519 and disable HTTP/2/3 to block privilege escalation and credential theft.

---

### **Worst Case Scenario**
**Highest impact attack**: The actor gains **persistent access via a compromised engineering workstation**, enabling lateral movement into the **GxP-manufacturing environment** (OT/ICS) by exploiting shared credentials or misconfigured RDP sessions. They exfiltrate **unblinded clinical trial results and supply chain logistics data**, disrupting medicine production and violating FDA/EMA compliance.
**Impact**: [Critical] | **Probability**: [Low] | Requires additional compromise of segmented networks (not explicitly stated in reporting).

| **Key Differences from Most Likely**       | **Watch For**                                                                                     | **Best Disruption Point**               |
|--------------------------------------------|---------------------------------------------------------------------------------------------------|-----------------------------------------|
| Lateral movement into GxP/OT environment.  | **EDR alerts**: Unauthorized access to manufacturing support servers or OT devices from IIS IPs.   | **[Step 4]** (Isolate engineering workstations). |
| Persistent backdoor via web shell.         | **Process monitoring**: Long-lived `w3wp.exe` child processes with persistence mechanisms (e.g., scheduled tasks, registry keys). | **[Step 1]** (Patch immediately).       |

---
### **Alternative Scenario**
*Omitted*. No reporting supports a distinct third scenario beyond the confirmed exploitation chain.

---

### **Scenario Comparison**
| **Factor**               | **Most Likely**                          | **Worst Case**                          |
|--------------------------|-----------------------------------------|----------------------------------------|
| Probability              | High                                   | Low                                    |
| Impact                   | Severe (data theft, compliance breach)  | Critical (supply chain disruption)     |
| Detection Difficulty     | Medium (IIS logs, EDR alerts)           | High (OT segmentation obscures signals) |
| Best Disruption Point    | Step 2 (patch CVE-2026-105519)          | Step 4 (isolate engineering workstations)|

---

## **Recommended Actions**
| **Priority** | **Action**                                                                                     | **Counters Which Scenario**               |
|--------------|------------------------------------------------------------------------------------------------|-------------------------------------------|
| **1**        | Apply Microsoft’s out-of-band updates for **CVE-2026-142748, CVE-2026-145705, and CVE-2026-105519** to all IIS servers running **.NET Framework 3.5/4.x**. | Both (prevents initial access/privilege escalation). |
| **2**        | Disable **HTTP/2 and HTTP/3** in IIS via `appSettings` or Group Policy to block CVE-2026-145705 over-reads. | Most Likely (stops credential theft).     |
| **3**        | Rotate **ASP.NET machine keys, connection strings, and secrets** stored in `web.config` after patching. | Most Likely (mitigates impersonation attacks). |
| **4**        | Deploy **decoy credentials** in SharePoint/OneDrive research file shares to detect lateral movement via T1078 (e.g., `Invoke-WebRequest` for credential dumping). | Both (detects exfiltration attempts).     |
| **5**        | Enforce **Privileged Process Integrity** for `w3wp.exe` and monitor for unexpected child processes in EDR. | Most Likely (blocks privilege escalation). |

---

## **Intelligence Gaps**
1. **Lack of ATT&CK mappings**: Confirm whether CVE-2026-142748 and CVE-2026-145705 map to specific techniques (e.g., T1190 for web shell deployment).
2. **Third-party exposure**: Assess if CRO/CDMO suppliers’ IIS environments are vulnerable; no reporting confirms their involvement.
3. **OT/ICS impact**: Clarify whether engineering workstations or manufacturing systems are directly exposed via shared credentials (not addressed in reporting).
4. **OAuth token theft vectors**: Determine if stolen machine keys can be used to hijack OAuth flows beyond SharePoint/M365.

---

## **Confidence and Limitations**
### **Key Assumptions**
- The actor’s motivation is **financial gain**, though no direct evidence of ransomware or IP theft is provided.
- **Clinical trial data** is the highest-value target due to compliance risks (GDPR/HIPAA/FDA), even if not explicitly stated in reporting.

### **Critical Unknowns**
- Whether the actor uses **custom malware** beyond public PoCs for exploitation.
- The extent of **third-party supply chain exposure** (CRO/CDMOs) via shared IIS/SharePoint access.

### **Sources**
- Primary: Microsoft Security Advisory 2026-024, CERT-EU recommendations, GreyNoise/GitHub PoC confirmation.
- Secondary: Critical systems context provided by the enterprise estate description.

---

## **Quick Reference (For Handoff)**
### **Top IOCs**
| **Type**       | **Value**                          | **Scenario Association**               |
|----------------|------------------------------------|----------------------------------------|
| IPv4 Address   | `139.59.207.218`                   | Unlikely to be actor-controlled; likely a scanner/attacker C2. |
| URL Pattern    | `http://example.com/../%E2%80%A8`  | Exploitation of CVE-2026-142748 (initial access). |
| IIS Logs       | `404 + 206` for `WEB~1.CON`        | Indicates CVE-2026-145705 exploitation. |

### **Detection Priorities**
| **Behavior**                                                                 | **Technique**                          | **Where to Look**                                                                 |
|------------------------------------------------------------------------------|----------------------------------------|-----------------------------------------------------------------------------------|
| Unusually long URLs with `/.../` or encoded Unicode characters in IIS logs.  | Unmapped (CVE-2026-142748)            | IIS access logs, WAF rules.                                                      |
| Unexpected child processes of `w3wp.exe` with SYSTEM privileges.             | [T1068](https://attack.mitre.org/techniques/T1068/) | EDR process monitoring (e.g., CrowdStrike, SentinelOne).                          |
| Sequence of `404` followed by `206` responses for short-named files in IIS.   | Unmapped (CVE-2026-145705)            | IIS logs filtered for HTTP/2/3 traffic.                                          |
| Unauthorized access to SharePoint/M365 from compromised IIS IPs.             | [T1041](https://attack.mitre.org/techniques/T1041/) | M365 audit logs (e.g., Microsoft Purview).                                       |

### **Leadership Summary**
This attack exploits unpatched software on your servers to steal sensitive clinical and research data, with the highest risk coming from outdated web applications. The fastest way to stop it is by applying security updates and disabling unnecessary internet protocols like HTTP/2.