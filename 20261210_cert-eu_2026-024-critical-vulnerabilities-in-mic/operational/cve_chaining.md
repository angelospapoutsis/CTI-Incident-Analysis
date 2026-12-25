---
## **1. CVE Overview**
The incident involves three CVEs in Microsoft IIS, .NET Framework, and HTTP.sys, all exploited as part of a multi-stage attack chain targeting execution and privilege escalation. Below is the breakdown of each CVE’s role in the observed chain:

| **CVE**                     | **Severity** | **Type**                                      | **Observed Exploitation Status**       |
|-----------------------------|--------------|-----------------------------------------------|----------------------------------------|
| **CVE-2026-142748 (NemesIIS)** | Critical     | Remote Code Execution (RCE) in ASP.NET        | **Observed** (GreyNoise confirmed)      |
| **CVE-2026-145705 (iis2bleed)** | High         | Information Disclosure (web.config leakage)  | **Not mentioned** (Theoretical)       |
| **CVE-2026-105519 (IIS Path Equivalence Bypass)** | Critical | Access Restriction Bypass (RCE potential)   | **Observed** (Microsoft confirmed)     |

---

## **2. Chaining Scenarios**
### **Scenario 1: CVE-2026-142748 → Privilege Escalation via CVE-2026-105519**
#### **Complementary Steps (Observed Techniques)**
1. **Stage 1 Execution (T1203): Exploitation of CVE-2026-142748**
   - Attacker crafts a malicious URL with encoded characters (e.g., `%E2%80%A8`) to bypass ASP.NET compiler directives, executing arbitrary code on the server.
   - **Impact**: Unauthenticated RCE in the context of the IIS application pool (typically `IIS AppPool\DefaultAppPool` or similar).
   - **Observed in the wild (this incident)**: Confirmed by GreyNoise and Microsoft’s out-of-band update.

2. **Stage 2 Privilege Escalation (T1068): Exploitation of CVE-2026-105519**
   - After gaining initial execution, the attacker exploits **CVE-2026-105519** to bypass ASP.NET Forms authentication and access restrictions on protected endpoints.
   - This allows lateral movement or further privilege escalation (e.g., accessing admin interfaces, dumping credentials, or deploying web shells).
   - **Impact**: Potential for full system compromise if the targeted endpoint grants elevated privileges.

#### **Theoretical Complementary Weaknesses**
- **Theoretical (analyst knowledge, not in report)**:
  - **Misconfigured ASP.NET Machine Keys** (exposed via CVE-2026-145705): If leaked, could enable session hijacking or further code execution.
  - **Overprivileged Application Pool Accounts**: If the IIS app pool runs with elevated permissions (e.g., `SYSTEM` or domain admin), lateral movement is easier.

#### **Threat Actor Alignment**
| **Threat Actor**               | **Aligned TTPs**                                                                 |
|---------------------------------|----------------------------------------------------------------------------------|
| Unknown Microsoft IIS Exploiter Group | - Exploitation of unpatched IIS servers (CVE-2026-142748, CVE-2026-105519)      |
|                                 | - Use of encoded payloads to evade detection (T1021: Remote Services)             |
|                                 | - Privilege escalation via access restriction bypass (CVE-2026-105519)          |

#### **Detection Opportunities**
| **Technique**                     | **Log Sources**                          | **Event IDs/Keywords**                                                                 |
|-----------------------------------|------------------------------------------|---------------------------------------------------------------------------------------|
| CVE-2026-142748 (RCE)             | IIS Logs, Windows Event Log              | - Unusual URL patterns (`/.../` or `%E2%80%A8` in logs)                                |
|                                   |                                          | - New child processes of `w3wp.exe` (IIS worker process)                              |
|                                   |                                          | - Event ID **4688** (Process Creation) with suspicious commands (e.g., `cmd /c powershell`) |
| CVE-2026-105519 (Access Bypass)  | IIS Logs, Windows Security Log           | - Failed authentication attempts followed by successful access to restricted endpoints |
|                                   |                                          | - Event ID **4625** (Failed Logon) + **4672** (Special Privileges Assigned)          |
| Web Shell Deployment              | EDR/XDR Telemetry, IIS Logs             | - Unexpected files in `C:\inetpub\wwwroot` or `%SystemDrive%\inetpub\`               |
|                                   |                                          | - Suspicious PowerShell/PSExec commands (EDR alerts)                                  |

#### **Exploitation Status**
- **Observed**: CVE-2026-142748 and CVE-2026-105519 are confirmed exploited in the wild.
- **Theoretical**: CVE-2026-145705 (web.config leakage) could enable credential theft but is not mentioned in this incident.

---

### **Scenario 2: Full Chain with Theoretical Information Disclosure (CVE-2026-145705)**
*(Not observed in this incident, but plausible for a global pharmaceutical enterprise)*

#### **Complementary Steps**
1. **Stage 1**: Exploit CVE-2026-145705 to leak `web.config` (including machine keys).
   - **Impact**: Compromised encryption keys could enable session hijacking or further RCE.

2. **Stage 2**: Use leaked credentials/machine keys to escalate privileges via CVE-2026-105519.
   - **Impact**: Full domain compromise if credentials are reused (e.g., for RDP/AD access).

#### **Detection Opportunities**
| **Technique**                     | **Log Sources**                          | **Event IDs/Keywords**                                                                 |
|-----------------------------------|------------------------------------------|---------------------------------------------------------------------------------------|
| CVE-2026-145705 (Info Disclosure)  | IIS Logs                                 | - HTTP/2.0 requests with `Range:` headers targeting `WEB~1.CON`                       |
|                                   |                                          | - Followed by 206 Partial Content responses (indicating over-read)                    |

#### **Exploitation Status**
- **Theoretical**: Not observed in this incident but could extend the chain.

---

## **3. Recommendations**

### **1. Prioritised Patching Guidance**
For a **global pharmaceutical enterprise**, prioritise:
1. **Immediate Patch Application**:
   - Apply **CVE-2026-142748** and **CVE-2026-105519** updates to all IIS servers (especially internet-facing).
   - Prioritize **Windows Server 2019/2022/2025** (affected by both CVEs) and **ASP.NET-based applications** (e.g., SharePoint, Exchange).

2. **Critical Systems**:
   - Isolate or decommission **Windows Server 2012/2012 R2** (no fix available).
   - Rotate **ASP.NET machine keys** and **connection-string secrets** post-patch.

### **2. Compensating Controls if Patches Are Unavailable**
- **Temporary Mitigations**:
  - Disable HTTP/2/3 in IIS (`<system.webServer/httpProtocol>`) to block CVE-2026-145705.
  - Deploy **Azure Front Door WAF rules** for CVE-2026-105519 (Microsoft’s interim fix).
  - Restrict `w3wp.exe` permissions via **Privileged Process Integrity** (e.g., Microsoft Defender for Endpoint).

- **Behavioral Controls**:
  - Monitor for **unusual URL patterns** (`/.../` or `%E2%80%A8`) in IIS logs.
  - Block **PowerShell/Cmdlet execution** from `w3wp.exe` via EDR (e.g., CrowdStrike, SentinelOne).

### **3. Monitoring Recommendations**
- **Log Collection**:
  - Centralize **IIS logs**, **Windows Event Logs (4688/4625)**, and **EDR telemetry**.
  - Correlate **failed logons (Event ID 4625)** with **successful privilege escalation (Event ID 4672)**.

- **Alerting Rules**:
  - Trigger on:
    - New child processes of `w3wp.exe` with suspicious commands.
    - HTTP/2 requests targeting `WEB~1.CON` followed by 206 responses.
    - Unusual URL encoding in IIS logs (e.g., `%E2%80%A8`).

- **Red Team Exercises**:
  - Simulate CVE-2026-142748 exploitation to test detection maturity.
  - Test lateral movement via CVE-2026-105519 in segmented environments.

---
**Final Note**: The observed chain (CVE-2026-142748 → CVE-2026-105519) is **highly actionable** for pharmaceutical enterprises due to the risk of credential theft and data exfiltration. Prioritize patching and monitor for web shell deployment in `C:\inetpub\wwwroot`.

## Attack Chain Diagram (Mermaid, built from the bundle)
```mermaid
graph LR
    S1["Stage 1: Execution<br/>T1203"]
    S2["Stage 2: Privilege Escalation<br/>T1068"]
    S1 --> S2
```
