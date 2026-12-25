## 1. Attack Workflow Analysis

### 1.1 Attack Chain Overview

#### **Stage 1: Execution**
**MITRE ATT&CK T-Code:** [T1203 Exploitation for Client Execution](https://attack.mitre.org/techniques/T1203)
**Technique Summary:**
Attackers exploited **CVE-2026-142748 (NemesIIS)** and **CVE-2026-105519**, two critical vulnerabilities in Microsoft IIS, .NET Framework, and HTTP.sys. These flaws allowed unauthenticated remote code execution via specially crafted URL inputs (e.g., encoded characters like `%E2%80%A8` or path traversal sequences) to bypass ASP.NET compiler directives and execute attacker-controlled code on vulnerable servers. The exploitation leveraged default .aspx files present in all Windows installations, requiring no additional application configuration.

**Indicators of Compromise (IOCs):**
- **IP Address:** `139.59.207.218` *(likely associated with scanning/exploitation activity)*
- **URL Pattern:** `http://example.com/../%E2%80%A8` *(exploit payload delivery or testing vector)*

**Transition:**
Once attacker-controlled code was executed via the vulnerabilities, the adversary likely sought to escalate privileges by leveraging compromised credentials (e.g., leaked machine keys from **CVE-2026-145705**) or exploiting additional system misconfigurations.

---

#### **Stage 2: Privilege Escalation**
**MITRE ATT&CK T-Code:** [T1068 Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068)
**Technique Summary:**
Following initial execution, attackers exploited **CVE-2026-145705 (iis2bleed)**, which leaked sensitive configuration data from `web.config`, including machine keys. These keys could be reused to execute code with the identity of the application pool (if explicitly configured), granting elevated privileges within the IIS context. Additionally, **CVE-2026-105519** may have been used to bypass access restrictions, further enabling lateral movement or persistence.

**Indicators of Compromise (IOCs):**
*(No new IOCs provided for this stage beyond those in Stage 1; compromise detection relies on anomalous behavior like unexpected `w3wp.exe` child processes or leaked secrets.)*

**Transition:**
Not applicable. The attack chain ends with privilege escalation via compromised credentials/secrets, though further actions (e.g., lateral movement) would require additional techniques not documented here.

---

### 1.2 Attack Flow Summary Table
| Stage       | T-Code                          | Technique Name                     | Key IOC(s)                                  |
|-------------|----------------------------------|------------------------------------|--------------------------------------------|
| **Execution**   | [T1203](https://attack.mitre.org/techniques/T1203) | Exploitation for Client Execution  | `ipv4-addr: 139.59.207.218`, `url: http://example.com/../%E2%80%A8` |
| **Privilege Escalation** | [T1068](https://attack.mitre.org/techniques/T1068) | Exploitation for Privilege Escalation | *Not available in provided reports*       |