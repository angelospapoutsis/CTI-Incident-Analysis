```markdown
## 1. Diamond Model Analysis

### 1.1 Adversary
1. **Threat Actor Name/Alias (if known or attributed)**
   - Not available in provided reports.

2. **Suspected Origin/Nation-State Affiliation**
   - Assessed: Likely financially motivated or opportunistic actors, given the public disclosure of proof-of-concept exploits and GreyNoise’s recording of in-the-wild exploitation for CVE-2026-142748.
     *"Searchlight Cyber [...] reported that a proof-of-concept exploit was published by VulnCheck and that GreyNoise recorded in-the-wild exploitation"*
   - Assessed: No nation-state attribution is provided or implied in the report. The generic threat actor "Unknown Microsoft IIS Exploiter Group" is an assessment, not a fact.

3. **Motivation**
   - Assessed: Likely opportunistic exploitation for financial gain (e.g., ransomware deployment, data theft) or espionage if targeting high-value assets.
     *"CERT-EU strongly recommends applying both the .NET Framework and the Windows security updates as soon as possible, prioritising internet-facing IIS servers"*
   - Assessed: No direct evidence of hacktivism or destruction motives is present.

4. **Confidence Level in Attribution**
   - Low. The report does not provide attribution to a specific threat actor group or nation-state.

5. **Known Threat Group Associations**
   - Not available in provided reports.
     *(The relationships listed in the CTI bundle are speculative and not supported by the incident report itself.)*

---

### 1.2 Capabilities
1. **Malware Families/Tools Used**
   - Not available in provided reports.

2. **Exploits & CVEs Leveraged**
   - CVE-2026-142748 (NemesIIS): *"Specially crafted characters in the URL path [...] can break out of compiler directives in the source code that ASP.NET generates, allowing attacker-controlled code to be compiled and executed on the server."*
   - CVE-2026-145705 (iis2bleed): *"An unauthenticated attacker to read past the end of files held in the IIS file cache [...] leaking web.config contents."*
   - CVE-2026-105519: *"Allows an unauthenticated attacker to bypass certain application access restrictions, possibly leading to remote code execution."*

3. **MITRE ATT&CK Techniques Observed**
   - T1068 (Exploitation of Remote Services): *"Improper resolution of path equivalence in Microsoft Internet Information Services (IIS) allows an unauthorized attacker to execute code over a network."*
     *(CVE-2026-105519)*
   - T1203 (Exfiltration Over Alternative Protocol): Not directly supported by the report. Assessed: Likely used if remote code execution is achieved, but no evidence of exfiltration methods is provided.

4. **Level of Sophistication**
   - Assessed: Commodity to semi-advanced. The vulnerabilities are zero-day-like (or rapidly disclosed) and require minimal technical skill to exploit, but successful exploitation could lead to lateral movement or persistence.
     *"The vulnerability does not depend on a specific application [...] a server does not need to run a custom ASP.NET site to be affected."*
   - Assessed: No evidence of custom malware or advanced evasion techniques is present.

5. **Delivery Mechanisms**
   - Assessed: Exploitation via internet-facing IIS servers with unpatched vulnerabilities.
     *"Prioritising internet-facing IIS servers"*
   - Assessed: Crafted HTTP requests (e.g., URL path manipulation for CVE-2026-142748, range requests for CVE-2026-145705).
     *"Specially crafted characters in the URL path [...] HTTP/2 or HTTP/3 range requests"*

---

### 1.3 Infrastructure
1. **Command & Control Domains/IPs**
   - IPv4: `139.59.207.218` (assessed as a potential scanning/probing IP, not C2).
     *"ipv4-addr: 139.59.207.218"*
   - Not available in provided reports for other C2 infrastructure.

2. **Hosting Providers & ASNs**
   - Not available in provided reports.

3. **SSL/TLS Certificate Fingerprints**
   - Not available in provided reports.

4. **Email Addresses or Sender Domains**
   - Not available in provided reports.

5. **Pivot Points for Further Investigation**
   - Assessed: GreyNoise or VulnCheck platforms may have additional telemetry on exploitation patterns.
     *"GreyNoise recorded in-the-wild exploitation"*
   - Assessed: Cloudflare/Akamai WAF logs (if mitigations were applied).
     *"customers should check with their provider whether these are enabled."*

---

### 1.4 Victim
1. **Targeted Sectors/Industries**
   - Assessed: Likely global organizations using Microsoft IIS, .NET Framework, or HTTP.sys, including pharmaceutical/life sciences (as per your context), healthcare, government, and enterprise environments.
     *"CERT-EU strongly recommends applying both the .NET Framework and the Windows security updates as soon as possible"*
   - Assessed: No sector-specific targeting is mentioned in the report.

2. **Geographic Focus**
   - Not available in provided reports. Assessed: Likely global due to IIS’s widespread use.

3. **Victimology Patterns (size, technology stack, access value)**
   - Assessed: Targets organizations with internet-facing IIS servers running vulnerable versions of Windows 10/11 or Server OS.
     *"A server does not need to run a custom ASP.NET site to be affected"*
   - Assessed: Organizations using HTTP/2 or HTTP/3 (default for HTTPS on IIS 10) are at higher risk for CVE-2026-145705.

4. **Known Compromised Organizations**
   - Not available in provided reports.

---

## 2. Meta-Features
1. **Timestamps & Campaign Duration**
   - Assessed: Exploitation likely began on or after **8 December 2026** (public disclosure date).
     *"On 8 December 2026, Microsoft released security updates addressing two critical vulnerabilities"*
   - Assessed: Active exploitation confirmed for CVE-2026-105519 as of **10 December 2026**.
     *"Microsoft reports active exploitation of the vulnerability [CVE-2026-105519]."*

2. **Phase of Attack**
   - Assessed: Initial access via exploitation (T1068) and potential lateral movement or persistence if remote code execution is achieved.
     *"allowing attacker-controlled code to be compiled and executed on the server"*
   - Assessed: No evidence of exfiltration (T1041) or command-and-control (T1071) phases in the report.

3. **Direction of Attack**
   - Inbound (exploitation via internet-facing IIS servers).

4. **Methodology Notes**
   - Assessed: Exploits rely on unpatched systems and do not require social engineering.
     *"The vulnerability does not depend on a specific application"*
   - Assessed: HTTP/2 or HTTP/3 enabled (default for HTTPS) increases risk for CVE-2026-145705.

---

## 3. Analytical Confidence & Intelligence Gaps
1. **What is confirmed vs. assessed**
   | **Confirmed**                          | **Assessed**                                                                 |
   |----------------------------------------|------------------------------------------------------------------------------|
   | Exploitation of CVE-2026-142748, -145705, and -105519                        | Likely opportunistic actors (no nation-state attribution).                  |
   | GreyNoise recorded in-the-wild exploitation for CVE-2026-142748             | Potential financial/espionage motives.                                      |
   | Hunting leads for exploitation patterns (e.g., `/.../` URLs, `%E2%80%A8`)    | No malware families or advanced TTPs observed.                              |
   | MITRE ATT&CK techniques: T1068, T1203 (indirectly)                         | Likely commodity to semi-advanced adversaries.                               |

2. **Key unknowns or collection gaps**
   - No attribution to specific threat actors or groups.
   - No evidence of post-exploitation activities (e.g., lateral movement, data exfiltration).
   - No infrastructure details beyond a single IP (`139.59.207.218`).
   - No victim-specific indicators (e.g., compromised organizations).

3. **Recommended pivots for further analysis**
   - Investigate GreyNoise or VulnCheck telemetry for additional exploitation patterns.
   - Check Cloudflare/Akamai WAF logs for blocked exploitation attempts.
   - Monitor for unexpected child processes of `w3wp.exe` (IIS worker process) in EDR telemetry.

---

## 4. Indicators of Compromise (IOCs)
| **Type**               | **Value**                                                                 | **Context**                                                                                     |
|------------------------|--------------------------------------------------------------------------|------------------------------------------------------------------------------------------------|
| IPv4 Address           | `139.59.207.218`                                                        | Assessed as potential scanning/probing IP for exploitation attempts.                           |
| URL Pattern            | `/.../` or `\..\` in IIS logs                                           | *"unusually long URL paths containing /.../ or \..\" sequences"*                              |
| URL Pattern            | `%E2%80%A8` (encoded Unicode quotation mark)                             | *"encoded Unicode quotation marks and line separators (e.g. %E2%80%A8)"*                      |
| HTTP Request           | `RANGE` method targeting `WEB~1.CON` (8.3 short name for web.config)     | *"looking in IIS logs for 404 responses to 8.3 short names such as WEB~1.CON"*                |
| HTTP Response Status   | `404` followed by `206` for the same client                               | *"404 responses to WEB~1.CON, followed by 206 responses to the same client"*                    |
| Cookieless Token       | `(X(A))` in IIS/HTTP.sys logs                                            | *"cookieless tokens such as (X(A))"*                                                        |

---

## 5. Recommendations
1. **Immediate containment actions**
   - Apply Microsoft’s security updates for:
     - CVE-2026-142748 (.NET Framework and IIS)
     - CVE-2026-145705 (HTTP.sys)
     - CVE-2026-105519 (IIS Path Equivalence Bypass).
   - Disable HTTP/2 and HTTP/3 in IIS if updates cannot be applied immediately.
   - Rotate ASP.NET machine keys and secrets stored in `web.config` or accessible by the application pool.

2. **Detection rules to deploy**
   - Monitor for:
     - Unusual URL paths containing `/.../` or `\..\`.
     - Encoded characters like `%E2%80%A8` in IIS logs.
     - HTTP `RANGE` requests targeting 8.3 short names (e.g., `WEB~1.CON`).
     - Unexpected child processes of `w3wp.exe` in EDR telemetry.
   - Deploy Azure WAF rules for CVE-2026-142748 and CVE-2026-105519 if using Azure Front Door.

3. **Hunting hypotheses**
   - Hypothesis 1: *"If an IIS server is vulnerable to CVE-2026-142748, attacker-controlled code may have been compiled and executed."*
     - Look for new `.aspx` files or unusual compiler directives in generated source.
   - Hypothesis 2: *"If HTTP/2 or HTTP/3 is enabled, an attacker may have leaked `web.config` contents via CVE-2026-145705."*
     - Check for unexpected file reads past cache boundaries in IIS logs.
   - Hypothesis 3: *"If CVE-2026-105519 was exploited, an attacker may have bypassed access restrictions to sensitive endpoints."*
     - Audit application access logs for unauthorized endpoint access.
```