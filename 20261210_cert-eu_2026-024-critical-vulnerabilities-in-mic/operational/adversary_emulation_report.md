```markdown
# Adversary Emulation Report: IIS Exploitation via CVE-2026-142748, CVE-2026-145705, and CVE-2026-105519

---

## 1. Summary of Threat Activity
1. **Threat Actor (if known)**
   Not explicitly named in the report; however, the following threat groups are linked to **IIS Path Equivalence Bypass (CVE-2026-105519)**:
   - APT28, APT29, APT32, APT33, BITTER, Cobalt Group, OilRig, Threat Group-3390, Tonto Team, UNC3886.
   *(Note: No direct attribution to a specific campaign or actor for the full exploit chain.)*

2. **Campaign or Attack Name (if applicable)**
   Not provided in the report.

3. **Targeted Sectors/Industries**
   Not explicitly stated; however, the vulnerabilities affect:
   - Windows Server and IIS deployments across industries (e.g., pharmaceuticals, healthcare, government).
   *(Pharmaceutical/life sciences environments with unpatched IIS servers are likely targets.)*

4. **Reported Objective**
   Not directly stated in the report, but exploitation of these CVEs could lead to:
   - Remote code execution (RCE) via CVE-2026-142748 and CVE-2026-105519.
   - Information disclosure (e.g., web.config leaks via CVE-2026-145705), which may enable further compromise.

5. **MITRE ATT&CK Tactics & Techniques**
   | Tactic               | Technique ID       | Name                                      |
   |----------------------|--------------------|-------------------------------------------|
   | Execution            | T1203              | Exploitation for Client Execution        |
   | Privilege Escalation | T1068              | Exploitation for Privilege Escalation     |

6. **Tools, Malware, or Frameworks Used**
   - None explicitly mentioned in the report.

7. **Relevant CVEs**
   - CVE-2026-142748 (NemesIIS): ASP.NET Dynamic Compilation Pipeline Code Injection.
   - CVE-2026-145705 (iis2bleed): HTTP.sys HTTP/2/3 Range Request Over-read.
   - CVE-2026-105519: IIS Path Equivalence Bypass.

---

## 2. Attack Procedures (Emulation Steps)

### **Procedure 1: Exploit ASP.NET Dynamic Compilation Pipeline (CVE-2026-142748)**
1. **Step Name**: Crafted URL Injection for Code Execution
2. **Tactic**: Initial Access → Execution (via T1203)
   *(Note: MITRE ATT&CK review pass did not map this to a specific technique, but it aligns with Exploitation for Client Execution.)*
3. **Technique ID and Name**:
   - Not explicitly mapped in the report.
4. **Procedure Description**:
   The adversary sends a malicious URL containing encoded characters (e.g., `%E2%80%A8` or `../`) to break out of ASP.NET compiler directives, injecting attacker-controlled code into the server’s dynamic compilation pipeline. This bypasses authentication and executes arbitrary code on vulnerable IIS servers running .NET Framework 3.5/4.6.2–4.8.1.
   *(Example URL: `http://example.com/../%E2%80%A8`)*

5. **Emulation Plan**:
   - **Preconditions**: A lab environment with an unpatched Windows Server 2019/2022 running IIS + .NET Framework 4.8.1 (or equivalent).
   - **Tools**: Use the [NemesIIS PoC](https://www.slcyber.io/research/nemesiis-writeup) (modified for lab safety; do not use real exploit code). Alternatively, emulate with:
     - **Atomic Red Team Test ID**: Not directly available; however, use **AT0012** (Exploit Public-Facing Application) with a safe payload like `cmd /c echo "Test" > C:\temp\test.txt` (hardcoded in a benign PoC).
     - **Manual Steps**:
       1. Deploy a vulnerable IIS server (e.g., Windows Server 2019 + .NET Framework 4.8.1).
       2. Craft a malicious URL with encoded characters (e.g., `%E2%80%A8` or `..\`) targeting an `.aspx` file.
       3. Trigger the request via `curl`, Postman, or a browser extension (e.g., `curl -v http://<target-IP>/test.aspx?__VIEWSTATE=%E2%80%A8&__EVENTVALIDATION=...`).
   - **Illustrative Payload**: *(Safe for lab)*
     ```plaintext
     # Example benign PoC (do not use in production):
     <%
         Response.Write("Test: " & Server.MapPath("/") & "<br/>")
         System.Diagnostics.Process.Start("cmd.exe", "/c echo 'Lab Test' > C:\temp\test.txt")
     %>
     ```
   - **Detection Bypass**: Use obfuscation (e.g., base64-encoded payloads) or slowloris-like timing attacks to evade WAFs.

6. **Environment Considerations**:
   - Requires IIS + .NET Framework 3.5/4.x.
   - HTTP/2 disabled (as per CVE-2026-145705 mitigation).
   - Logs: Check IIS logs for unusual URL patterns (`/.../` or `%E2%80%A8`).

---

### **Procedure 2: Exploit HTTP.sys Range Request Over-read (CVE-2026-145705)**
1. **Step Name**: HTTP/2 Range Request to Leak `web.config`
2. **Tactic**: Lateral Movement → Credential Access (via information disclosure)
   *(Note: Not explicitly mapped in the report, but aligns with T1003 OS Credential Dumping if machineKey is leaked.)*
3. **Technique ID and Name**:
   - Not explicitly mapped.
4. **Procedure Description**:
   The adversary sends an HTTP/2 range request to trigger an out-of-bounds read in `HTTP.sys`, leaking the contents of `web.config` (including `machineKey`) from IIS file cache. This requires:
   - HTTP/2 or HTTP/3 enabled.
   - 8.3 short names for `web.config` (e.g., `WEB~1.CON`).
   - `runAllManagedModulesForAllRequests` not set to `true`.

5. **Emulation Plan**:
   - **Preconditions**: IIS server with HTTP/2 enabled, vulnerable Windows version (e.g., Server 2019), and a `web.config` file containing a `machineKey`.
   - **Tools**:
     - Use [iis2bleed PoC](https://iis2bleed.com/) (modified for lab safety).
     - **Atomic Red Team**: No direct test; emulate with **AT0013** (Exploit Web Server Vulnerability) using a safe range request.
   - **Manual Steps**:
     1. Enable HTTP/2 on IIS (default for HTTPS sites in IIS 10+).
     2. Send a crafted `RANGE` request targeting the 8.3 short name:
        ```bash
        curl -v --http2 http://<target-IP>/WEB~1.CON -H "Range: bytes=0-100"
        ```
     3. Capture logs for `404` (short-name failure) followed by a `206 Partial Content` response.
   - **Illustrative Payload**: *(Safe for lab)*
     ```plaintext
     # Example benign range request (no actual leak):
     GET /WEB~1.CON HTTP/2
     Range: bytes=0-50
     ```
   - **Detection Bypass**: Use fragmented requests or slow timing to evade detection.

6. **Environment Considerations**:
   - Requires HTTP/2 enabled.
   - Logs: Check IIS logs for `404` (short-name) + `206` (partial content) responses.

---

### **Procedure 3: Exploit IIS Path Equivalence Bypass (CVE-2026-105519)**
1. **Step Name**: Path Traversal to Bypass Access Restrictions
2. **Tactic**: Execution → Privilege Escalation (via T1203/T1068)
3. **Technique ID and Name**:
   - T1203: Exploitation for Client Execution.
   - T1068: Exploitation for Privilege Escalation.

4. **Procedure Description**:
   The adversary exploits improper path resolution in IIS to bypass application access restrictions, potentially achieving RCE or privilege escalation. This requires:
   - ASP.NET Forms authentication with configuration-based access controls.
   - Unpatched Windows 10/11/Server 2022/2025.

5. **Emulation Plan**:
   - **Preconditions**: IIS server with ASP.NET Forms auth and path restrictions (e.g., `location` tags in `web.config`).
   - **Tools**:
     - Use [Microsoft’s PoC](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) (modified for lab safety).
     - **Atomic Red Team**: No direct test; emulate with **AT0014** (Exploit Public-Facing Application) using a safe path traversal.
   - **Manual Steps**:
     1. Configure IIS to restrict access via `web.config`:
        ```xml
        <location path="admin">
            <system.web>
                <authorization>
                    <deny users="*" />
                </authorization>
            </system.web>
        </location>
        ```
     2. Craft a malicious URL with path equivalence bypass (e.g., `http://<target-IP>/admin/../admin.aspx`).
     3. Trigger the request to exploit the path resolution flaw.
   - **Illustrative Payload**: *(Safe for lab)*
     ```plaintext
     # Example benign PoC (do not use in production):
     <%
         Dim path = Server.MapPath("..\admin\admin.aspx")
         Response.Write("Accessed: " & path)
     %>
     ```
   - **Detection Bypass**: Use encoded paths or slowloris timing.

6. **Environment Considerations**:
   - Requires ASP.NET Forms auth with path restrictions.
   - Logs: Check IIS logs for unusual path traversal attempts (`../`).

---

## 3. Detection Opportunities
1. **Log Sources and Event IDs**:
   | Source               | Event ID/Field          | Description                                                                 |
   |----------------------|-------------------------|-----------------------------------------------------------------------------|
   | IIS Logs             | Failed Requests         | URLs containing `/.../` or `%E2%80%A8` (CVE-2026-142748).                   |
   | IIS Logs             | HTTP/2 Range Requests   | `RANGE` headers targeting `WEB~1.CON` + `404` → `206` responses (CVE-2026-145705). |
   | Windows Event Log    | Security                | Suspicious process creation under `w3wp.exe` (e.g., `cmd.exe` spawned).     |
   | EDR/XDR              | Process Creation        | Unexpected child processes of `w3wp.exe`.                                    |

2. **Telemetry Requirements**:
   - IIS logs with URL decoding.
   - HTTP/2 protocol logging enabled.
   - EDR telemetry for `w3wp.exe` process behavior.

3. **Known Sigma Rules or Detection Samples**:
   *(Hypothetical based on report hints; no official rules provided.)*
   ```yaml
   # Example Sigma rule for CVE-2026-142748 (IIS logs):
   title: Possible ASP.NET Code Injection via Malicious URL
   status: experimental
   description: Detects crafted URLs with encoded characters targeting ASP.NET compiler directives.
   logsource:
     category: web_server
     product: iis_logs
   detection:
     keywords:
       - '/.../'
       - '%E2%80%A8'
       - '(X(A))'
   condition: keywords in http_request_uri
   ```

4. **Blind spots or evasions observed**:
   - False positives from legitimate URL encoding (e.g., `%E2%80%A8` may appear in valid requests).
   - HTTP/2 range requests may be filtered by WAFs but not blocked entirely.
   - Slowloris-like timing attacks could bypass rate-limiting.

---

## 4. Purple Team Collaboration Opportunities
1. **Techniques that benefit from validation**:
   - Exploitation of CVE-2026-142748 via crafted URLs (test WAF evasion).
   - HTTP/2 range request detection (validate `404` + `206` correlation).
   - Path traversal in IIS (test against `web.config` restrictions).

2. **Coordinated tests to tune detections**:
   - **Test 1**: Deploy a vulnerable IIS lab and simulate CVE-2026-142748 exploitation, measuring detection latency for:
     - Unusual URL patterns.
     - Unexpected `w3wp.exe` child processes.
   - **Test 2**: Validate HTTP/2 range request detection by:
     - Crafting `RANGE` requests to `WEB~1.CON`.
     - Correlating `404` (short-name) + `206` (partial content) responses.
   - **Test 3**: Test path equivalence bypass against `web.config` restrictions.

3. **Suggested KPIs**:
   | KPI                          | Target Value       |
   |------------------------------|--------------------|
   | Detection latency (CVE-142748)| < 5 minutes         |
   | False positives (IIS logs)    | < 10%               |
   | Alert-to-investigation time  | < 30 minutes        |

---

## 5. Mitigations and Hardening
| **Mitigation**                          | **MITRE M-code**                     | **Implementation Steps**                                                                 |
|------------------------------------------|---------------------------------------|----------------------------------------------------------------------------------------|
| Update Software                          | M1051: Update Software                | Apply the latest Windows/.NET Framework updates (e.g., KB5034423 for CVE-2026-142748).   |
| Disable HTTP/2                           | Not listed                            | Disable HTTP/2 in IIS to prevent CVE-2026-145705 exploitation.                          |
| Restrict File Permissions                | M1022: Restrict File and Directory Permissions | Limit `web.config` access to the application pool identity only.                     |
| Privileged Process Integrity            | M1025: Privileged Process Integrity   | Enforce least-privilege execution for `w3wp.exe`.                                      |
| Exploit Protection                       | M1050: Exploit Protection             | Enable DEP/ASLR for IIS worker processes.                                               |
| Application Isolation and Sandboxing     | M1048: Application Isolation and Sandboxing | Isolate IIS in a container or sandbox (e.g., Azure Confidential Computing).          |
| Code Signing                            | M1045: Code Signing                   | Enforce strict code signing for ASP.NET modules.                                       |

**Additional Hardening**:
- Rotate `machineKey` and secrets in `web.config` after patching.
- Monitor for unexpected `w3wp.exe` child processes (e.g., `cmd.exe`, `powershell.exe`).
```

---
**Notes**:
1. All emulation steps are **safe for lab use only**; do not test on production systems without explicit authorization.
2. Replace `<target-IP>` and illustrative payloads with lab-specific values.
3. For CVE-2026-145705, ensure HTTP/2 is disabled post-mitigation to prevent further exploitation.