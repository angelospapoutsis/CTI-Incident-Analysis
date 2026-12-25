### 2.3 [T1068.009] Exploitation of IIS Path Equivalence Bypass (CVE-2026-105519)

#### 2.3.1 Detection Rationale
1. **Procedure as observed in the source**:
   > "This flaw allows an unauthenticated attacker to bypass certain application access restrictions, possibly leading to remote code execution."
   >
   > "[New] The vulnerability CVE-2026-105519 ... is due to improper resolution of path equivalence in Microsoft Internet Information Services (IIS) allows an unauthorized attacker to execute code over a network."

2. **What specific behaviour or artifact the detection targets**:
   This rule detects HTTP requests exploiting IIS path traversal via malformed URL paths that bypass directory restrictions by leveraging improper path equivalence resolution. The evidence includes requests containing unusual path constructs such as `../%E2%80%A8` (zero-width space) or similar Unicode characters, which are not standard in legitimate traffic.

3. **Why this is the chosen detection point**:
   Path traversal attacks via malformed URLs are a direct indicator of exploitation attempts against CVE-2026-105519. This detection captures the earliest observable behavior tied to the vulnerability and requires minimal telemetry configuration (IIS Failed Request Logging).

---

#### 2.3.2 Telemetry and Required Fields
| Log Source               | Specific Event or Channel                          | Required Fields                                                                                     | Field Availability Notes                                                                                     |
|--------------------------|----------------------------------------------------|-------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------|
| **Windows IIS Logs**     | Failed Request Logs (FRL)                          | `sc-status`, `cs-method`, `cs-uri-stem`, `c-ip`                                                     | Enabled by default in IIS if configured to log failed requests. Requires `FailedRequestLogging` enabled. |

---

#### 2.3.3 Draft Detection Logic (Sigma)
```yaml
title: Unauthorized IIS Path Traversal via Malformed URL Constructs
id: 78e53a51-e2d9-48a8-9cdc-323d1bce168c
status: experimental
description: |
    Detects exploitation attempts against CVE-2026-105519 by identifying HTTP requests containing malformed path constructs that bypass IIS directory restrictions.
    This rule is designed to alert on requests with unusual Unicode characters or path traversal sequences (e.g., `../%E2%80%A8`) in the URI, which are indicative of attempts to exploit improper path equivalence resolution in IIS.
references:
    - https://attack.mitre.org/techniques/T1068/
    - https://attack.mitre.org/techniques/T1203
author: Detection Engineer
date: 2026-12-24
tags:
    - attack.technique.t1068
    - attack.subtechnique.t1068.009
logsource:
    category: web_server
    product: iis
detection:
    selection:
        # Malformed path constructs indicative of path traversal attempts (evidence from report)
        cs-uri-stem: "*../%E2%80%A8*"  # Zero-width space or similar Unicode bypass characters
        sc-status: "403"              # Expected status for failed access requests (analyst-inferred: typical response for unauthorized path traversal attempts)
    condition: selection
falsepositives:
    - Legitimate applications using non-standard path formats for internal routing.
level: high
```

---

#### 2.3.4 SIEM Portability Notes
| Platform       | Translation Note                                                                                     |
|----------------|----------------------------------------------------------------------------------------------------|
| **Splunk (SPL)** | Use `iis_failed_request_log` table with `cs-uri-stem` field matching regex patterns for malformed paths and `sc-status=403`. |
| **Elastic (ES\|QL)** | Query `event.dataset: "windows.iis.failed_request"` with `http.request.method` and `http.request.path` fields. Use EQL for pattern matching on `http.request.path` containing `../%E2%80%A8` and response status `403`. |
| **Microsoft Sentinel (KQL)** | Use `IISFailedRequestLogs` table with `cs-uri-stem` contains `../%E2%80%A8` and `sc-status == "403"`. |

---

#### 2.3.5 Known Evasions and Limitations
1. **Evasions for this logic**:
   - Attackers may encode paths using different Unicode characters (e.g., `%u2028`, `%u2029`) or obfuscate with double encoding (e.g., `../%252F..`).
   - Use of proxies or intermediate servers to mask the origin IP (`c-ip`).

2. **Coverage gaps**:
   - Does not detect exploitation attempts that do not involve HTTP requests (e.g., direct memory corruption without URL manipulation).
   - May miss variants where path traversal is combined with other techniques (e.g., double extension bypass).

3. **Brittleness factors**:
   - False positives from legitimate applications using non-standard paths (e.g., internal tools, APIs).
   - Requires IIS Failed Request Logging enabled; otherwise, no telemetry for failed requests.

---

#### 2.3.6 False Positive Sources and Tuning
| Likely FP Source                          | Tuning Guidance                                                                                     |
|-------------------------------------------|----------------------------------------------------------------------------------------------------|
| Internal applications using `../` paths   | Whitelist known internal IPs or paths used by legitimate tools (e.g., `192.168.x.x/../`).         |
| Debugging tools generating malformed URLs | Exclude specific user agents or IPs associated with development environments.                     |

---

#### 2.3.7 Validation Test
1. **Atomic Red Team reference**:
   No direct Atomic Red Team mapping identified.

2. **Manual reproduction steps** (for test environment):
   - Enable IIS Failed Request Logging on a Windows Server 2022/2025 VM.
   - Configure a test web application with restricted access to a directory (e.g., `C:\Inetpub\Restricted`).
   - Use curl or Postman to send a request:
     ```bash
     curl http://<IIS_SERVER>/restricted/../%E2%80%A8file.txt
     ```
   - Verify the request appears in IIS logs with `sc-status: 403` and malformed path.

3. **Expected telemetry**:
   - `cs-uri-stem`: `/restricted/../%E2%80%A8file.txt`
   - `sc-status`: `403`

4. **Pass/Fail criteria**:
   - **Pass**: Rule triggers on requests with malformed paths (`cs-uri-stem` containing `../%E2%80%A8`) and status code `403`.
   - **Fail**: No alerts for legitimate traffic or false positives from internal tools.