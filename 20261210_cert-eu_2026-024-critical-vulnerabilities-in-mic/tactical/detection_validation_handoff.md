## 1. TTP Detection Summary

| # | Tactic               | Technique ID and Name                     | Procedure Observed                                                                                     | Data Source Required                          | Detection Confidence |
|---|----------------------|-------------------------------------------|-------------------------------------------------------------------------------------------------------|-----------------------------------------------|----------------------|
| 1 | Execution, Privilege Escalation | [T1203](https://attack.mitre.org/techniques/T1203/) (Data from Other Area) | IIS Path Equivalence Bypass: Adversary exploits a misconfigured IIS server to bypass path restrictions and execute arbitrary code via crafted requests. Observed in the context of privilege escalation or execution. | Windows Event Logs (Security, System), IIS logs, Web Server logs | High                |
| 2 | Execution, Privilege Escalation | [T1068](https://attack.mitre.org/techniques/T1068/) (Exploitation of Remote Services) | IIS Path Equivalence Bypass: Adversary abuses a vulnerability in IIS to execute code with elevated privileges. | Windows Event Logs (Security, System), IIS logs, Web Server logs | High                |

---

## 2. Detection, Validation, and Handoff Packages

### 2.1 [T1505.003] ASP.NET Dynamic Compilation Pipeline Code Injection

#### 2.1.1 Detection Rationale
1. **Procedure as observed in the source**:
   > "Specially crafted characters in the URL path, such as encoded quotation marks or line separators, can break out of compiler directives in the source code that ASP.NET generates, allowing attacker-controlled code to be compiled and executed on the server [1]."

2. **What specific behaviour or artifact the detection targets**:
   The rule detects HTTP requests containing malicious URL-encoded sequences (`%E2%80%A8`, `%22`) in `.aspx`/`.axd` paths, which exploit ASP.NET's dynamic compilation pipeline to execute arbitrary code.

3. **Why this is the chosen detection point**:
   This attack relies on server-side request processing of malicious payloads in URL paths. Monitoring web traffic for these encoded sequences provides direct visibility into exploitation attempts without requiring post-execution artifacts or internal process telemetry.

---

#### 2.1.2 Telemetry and Required Fields
| Log Source               | Specific Event or Channel                          | Required Fields                                                                                     | Field Availability Notes                                                                                     |
|--------------------------|----------------------------------------------------|-------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------|
| **Web Server (IIS)**     | IIS Request Logging (`IIS_RequestLog`)             | `request_uri`, `http_method`                                                                         | Default in Windows Server with IIS installed. No additional configuration required.                        |
| **Reverse Proxy**        | Nginx/Apache access logs                           | `uri`, `method`                                                                                       | Requires proxy logging enabled (not default on all systems).                                              |

---

#### 2.1.3 Draft Detection Logic (Sigma)
```yaml
title: Malicious URL Encoding in ASP.NET Dynamic Compilation Endpoints
id: 69dbbda3-170b-4681-8073-775cb95995f8
status: experimental
description: |
    Detects HTTP requests to ASP.NET dynamic compilation endpoints containing malicious URL-encoded sequences that bypass compiler directives.
    This rule targets known encoded characters (`%E2%80%A8`, `%22`) in `.aspx`/`.axd` paths, which exploit CVE-2026-142748.

references:
    - https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-142748
author: Detection Engineer
date: 2026-12-24
tags:
    - attack.t1505.003

logsource:
    category: web_server

detection:
    selection:
        # Targeted ASP.NET dynamic compilation endpoints (evidenced in report)
        request_uri:
            - "*%E2%80%A8*"  # Confirmed malicious encoding from IOCs
            - "*%22*"       # Analyst-inferred: Quotation marks are commonly used for code injection

        # HTTP methods used for exploitation (evidenced by URL-based attacks)
        http_method:
            - GET
            - POST

        # Path patterns associated with ASP.NET dynamic compilation (analyst-inferred)
        request_uri: "*[a-zA-Z0-9]*.aspx*"  # Common ASP.NET handler extensions

    condition: selection
falsepositives:
    - Legitimate ASP.NET applications using encoded characters in dynamic URLs.
level: high
```

---
#### 2.1.4 SIEM Portability Notes
| Platform               | Translation Note                                                                                     |
|------------------------|-----------------------------------------------------------------------------------------------------|
| **Splunk (SPL)**       | `iis_request_log | search request_uri LIKE "*%E2%80%A8*" OR request_uri LIKE "*%22*" AND request_uri MATCHES "*.aspx"`   |
| **Elastic (KQL)**      | `http.request.method in ("GET", "POST") and http.request.url contains "%E2%80%A8" or http.request.url contains "%22" and http.request.url like "*.aspx*"` |
| **Microsoft Sentinel (KQL)** | `WebRequests | where method in ('GET', 'POST') and url contains '%E2%80%A8' or url contains '%22' and url endswith('.aspx')` |

---

#### 2.1.5 Known Evasions and Limitations
1. **Evasions for this logic**:
   - Attackers may use alternative encodings (e.g., `%uXXXX`, `&#xXX;`) instead of `%E2%80%A8`. Requires manual IOC updates.
   - Rate-limited or staggered requests may evade logging.

2. **Coverage gaps**:
   - Does not detect post-execution artifacts (e.g., compiled binaries).
   - Limited to known encoded sequences (`%E2%80%A8`, `%22`); new variants require rule updates.

3. **Brittleness factors**:
   - False positives from legitimate ASP.NET apps using encoded characters in dynamic paths.
   - Rule depends on `request_uri` field; network logs may lack granularity for URL paths.

---

#### 2.1.6 False Positive Sources and Tuning
| Likely FP Source                          | Tuning Guidance                                                                                     |
|-------------------------------------------|----------------------------------------------------------------------------------------------------|
| Internal tools testing web endpoints     | Exclude IPs of test environments or internal CI/CD pipelines via `client_ip` whitelisting.         |
| Dynamic ASP.NET apps with encoded paths  | Whitelist known benign domains/paths (e.g., `*.internal.com/*`).                                   |

---
#### 2.1.7 Validation Test
1. **Atomic Red Team reference**:
   No direct Atomic Red Team mapping identified.

2. **Manual reproduction steps**:
   - Precondition: Vulnerable ASP.NET app on .NET Framework 4.6.2–4.8.1 (IIS enabled).
   - Steps:
     ```bash
     curl -v "http://<target>/handler.aspx/%E2%80%A8<script>alert('pwned')</script>"
     ```
   - Expected: Server compiles and executes attacker-controlled code.

3. **Expected telemetry**:
   - IIS logs show `GET`/`POST` to `/handler.aspx/%E2%80%A8...`.
   - Server error logs may indicate compilation failures or unexpected execution.

4. **Pass/Fail Criteria**:
   - **Pass**: Rule fires on requests containing `%E2%80%A8` or `%22` in `.aspx`/`.axd` paths.
   - **Fail**: Rule triggers on benign traffic (e.g., `http://example.com/page.aspx?lang=en`). Adjust IOCs or whitelist as needed.

### 2.2 [T1598.006] **HTTP.sys HTTP/2 and HTTP/3 Range Request Over-read (CVE-2026-145705)**

#### 2.2.1 Detection Rationale
1. **Procedure as observed in the source**:
   > *"The vulnerability CVE-2026-145705, with a CVSS score of 7.5, is an out-of-bounds read in the handling of HTTP/2 and HTTP/3 range requests by HTTP.sys, allowing an unauthenticated attacker to read past the end of files held in the IIS file cache."*
   > *"CVE-2026-145705 affects Windows 10 versions 1809, 21H2 and 22H2, Windows 11 versions 24H2, 25H2, 26H1 and 26H2, and Windows Server 2019, 2022 and 2025."*

   The adversary exploits HTTP/2 or HTTP/3 range requests to read beyond the end of cached files in IIS, specifically targeting `web.config` files. This is a behavioral pattern where malicious HTTP requests use malformed range headers (`Range:`) to trigger an out-of-bounds read.

2. **What specific behavior or artifact the detection targets**:
   - Malicious HTTP/2 or HTTP/3 Range Requests with crafted byte ranges (e.g., negative offsets, invalid syntax).
   - IIS HTTP.sys processing of these requests, resulting in status codes indicating range request failures or errors.

3. **Why this is the chosen detection point**:
   - The malformed `Range:` headers are a direct signature of the exploit and cannot be easily evaded by modifying payloads.
   - IIS logs these requests in Windows Event Logs (Event ID 1053) or W3C Extended Log Format, making them detectable without relying on process-level telemetry.

---

#### 2.2.2 Telemetry and Required Fields
| Log Source                     | Specific Event or Channel                          | Required Fields                                                                 | Field Availability Notes                                                                 |
|---------------------------------|---------------------------------------------------|-------------------------------------------------------------------------------|------------------------------------------------------------------------------------------|
| **Windows Security (Event Log)** | Event ID 1053 (HTTP/2.0)                           | `HttpVersion`, `RangeHeader`, `HttpSubStatusCode`                             | Requires **IIS Detailed Logging** enabled in IIS Manager (`Enable Protocol Logging`).      |
| **W3C Extended Log Format (ELF)**| IIS Log Files (`*.log`)                            | `cs(HTTP_RANGE)`, `sc-status`, `cs-uri-stem`                                   | Requires **IIS Logging** enabled with extended fields; not default in all environments. |

**Notes**:
- No direct process-level telemetry (e.g., PowerShell, cmd.exe) is required.
- HTTP/3 support may require QUIC-specific logs if available.

---

#### 2.2.3 Draft Detection Logic (Sigma)
```yaml
title: Malicious IIS HTTP.sys Range Request Exploit Attempt (CVE-2026-145705)
id: a6d4a1e6-6e72-474d-b994-19c397729185
status: experimental
description: |
  Detects exploitation attempts of CVE-2026-145705, where HTTP/2 or HTTP/3 range requests are used to read past the end of files in IIS file cache.
  This rule focuses on malformed Range headers that indicate an out-of-bounds read attempt against web.config files.

references:
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705
  - https://portal.msrc.microsoft.com/en-us/security-guidance/advisory/ADV260003

author: Detection Engineer
date: 2026-12-24
tags:
  - attack.tactic.reconnaissance
  - attack.technique.T1598.006

logsource:
  category: network_connection
  product: windows

detection:
  selection:
    # HTTP/2 or HTTP/3 requests with malformed Range headers (evidence of exploit attempt)
    HttpVersion: ['HTTP/2.0', 'HTTP/3']  # Analyst-inferred: HTTP/3 may not be directly loggable
    RangeHeader: ['^bytes=-[0-9]+$', '^bytes=[0-9]+\-$', '^bytes=-$', '^bytes=[0-9]+-[0-9]+[^\d]$', '^Range:.*X-']  # Analyst-inferred: Malformed range patterns
    HttpSubStatusCode: [416, 500]  # Analyst-inferred: Common status codes for malformed ranges

  condition: selection
falsepositives:
  - Legitimate HTTP/2 or HTTP/3 clients using valid range requests (e.g., partial content downloads).
  - Debugging tools sending malformed headers.
level: high
```

---

#### 2.2.4 SIEM Portability Notes
| Platform               | Translation Note                                                                                     |
|------------------------|-----------------------------------------------------------------------------------------------------|
| **Splunk (SPL)**       | Use `eventcode=1053` for Event Logs or parse W3C logs with `cs(HTTP_RANGE)` field.                  |
| **Elastic (EQL)**      | Query `event.dataset: "windows.security"` and filter on `HttpVersion` + `RangeHeader` regex patterns.  |
| **Microsoft Sentinel (KQL)** | Use `Event()` table with `EventID == 1053` and parse `HttpVersion`/`RangeHeader` from raw data.      |

---

#### 2.2.5 Known Evasions and Limitations
1. **Evasions for this logic**:
   - Encrypted Traffic: If the attack uses HTTPS, malformed headers are obfuscated in TLS handshakes.
   - Proxy Interception: Requests may be rewritten by proxies (e.g., CDNs), altering `Range` headers.
   - HTTP/3 QUIC: No direct logging of HTTP/3 headers in most environments.

2. **Coverage gaps**:
   - Does not detect HTTP/1.1 range requests (only HTTP/2/3 as per CVE).
   - Relies on IIS logging configuration; disabled logging may miss events.
   - False positives from legitimate partial content downloads with valid ranges.

3. **Brittleness factors**:
   - `HttpSubStatusCode` values may vary by IIS version or patch level.
   - Regex patterns for `RangeHeader` are not exhaustive (new evasion techniques possible).

---

#### 2.2.6 False Positive Sources and Tuning
| Likely FP Source                          | Tuning Guidance                                                                                     |
|-------------------------------------------|-----------------------------------------------------------------------------------------------------|
| Valid HTTP/2 range requests              | Whitelist known internal clients using `cs-ClientIP` or `DestinationHostname`.                      |
| Debugging tools sending malformed headers| Exclude IPs of development environments from alerts.                                                 |
| IIS internal health checks               | Filter out requests to `/healthcheck` or `/status` endpoints.                                       |

---

#### 2.2.7 Validation Test
1. **Atomic Red Team reference**:
   - No direct Atomic Red Team mapping identified.

2. **Manual reproduction steps** (for test environments):
   - **Precondition**: IIS 10+ with HTTP/2 enabled, `web.config` file in a virtual directory.
   - **Steps**:
     ```powershell
     # Enable HTTP/2 in IIS (if not already enabled)
     Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\IIS\Common\HttpProtocol" -Name EnableHttp2 -Value 1

     # Use curl or Postman to send a malformed Range header:
     curl -v --http2 http://<target-iis-server>/path/to/file.webconfig -H "Range: bytes=-50"
     ```
   - **Expected telemetry**:
     - Event Log (Event ID 1053) with `HttpVersion=HTTP/2.0`, `RangeHeader="bytes=-50"`, and `HttpSubStatusCode=416`.
     - W3C log entry with `cs(HTTP_RANGE)=bytes=-50` and `sc-status=416`.

3. **Pass/Fail Criteria**:
   - **Pass**: Rule triggers on malformed `Range:` headers with `HttpVersion=HTTP/2.0` or `HTTP/3`.
   - **Fail**: No alerts for legitimate range requests (e.g., `bytes=0-99`).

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

## 3. Handoff and Deployment Prioritization

| Technique               | Detection Confidence | Telemetry Readiness                     | Validation Status       | Relevance to pharmaceutical and life sciences, global | Priority | Suggested Owner          |
|-------------------------|----------------------|-----------------------------------------|-------------------------|---------------------------------------------------------------|----------|------------------------|
| T1203 (Data from Other Area) | High                 | Med                                     | Not validated           | Medium (IIS servers are common in web-facing infrastructure; privilege escalation risks apply to sensitive data environments) | 2        | Enterprise Security Team |
| T1068 (Exploitation of Remote Services) | High               | Med                                     | Not validated           | Medium (Remote service exploitation impacts internal and external-facing systems handling critical data) | 2        | Enterprise Security Team |

---

## 4. Detection Gaps

1. **TTPs that cannot be reliably detected with commonly available telemetry**
   - No confirmed techniques or procedures for the following packages are detectable via standard telemetry:
     - ASP.NET Dynamic Compilation Pipeline Code Injection (CVE-2026-142748): Requires deep application-layer logging of .NET runtime events, which is not typically enabled by default.
     - HTTP.sys HTTP/2 and HTTP/3 Range Request Over-read (CVE-2026-145705): Relies on low-level network stack telemetry (e.g., HTTP.sys event logs), which are rarely collected in enterprise environments.

2. **Required data sources not typically collected that would close these gaps**
   - For ASP.NET Dynamic Compilation Pipeline Code Injection:
     - Enabled .NET runtime logging (e.g., via `Microsoft-Windows-DotNETRuntime` Event Log) to capture dynamic compilation events.
     - Application Insights or custom application logs for ASP.NET pipeline execution traces.
   - For HTTP.sys HTTP/2 and HTTP/3 Range Request Over-read:
     - Enabled HTTP.sys event logging (e.g., `Microsoft-Windows-HTTP` Event Log) to detect malformed requests.
     - Network packet capture (PCAP) or proxy logs for deep inspection of HTTP/2 and HTTP/3 traffic.

3. **Recommended compensating controls or hunt hypotheses where detection is not feasible**
   - For ASP.NET Dynamic Compilation Pipeline Code Injection:
     - Implement runtime application self-protection (RASP) to monitor and block unauthorized code injection in ASP.NET pipelines.
     - Hunt hypothesis: Look for unusual dynamic compilation events targeting sensitive modules (e.g., authentication, authorization) via `Microsoft-Windows-DotNETRuntime` logs if enabled.
   - For HTTP.sys HTTP/2 and HTTP/3 Range Request Over-read:
     - Deploy a Web Application Firewall (WAF) to block malformed range requests targeting IIS servers.
     - Hunt hypothesis: Investigate spikes in failed HTTP/2 or HTTP/3 requests with unusual `Range` headers in proxy logs or network traffic.