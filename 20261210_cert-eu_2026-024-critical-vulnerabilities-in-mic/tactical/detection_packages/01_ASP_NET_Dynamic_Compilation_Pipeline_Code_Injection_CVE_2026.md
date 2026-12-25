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