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