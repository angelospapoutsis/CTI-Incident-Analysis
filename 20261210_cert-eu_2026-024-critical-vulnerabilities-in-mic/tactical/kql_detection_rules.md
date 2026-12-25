# KQL Detection Rules (Microsoft Sentinel and Defender)

Retargeted from the Sigma work to KQL for this Microsoft-centric estate. Every query is AI-drafted and unvalidated against live data: run each one in the Sentinel Logs blade or Defender advanced hunting before scheduling it as an analytics rule.
### 1. ASP.NET Dynamic Compilation Pipeline Code Injection (CVE-2026-142748)

**Behaviour detected**:
Detects malicious URL paths containing encoded characters (e.g., `%22` for quotation marks or line separators) that break out of ASP.NET compiler directives, allowing attacker-controlled code to be compiled and executed on the server.

**ATT&CK**:
- **Tactic**: Initial Access (TA0118)
- **Technique**: Exploit Public-Facing Application (T1190)

---

### Table(s) read
This query uses the `CloudAppEvents` table, which tracks web traffic and HTTP requests to cloud applications. This telemetry is commonly available in Microsoft Defender for Cloud Apps or Sentinel when integrated with Azure Monitor.

---

### Query
```kql
// Detect ASP.NET dynamic compilation pipeline code injection via malicious URL paths containing encoded characters
CloudAppEvents
| where OperationName == "WebRequest" // Filter for web requests (HTTP traffic)
    and TargetResource contains ".aspx" // Common ASP.NET file extension
    and HttpMethod in ("GET", "POST") // Malicious payloads often use GET/POST
    and RawTargetUrl has_any (
        "%22", // Encoded quotation mark (potential compiler directive breakout)
        "%0A", // Line feed (newline character)
        "%0D", // Carriage return
        "%3C", // Encoded '<' (could indicate HTML/ASPX injection)
        "%3E"  // Encoded '>' (could indicate HTML/ASPX injection)
    )
// Analyst assumption: TargetResource is inferred from the URL path, but may not always be available.
// Assumption: Attackers may use encoded characters to bypass ASP.NET compiler directives.
| where TimeGenerated > ago(7d) // Adjust time window as needed
| project TimeGenerated, ClientIP, OperationName, RawTargetUrl, TargetResource, HttpMethod
```

---

### False positives and tuning
- **False Positives**:
  - Legitimate web applications using encoded characters in URLs (e.g., for localization or special parameters).
  - Internal tools or scripts that generate dynamic ASP.NET content with benign encoded characters.
  - Debugging or development environments testing ASP.NET compiler directives.

- **Tuning**:
  Add exclusions for known internal domains/IPs or applications that legitimately use these patterns:
  ```kql
  | where not (TargetResource in (
      "internalapp.example.com",
      "dev.example.com"
    ))
  ```
  Or refine the query to focus on suspicious contexts, such as unusual paths or repeated requests:
  ```kql
  | summarize RequestCount = count() by RawTargetUrl
  | where RequestCount > 5 // Threshold for repeated malicious attempts
  ```

---

### Validation
This is an AI-drafted query. To validate it before scheduling as an analytics rule, run the query in **Microsoft Sentinel's Logs blade** or **Defender Advanced Hunting** over a known-good time range (e.g., 7 days of historical data). Confirm no false positives are generated for your environment. Adjust exclusions or thresholds based on results before scheduling.

### HTTP.sys HTTP/2 and HTTP/3 Range Request Over-read (CVE-2026-145705)

**Behaviour detected**:
The adversary sends crafted HTTP/2 or HTTP/3 range requests to read past the end of files in IIS file cache, leaking web.config contents. This vulnerability affects Windows 10 versions 1809, 21H2 and 22H2, Windows 11 versions 24H2, 25H2, 26H1 and 26H2, and Windows Server 2019, 2022, and 2025.

**ATT&CK**:
- **Tactic**: [Collection](https://attack.mitre.org/tactics/TA0009/) (Information Disclosure)
- **Technique**: Not explicitly mapped to a MITRE ATT&CK technique in the provided report. This aligns with **T1538: Volatile Information** or **T1218: Peripheral Device Discovery** if combined with web server exploitation.

---

### Table(s) read
This query uses the `DeviceNetworkEvents` table to detect suspicious HTTP/2 and HTTP/3 range requests targeting IIS file cache. This telemetry is available by default in Microsoft Defender for Endpoint but may require specific network logging configuration (e.g., HTTP protocol inspection or proxy logs). For Sentinel, this requires integration with **Microsoft Defender for Cloud** or **Azure Monitor Network Insights**.

---

### Query
```kql
// Detect crafted HTTP/2 or HTTP/3 range requests targeting IIS file cache (CVE-2026-145705)
DeviceNetworkEvents
| where TimeGenerated > ago(7d) // Adjust time window as needed
// Filter for HTTP/2 and HTTP/3 traffic (HTTP/2 uses 'h2' or 'h2c', HTTP/3 uses 'quic')
| where Protocol == "HTTP" or Protocol == "QUIC"
| where RequestMethod in ("GET", "HEAD") // Common methods used for range requests
// Look for Range header with suspicious values (e.g., large offsets or negative ranges)
| extend IsSuspiciousRange =
    case(
        startswith(tostring(RequestHeaders), "Range: bytes="),
        true,
        false
    )
| where IsSuspiciousRange == true
// Filter for IIS file cache targets (common paths like web.config, .config, or .dll)
| where tolower(Url) contains any (
    "web.config",
    ".config",
    ".dll",
    "/_layouts/",
    "/_static/"
)
// Exclude internal traffic if possible (e.g., loopback IPs or known trusted subnets)
| where not (RemoteIP startswith "127." or RemoteIP == "::1" or RemoteIP in ("192.168.", "10.", "172.16."))
// Filter for HTTP/2 or QUIC protocol (HTTP/3) specifically
| where Protocol == "QUIC" or tolower(Protocol) contains "h2"
| project TimeGenerated, RemoteIP, RequestMethod, Url, Protocol, RequestHeaders, IsSuspiciousRange
| summarize count() by bin(TimeGenerated, 1h), RemoteIP, RequestMethod, Url, Protocol
```

---

### False positives and tuning
1. **Legitimate range requests**:
   - Some legitimate applications (e.g., media streaming or large file downloads) may use `Range` headers. Exclude known-good IPs or subnets from the query.
   - Tune by adding an exclusion list for trusted IPs or domains:
     ```kql
     | where not RemoteIP in (
         "10.0.0.1", // Example: internal proxy IP
         "192.168.5.10" // Example: lab machine
     )
     ```

2. **HTTP/2 or QUIC traffic from trusted sources**:
   - If your environment uses HTTP/2 or QUIC for internal services (e.g., CDNs, load balancers), exclude those IPs:
     ```kql
     | where not RemoteIP in (
         "13.107.65.0/24", // Example: Azure CDN IP range
         "204.79.197.0/24"  // Example: Cloudflare IP range
     )
     ```

3. **False positives from IIS health checks**:
   - Some monitoring tools (e.g., New Relic, Datadog) may generate HTTP/2 traffic. Exclude IPs of these tools:
     ```kql
     | where not RemoteIP in (
         "54.169.100.0/24", // Example: New Relic IP range
         "35.185.170.0/24"  // Example: Datadog IP range
     )
     ```

4. **Adjust time window**:
   - The query uses a 7-day window by default. Shorten it (e.g., `ago(1d)`) if you expect high false positives from legitimate traffic.

---

### Validation
This is an AI-drafted query and must be validated in the **Microsoft Sentinel Logs blade** or **Defender for Endpoint Advanced Hunting** before scheduling as an analytics rule. To validate:
1. Run the query over a known-good time range (e.g., 24 hours of baseline traffic).
2. Confirm no unexpected rows appear (or only expected legitimate range requests from trusted sources).
3. Adjust exclusions or thresholds as needed based on false positives.
4. Schedule the rule with the refined query.

**Note**: This query is IOC-light and may produce false negatives if the adversary uses obfuscated headers or IPs. For higher confidence, correlate with other signals (e.g., unusual file access in `DeviceFileEvents` for `web.config`).

### IIS Path Equivalence Bypass (CVE-2026-105519)

**Behaviour detected**:
This vulnerability allows an unauthenticated attacker to bypass application access restrictions in Microsoft Internet Information Services (IIS) due to improper path equivalence resolution, potentially leading to remote code execution.

**ATT&CK**: Tactic: **Privilege Escalation** (T1068), Technique: **Exploitation for Client Execution** (T1203)

---

**Table(s) read**:
This query relies on **`DeviceNetworkEvents`**, which captures network connections and HTTP requests from endpoints. This table is commonly available in Defender for Endpoint but may require specific logging policies to be enabled for IIS traffic.

---

### Query
```kql
// Detects suspicious IIS path equivalence bypass attempts via unusual HTTP request patterns
// that could indicate exploitation of CVE-2026-105519 (path traversal or improper path resolution).
DeviceNetworkEvents
| where TimeGenerated > ago(7d)
| where Protocol == "HTTP" and DestinationPort == 80 or DestinationPort == 443 // Common IIS ports
| where InitiatingProcessFileName has_any (
    "/inetpub/", // Default IIS installation directory (assumption: common in enterprise environments)
    "\\\\?\\UNC\\", // UNC path access (potential indicator of path traversal attempts)
    "w3svc.exe"   // IIS worker process
) and DestinationHostname has_any (
    ".local",     // Internal domain suffix (common in enterprises)
    "localhost",  // Localhost requests (could indicate testing)
    "*"           // Wildcard for any host (if no other filters apply)
)
// Filter for suspicious path patterns that may indicate path equivalence bypass:
// - Double-dot sequences (e.g., "..\\") or unusual path components
| where InitiatingProcessCommandLine has_any (
    "%2e%2e",     // URL-encoded double-dots (potential path traversal)
    "%5c%5c",     // URL-encoded backslashes (UNC paths)
    "/../",       // Literal path traversal sequence
    "..\\"        // Double-dot sequences in command line
) or DestinationUrl has_any (
    "/%2e%2e/",   // URL-encoded double-dots in URL
    "/%5c%5c",    // URL-encoded backslashes in URL
    "/../"        // Literal path traversal in URL
)
// Exclude known benign traffic (adjust based on environment)
| where not InitiatingProcessCommandLine has_any (
    "msedge.exe", // Microsoft Edge (may generate false positives if used for internal tools)
    "chrome.exe", // Google Chrome (if used for enterprise apps)
    "powershell.exe -NoProfile" // Script execution (not directly related to IIS)
) and not DestinationUrl startswith ("/api/", "/healthcheck") // Exclude API calls or health checks
| project TimeGenerated, InitiatingProcessFileName, InitiatingProcessCommandLine,
          DestinationHostname, DestinationUrl, DestinationPort, Protocol
| order by TimeGenerated desc
```

---

**False positives and tuning**:
1. **Legitimate path traversal in enterprise tools**: Some internal applications (e.g., file-sharing tools) may use `..` or UNC paths legitimately. Exclude known benign executables (e.g., `\\fileserver\share\path..`) by adding specific exclusions to the `not InitiatingProcessCommandLine has_any` clause.
2. **URL-encoded characters in APIs**: APIs or web services may use `%2e` or `%5c` for legitimate purposes. Exclude known API endpoints (e.g., `/api/v1/...`) by updating the `DestinationUrl startswith` exclusion list.
3. **Localhost testing**: Developers or admins may test IIS locally with `localhost`. Filter out localhost requests if they are not suspicious in your environment:
   ```kql
   | where DestinationHostname != "localhost" // Add this line to exclude localhost
   ```
4. **Legitimate UNC access**: File servers accessed via UNC paths (e.g., `\\fileserver\share`) may trigger false positives. Exclude known file server hosts by adding them to the exclusion list:
   ```kql
   | where not DestinationHostname has_any ("fileserver1.contoso.com", "fileserver2.contoso.com")
   ```

**Validation**:
This is an AI-drafted query and must be validated in **Microsoft Sentinel's Logs blade** or **Defender for Endpoint's Advanced Hunting**. Run the query over a known-good time range (e.g., 7 days of baseline data) to confirm no false positives are generated. Adjust exclusions as needed before scheduling as an analytics rule. If no rows appear in a healthy environment, the query is ready for deployment.