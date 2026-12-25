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