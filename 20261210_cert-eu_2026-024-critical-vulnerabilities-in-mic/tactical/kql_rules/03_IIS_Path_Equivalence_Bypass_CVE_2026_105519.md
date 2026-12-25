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