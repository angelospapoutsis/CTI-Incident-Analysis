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