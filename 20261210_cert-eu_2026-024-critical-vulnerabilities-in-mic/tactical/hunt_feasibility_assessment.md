## 1. Feasibility Assessment Table

| Lead ID | Hunt Lead                                                                                     | Required data sources                                                                                     | Logging or control gaps (against the stack summary)                          | Existing detection coverage (Covered / Partial / None / Unknown) | Complexity (Low / Med / High) | Estimated effort (S / M / L) | Effort rationale                                                                                     | Recommended disposition                                                                       | Confidence (High / Medium / Low) |
|---------|-----------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------|----------------------------------------------------------------------------|---------------------------|----------------------|----------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------|-------------------------------|
| 1       | Malicious ASP.NET dynamic compilation via crafted URL paths (`%E2%80%A8`, `../`) in IIS logs.   | CloudAppEvents (IIS logs), DeviceNetworkEvents, DeviceFileEvents                                   | None                                                                         | Partial (Sigma: T1505.003 draft rule exists but not deployed/validated)  | High                     | L                      | Requires parsing encoded URLs across multiple tables + correlation with process injection events.   | Convert to detection (draft rule exists; validate and deploy first).                              | Medium                        |
| 2       | HTTP/2 range requests leaking `web.config` secrets (404/206 responses, leaked machine keys).     | CloudAppEvents (HTTP status codes, URL patterns), DeviceNetworkEvents (HTTP/2 traffic)             | Unknown: DNS query logging missing; no confirmation of netflow or HTTP/2 telemetry.                     | None                                                                   | High                     | L                      | Requires cross-table correlation + HTTP/2 protocol analysis; DNS/logging gaps may obscure IOCs.     | Close gap first (confirm HTTP/2/netflow logging).                                                   | Medium                        |
| 3       | Exploitation of CVE-2026-105519 via crafted requests bypassing ASP.NET Forms auth (RCE).           | CloudAppEvents (unusual access patterns), DeviceNetworkEvents, DeviceFileEvents                     | None                                                                         | Partial (KQL: CVE-2026-142748 draft rule exists but not deployed/validated) | Med                     | M                      | Focused on IIS logs + EDR for `w3wp.exe` spawning unexpected processes; KQL rule may suffice.       | Convert to detection (draft rule exists; validate and deploy first).                              | High                          |
| 4       | Outbound connections from compromised IIS servers to **139.59.207.218** for C2/post-exploitation. | DeviceNetworkEvents (outbound connections), CloudAppEvents (optional for context)                   | None                                                                         | None                                                                   | Low                      | S                      | SIEM-native outbound IP filtering; minimal query complexity.                                       | Hunt now                                                                                          | High                          |
| 5       | URLs containing `../%E2%80%A8` or encoded path traversal sequences in IIS logs.                 | CloudAppEvents (URL patterns), DeviceFileEvents (file access)                                        | None                                                                         | Partial (Sigma: T1574 draft rule exists but not deployed/validated)   | Med                     | M                      | Correlate URL patterns with file access events; draft rule may cover detection.                   | Convert to detection (draft rule exists; validate and deploy first).                              | Medium                        |
| 6       | Unexpected child processes spawned by `w3wp.exe` (e.g., shellcode, PowerShell).               | DeviceFileEvents (process creation), CloudAppEvents (optional for context)                           | None                                                                         | None                                                                   | Med                     | M                      | Parent-child process tree analysis; requires EDR/XDR telemetry.                                    | Hunt now                                                                                          | High                          |
| 7       | Disabled HTTP/2 but lingering evidence of leaked `machineKey` in logs (post-exploitation).     | CloudAppEvents (`machineKey` entries), DeviceNetworkEvents (optional for context)                   | Unknown: No confirmation of PowerShell ScriptBlock logging or memory forensics.                          | None                                                                   | Low                      | S                      | Log parsing + configuration audit; gaps may obscure post-exploit activity.                        | Close gap first (confirm PowerShell/ScriptBlock logging).                                           | Medium                        |

---

## 2. Logging and Control Gap Notes
- **Lead 2**: No confirmation of HTTP/2 traffic logging in `DeviceNetworkEvents` or DNS query logging → cannot hunt HTTP/2 range requests without these sources.
- **Lead 7**: No PowerShell ScriptBlock logging or memory forensics confirmed → leaked credentials may go undetected if used in post-exploitation. Requires confirmation of PowerShell telemetry.

---

## 3. Existing Detection Evaluation
- **Lead 1**: Sigma draft rule (T1505.003) exists but is unvalidated. The rule likely covers URL-based code injection detection but may need tuning for encoded characters (`%E2%80%A8`). **Recommendation**: Convert to maintained detection after validation.
- **Lead 3**: KQL draft rule (CVE-2026-142748) exists but is unvalidated. The rule likely detects ASP.NET dynamic compilation activity but may require adjustments for CVE-2026-105519 specifics. **Unmapped ATT&CK ID**: No direct mapping; consider T1059 (Command-Line Interface) or T1078 (Valid Accounts). **Recommendation**: Convert to maintained detection after validation.
- **Lead 5**: Sigma draft rule (T1574) exists but is unvalidated. The rule may cover path traversal detection but needs confirmation for encoded sequences (`%E2%80%A8`). **Recommendation**: Convert to maintained detection after validation.

---

## 4. Resourcing Recommendation
**Analyst Capacity**: Two hunters, ~8 analyst-hours/week combined.
**Sequence**:
1. **Quick Wins (Low Complexity, High Confidence)**:
   - **Lead 4**: Outbound C2 connections (`139.59.207.218`). SIEM-native query; minimal effort (~1 hour). *Assign first*.
   - **Lead 7**: Leaked `machineKey` in logs (if PowerShell logging confirmed, otherwise defer). Log parsing + audit (~1 hour). *Assign second if gaps closed*.

2. **Medium Effort (Med Complexity, Medium Confidence)**:
   - **Lead 6**: Unexpected `w3wp.exe` child processes. Requires EDR/XDR correlation (~2 hours). *Assign third*.
   - **Leads 1/3/5**: Convert draft rules to detections first (detection engineering time required; defer to team with capacity).

**Critical Actions**:
- Confirm HTTP/2/netflow logging for Lead 2 before proceeding.
- Escalate Leads 1, 3, and 5 to detection engineering for rule validation/deployment.

---

## 5. Assumptions and Intelligence Gaps
**Assumptions**:
- All draft rules are functional but unvalidated; no false positives/negatives assumed.
- `CloudAppEvents` = IIS logs, `DeviceNetworkEvents` = netflow/DNS (unknown for HTTP/2).
- Analysts lack detection-engineering skills; hunts must rely on existing telemetry.

**Gaps to Confirm**:
1. Does the stack log **HTTP/2 traffic** in `DeviceNetworkEvents`? If not, Lead 2 cannot be hunted.
2. Is **PowerShell ScriptBlock logging** enabled? If not, Lead 7’s post-exploitation activity may go undetected.
3. Are there **OT/GxP network telemetry sources**? Irrelevant for these leads but note for future.

---

## 6. Validation Status
- **Effort/coverage estimates depend entirely on the ASSUMED stack summary**. Confirm:
  - `DeviceNetworkEvents` includes HTTP/2 traffic (Lead 2).
  - PowerShell ScriptBlock logging exists (Lead 7).
  - Draft rules are deployable without tuning (Leads 1, 3, 5).
- **Coverage marked "Unknown"** was not assumed; these gaps must be resolved before hunting. ATT&CK IDs for Leads 2 and 3 require analyst review as per the original data.