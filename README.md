# CTI incident analysis

Cyber threat intelligence products generated from public incident reports by a local LLM pipeline. For each incident the pipeline builds a validated STIX 2.1 bundle mapped to MITRE ATT&CK, then tactical, operational and strategic products on top of it. Only results are published here, not the pipeline.

## What the pipeline does

```mermaid
flowchart TD
    R["Public report<br/>CISA, CERT-EU, NCSC UK"] --> G
    subgraph CORE["Core: from report to STIX bundle"]
        G["Generation<br/>the model writes a STIX 2.1 bundle from the report"]
        V["Validation and repair<br/>schema checks, the model repairs, second check"]
        H["Hallucination check, valid identifiers, score"]
        M["ATT&amp;CK mapping<br/>candidates by embedding search, the model picks, code checks"]
        E["Enrichment<br/>ATT&amp;CK mitigations and groups, MISP tags"]
        G --> V --> H --> M --> E
    end
    E --> B[("Final STIX 2.1 bundle")]
    B --> T["Tactical<br/>for detection engineers and hunters<br/>hunt leads, hypotheses, detection rules"]
    B --> O["Operational<br/>for the SOC lead, incident response and the TI team<br/>threat assessment, actor profile, attack flow, mitigation plan"]
    B --> S["Strategic<br/>for the CISO and the board<br/>executive brief, exposure checklist, resilience gaps"]
    T -. reports .-> S
    O -. reports .-> S
```

## Incidents

Each incident folder states its source, the result of the run and the problems found in it, and links the final STIX 2.1 bundle and the reports of the other stages.

| Published by source | Incident | Folder |
|---|---|---|
| 2026-10-20 | SafePay ransomware, CISA AA26-293A | [aa26-293a](aa26-293a/README.md) |
| 2026-12-09 | Active exploitation of vulnerability affecting Microsoft .NET Framework ASP.NET, NCSC UK | [20261209_ncsc-uk_active-exploitation-of-vulnerability-aff](20261209_ncsc-uk_active-exploitation-of-vulnerability-aff/README.md) |
| 2026-12-10 | Critical Vulnerabilities Impacting ASP.NET and .NET Framework Require Immediate Patching, CISA | [20261210_cisa_critical-vulnerabilities-impacting-asp-n](20261210_cisa_critical-vulnerabilities-impacting-asp-n/README.md) |
| 2026-12-10 | 2026-024: Critical Vulnerabilities in Microsoft IIS, .NET Framework and HTTP.sys, CERT-EU | [20261210_cert-eu_2026-024-critical-vulnerabilities-in-mic](20261210_cert-eu_2026-024-critical-vulnerabilities-in-mic/README.md) |
| 2026-12-10 | 2026-025: Critical Vulnerability in F5 BIG-IP Access Policy Manager, CERT-EU | [20261210_cert-eu_2026-025-critical-vulnerability-in-f5-bi](20261210_cert-eu_2026-025-critical-vulnerability-in-f5-bi/README.md) |
| 2026-12-10 | 2026-026: Critical Code Injection Vulnerability in Cisco Secure Email Gateway, CERT-EU | [20261210_cert-eu_2026-026-critical-code-injection-vulnera](20261210_cert-eu_2026-026-critical-code-injection-vulnera/README.md) |
| 2026-12-10 | 2026-027: Critical Vulnerabilities in Citrix NetScaler Products, CERT-EU | [20261210_cert-eu_2026-027-critical-vulnerabilities-in-cit](20261210_cert-eu_2026-027-critical-vulnerabilities-in-cit/README.md) |
| 2026-12-17 | 2026-028: Critical Vulnerability in Cisco ASA and FTD, CERT-EU | [20261217_cert-eu_2026-028-critical-vulnerability-in-cisco](20261217_cert-eu_2026-028-critical-vulnerability-in-cisco/README.md) |
| 2026-12-07 | 2026-023: Critical Zero-Day Vulnerability in Microsoft Exchange Server, CERT-EU | [20261207_cert-eu_2026-023-critical-zero-day-vulnerability](20261207_cert-eu_2026-023-critical-zero-day-vulnerability/README.md) |
