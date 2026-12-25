# CTI incident analysis

Cyber threat intelligence products generated from public incident reports by a local LLM pipeline. For each incident the pipeline builds a validated STIX 2.1 bundle mapped to MITRE ATT&CK, then tactical, operational and strategic products on top of it. Only results are published here, not the pipeline.

Each incident folder states its source and the exact input the pipeline was given, and shows the output of every step, with what the step does and why.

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
