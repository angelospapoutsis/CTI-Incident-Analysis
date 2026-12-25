# 2026-027: Critical Vulnerabilities in Citrix NetScaler Products

| | |
|---|---|
| Source | [2026-027: Critical Vulnerabilities in Citrix NetScaler Products](https://cert.europa.eu/publications/security-advisories/2026-027/), CERT-EU, 2026-12-10, CC BY 4.0 |
| Input | the report's text, 929 words |
| Run | 2026-12-22, local LLM (ministral-3:8b) on one 8 GB GPU |

## Result

| run | hours | objects | attack-patterns | IOCs | IOCs not in text | ATT&CK accepted | shared with server | error cells | LLM calls | max prompt tok | truncated |
|---|---|---|---|---|---|---|---|---|---|---|---|
| server (Mistral-Small-3.2-24B Q5_K_M) | 1.94 | 97 | 29 | 8 | 0 | 39 | 39 | 0 | 0 | None | 0 |
| 20261210_cert-eu_2026-027-critical-vulnerabilities-in-cit | 2.37 | 53 | 12 | 8 | 4 | 8 | 1 | 2 | 46 | 26491 | 0 |

20261210_cert-eu_2026-027-critical-vulnerabilities-in-cit - IOC values not in the source text: 13.1-37.295, 13.1-64.42, 14.1-73.63, Citrix NetScaler ADC and NDcPP

20261210_cert-eu_2026-027-critical-vulnerabilities-in-cit ran on its own source, not on the server's text, so only its own row counts: CERT-EU, published 2026-12-10, CC BY 4.0, https://cert.europa.eu/publications/security-advisories/2026-027/

## Problems

Found by run_problems.py from the run's own files. The checks look at form, not at whether the content is right.

- Error in cell 102: AttributeError: 'str' object has no attribute 'get'
- Error in cell 104: TypeError: string indices must be integers, not 'str'
- IOC values that are not in the source text: 13.1-37.295, 13.1-64.42, 14.1-73.63, Citrix NetScaler ADC and NDcPP
- ATT&CK: 40 mappings proposed, 8 accepted, 11 rejected by the checks, 13 refuted in the review; 9 x technique … was not among the candidates offered for this behaviour; 6 x tactic … is not a valid tactic for … (valid: …); 2 x supporting sentence is not verbatim in the source text

## Files

**core** (ended: yes):
- [final_bundle.json](core/final_bundle.json)
- [attack_navigator_layer.json](core/attack_navigator_layer.json)
- [misp_event_tags.json](core/misp_event_tags.json)

**tactical** (ended: did not run)

**operational** (ended: did not run)

**strategic** (ended: did not run)
