# Critical Vulnerabilities Impacting ASP.NET and .NET Framework Require Immediate Patching

| | |
|---|---|
| Source | [Critical Vulnerabilities Impacting ASP.NET and .NET Framework Require Immediate Patching](https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching), CISA, 2026-12-10, US government work; joint advisories are marked TLP:CLEAR |
| Input | the report's text, 685 words |
| Run | 2026-12-17, local LLM (llama3.1:8b) on one 8 GB GPU |

## Result

| run | hours | objects | attack-patterns | IOCs | IOCs not in text | ATT&CK accepted | shared with server | error cells | LLM calls | max prompt tok | truncated |
|---|---|---|---|---|---|---|---|---|---|---|---|
| server (Mistral-Small-3.2-24B Q5_K_M) | 1.94 | 97 | 29 | 8 | 0 | 39 | 39 | 0 | 0 | None | 0 |
| 20261210_cisa_critical-vulnerabilities-impacting-asp-n | 2.44 | 59 | 14 | 6 | 6 | 0 | 0 | 2 | 28 | 20609 | 0 |

20261210_cisa_critical-vulnerabilities-impacting-asp-n - IOC values not in the source text: 192.0.2.140, 198.51.100.73, 203.0.113.118, manifests.harborlull.example, relay.kilnshade.example, vault-drop.ledgermire.example

20261210_cisa_critical-vulnerabilities-impacting-asp-n ran on its own source, not on the server's text, so only its own row counts: CISA, published 2026-12-10, US government work; joint advisories are marked TLP:CLEAR, https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching

## Problems

Found by run_problems.py from the run's own files. The checks look at form, not at whether the content is right.

- Error in cell 97: RuntimeError: 'validated_CTI_with_valid_ids.json' does not correspond to the source text: none of its 14 named objects occur in the report. An upstream cell most likely faile
- Error in cell 99: JSONDecodeError: Expecting value: line 84 column 20 (char 2868)
- 2 model calls were cut at the output limit (52 minutes; calls 18, 25)
- IOC values that are not in the source text: 192.0.2.140, 198.51.100.73, 203.0.113.118, manifests.harborlull.example, relay.kilnshade.example, vault-drop.ledgermire.example
- ATT&CK: 104 mappings proposed, 0 accepted, 104 rejected by the checks, 0 refuted in the review; 104 x stix_object_ref … is not an attack-pattern in the bundle; 94 x supporting sentence is not verbatim in the source text; 9 x tactic … is not a valid tactic for … (valid: …)

## Files

**core** (ended: yes):
- [final_bundle.json](core/final_bundle.json)
- [attack_navigator_layer.json](core/attack_navigator_layer.json)
- [misp_event_tags.json](core/misp_event_tags.json)

**tactical** (ended: did not run)

**operational** (ended: did not run)

**strategic** (ended: did not run)
