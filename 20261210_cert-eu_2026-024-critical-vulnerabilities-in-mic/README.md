# 2026-024: Critical Vulnerabilities in Microsoft IIS, .NET Framework and HTTP.sys

| | |
|---|---|
| Source | [2026-024: Critical Vulnerabilities in Microsoft IIS, .NET Framework and HTTP.sys](https://cert.europa.eu/publications/security-advisories/2026-024/), CERT-EU, 2026-12-10, CC BY 4.0 |
| Input | the report's text, 1258 words |
| Run | 2026-12-24, local LLM (ministral-3:8b) on one 8 GB GPU |

This folder is what the pipeline wrote, as it wrote it. Nobody has reviewed the content: a level that ended without an error has run, which does not show that its reports are right. The problems found by rule in this run are listed below.

## Result

| run | hours | objects | attack-patterns | IOCs | IOCs not in text | of them left after the check | ATT&CK accepted | shared with server | error cells | LLM calls | max prompt tok | truncated |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| server (Mistral-Small-3.2-24B Q5_K_M) | 1.94 | 97 | 29 | 8 | 0 | - | 39 | 39 | 0 | 0 | None | 0 |
| 20261210_cert-eu_2026-024-critical-vulnerabilities-in-mic | 0.85 | 27 | 3 | 7 | 2 | 2 | 2 | 0 | 1 | 16 | 18433 | 0 |

20261210_cert-eu_2026-024-critical-vulnerabilities-in-mic - IOC values not in the source text: 139.59.207.218, http://example.com/../%E2%80%A8

20261210_cert-eu_2026-024-critical-vulnerabilities-in-mic - IOC values still there after the hallucination check: 139.59.207.218, http://example.com/../%E2%80%A8

20261210_cert-eu_2026-024-critical-vulnerabilities-in-mic ran on its own source, not on the server's text, so only its own row counts: CERT-EU, published 2026-12-10, CC BY 4.0, https://cert.europa.eu/publications/security-advisories/2026-024/

Levels of 20261210_cert-eu_2026-024-critical-vulnerabilities-in-mic, one row per notebook in the run folder:

| level | started | minutes | ended | error cells | LLM calls | LLM minutes | files written |
|---|---|---|---|---|---|---|---|
| 1_core | 00:00 | 51 | yes | 1 of 91 | 16 | 49 | 37 json, 1 png, 4 txt |
| 3_operational | 00:52 | 60 | yes | 0 of 40 | 16 | 60 | 11 md, 2 mmd, 2 png |
| 2_tactical | 01:52 | 40 | yes | 1 of 24 | 18 | 39 | 1 json, 10 md |
| 4_strategic | - | - | did not run | - | 0 | 0 | - |

3_operational wrote these reports: actor_ttp_mapping.md (1.6 kB), adversary_emulation_report.md (13.5 kB), attack_flow_analysis.md (3.0 kB), cross_functional_coa.md (13.9 kB), cve_chaining.md (8.6 kB), diamond_model_analysis.md (11.3 kB), risk_mitigation_plan.md (13.7 kB), source_reliability_assessment.md (15.6 kB), threat_actor_profile.md (11.0 kB), threat_assessment.md (18.3 kB), vulnerability_brief.md (6.8 kB)

2_tactical wrote these reports: detection_packages/01_ASP_NET_Dynamic_Compilation_Pipeline_Code_Injection_CVE_2026.md (6.5 kB), detection_packages/02_HTTP_sys_HTTP_2_and_HTTP_3_Range_Request_Over_read_CVE_2026.md (7.5 kB), detection_packages/03_IIS_Path_Equivalence_Bypass_CVE_2026_105519.md (6.7 kB), detection_validation_handoff.md (25.1 kB), hunt_feasibility_assessment.md (9.2 kB), hunt_leads.md (12.0 kB), kql_detection_rules.md (12.2 kB), kql_rules/01_ASP_NET_Dynamic_Compilation_Pipeline_Code_Injection_CVE_2026.md (3.0 kB), kql_rules/02_HTTP_sys_HTTP_2_and_HTTP_3_Range_Request_Over_read_CVE_2026.md (4.6 kB), kql_rules/03_IIS_Path_Equivalence_Bypass_CVE_2026_105519.md (4.4 kB)

## Problems

Found by run_problems.py from the run's own files. The checks look at form, not at whether the content is right.

- Error in 1_core cell 97: RuntimeError: 'validated_CTI_with_valid_ids.json' does not correspond to the source text: none of its 6 named objects occur in the report. An upstream cell most likely failed
- Error in 2_tactical cell 4: HTTPError: HTTP Error 500: Internal Server Error
- IOC values that are not in the source text: 139.59.207.218, http://example.com/../%E2%80%A8
- Of them, still in the bundle the later levels read: 139.59.207.218, http://example.com/../%E2%80%A8
- ATT&CK: 9 mappings proposed, 2 accepted, 2 rejected by the checks, 5 refuted in the review; 1 x technique … was not among the candidates offered for this behaviour; 1 x supporting sentence is not verbatim in the source text

## Files

**core** (ended: yes):
- [attack_navigator_layer.json](core/attack_navigator_layer.json)
- [Downloads/generated_bundle_final.json](core/Downloads/generated_bundle_final.json)
- [Downloads/generated_CTI_bundle.json](core/Downloads/generated_CTI_bundle.json)
- [Downloads/Missing_optional_fields.json](core/Downloads/Missing_optional_fields.json)
- [Downloads/missing_required_fields.json](core/Downloads/missing_required_fields.json)
- [Downloads/missing_required_fields_final.json](core/Downloads/missing_required_fields_final.json)
- [Downloads/multi_gpu_memory_log.json](core/Downloads/multi_gpu_memory_log.json)
- [Downloads/optional_fields_included.json](core/Downloads/optional_fields_included.json)
- [Downloads/optional_fields_included_final.json](core/Downloads/optional_fields_included_final.json)
- [Downloads/required_fields_list.json](core/Downloads/required_fields_list.json)
- [Downloads/required_fields_list_final.json](core/Downloads/required_fields_list_final.json)
- [Downloads/text_to_generate_cti.json](core/Downloads/text_to_generate_cti.json)
- [Downloads/Validation and missing fields extraction.json](core/Downloads/Validation%20and%20missing%20fields%20extraction.json)
- [Downloads/validation_errors.json](core/Downloads/validation_errors.json)
- [Downloads/validation_errors_final.json](core/Downloads/validation_errors_final.json)
- [enhanced_required_fields_validation_results.json](core/enhanced_required_fields_validation_results.json)
- [misp_event_tags.json](core/misp_event_tags.json)
- [Missing_optional_fields_schema_values_evaluation.json](core/Missing_optional_fields_schema_values_evaluation.json)
- [missing_required_fields_end.json](core/missing_required_fields_end.json)
- [mitre_attack_mapping.png](core/mitre_attack_mapping.png)
- [mitre_batches/AP1_ASP_NET_Dynamic_Compilation_Pipeline_Code_Injection_CVE_2026.layer.json](core/mitre_batches/AP1_ASP_NET_Dynamic_Compilation_Pipeline_Code_Injection_CVE_2026.layer.json)
- [mitre_batches/AP1_ASP_NET_Dynamic_Compilation_Pipeline_Code_Injection_CVE_2026.raw.txt](core/mitre_batches/AP1_ASP_NET_Dynamic_Compilation_Pipeline_Code_Injection_CVE_2026.raw.txt)
- [mitre_batches/AP2_HTTP_sys_HTTP_2_and_HTTP_3_Range_Request_Over_read_CVE_2026.layer.json](core/mitre_batches/AP2_HTTP_sys_HTTP_2_and_HTTP_3_Range_Request_Over_read_CVE_2026.layer.json)
- [mitre_batches/AP2_HTTP_sys_HTTP_2_and_HTTP_3_Range_Request_Over_read_CVE_2026.raw.txt](core/mitre_batches/AP2_HTTP_sys_HTTP_2_and_HTTP_3_Range_Request_Over_read_CVE_2026.raw.txt)
- [mitre_batches/AP3_IIS_Path_Equivalence_Bypass_CVE_2026_105519.layer.json](core/mitre_batches/AP3_IIS_Path_Equivalence_Bypass_CVE_2026_105519.layer.json)
- [mitre_batches/AP3_IIS_Path_Equivalence_Bypass_CVE_2026_105519.raw.txt](core/mitre_batches/AP3_IIS_Path_Equivalence_Bypass_CVE_2026_105519.raw.txt)
- [mitre_mapping_raw_output.txt](core/mitre_mapping_raw_output.txt)
- [mitre_mapping_report.json](core/mitre_mapping_report.json)
- [optional_fields_included_end.json](core/optional_fields_included_end.json)
- [required_fields_list_end.json](core/required_fields_list_end.json)
- [required_fields_list_schema_values_evaluation.json](core/required_fields_list_schema_values_evaluation.json)
- [text_to_generate_cti.json](core/text_to_generate_cti.json)
- [updated_CTI_bundle.json](core/updated_CTI_bundle.json)
- [validated_CTI_bundle.json](core/validated_CTI_bundle.json)
- [validated_CTI_first_round.json](core/validated_CTI_first_round.json)
- [validated_CTI_with_mitre.json](core/validated_CTI_with_mitre.json)
- [validated_CTI_with_valid_ids.json](core/validated_CTI_with_valid_ids.json)
- [validated_CTI_with_valid_ids.pre_mitre.json](core/validated_CTI_with_valid_ids.pre_mitre.json)
- [Validation and missing fields extraction_end.json](core/Validation%20and%20missing%20fields%20extraction_end.json)
- [Validation and missing fields extraction_final.json](core/Validation%20and%20missing%20fields%20extraction_final.json)
- [validation_errors_end.json](core/validation_errors_end.json)
- [validation_errors_schema_values_evaluation.json](core/validation_errors_schema_values_evaluation.json)

**operational** (ended: yes):
- [actor_ttp_mapping.md](operational/actor_ttp_mapping.md)
- [adversary_emulation_report.md](operational/adversary_emulation_report.md)
- [attack_flow.mmd](operational/attack_flow.mmd)
- [attack_flow.png](operational/attack_flow.png)
- [attack_flow_analysis.md](operational/attack_flow_analysis.md)
- [cross_functional_coa.md](operational/cross_functional_coa.md)
- [cve_chain.mmd](operational/cve_chain.mmd)
- [cve_chaining.md](operational/cve_chaining.md)
- [diamond_model.png](operational/diamond_model.png)
- [diamond_model_analysis.md](operational/diamond_model_analysis.md)
- [risk_mitigation_plan.md](operational/risk_mitigation_plan.md)
- [source_reliability_assessment.md](operational/source_reliability_assessment.md)
- [threat_actor_profile.md](operational/threat_actor_profile.md)
- [threat_assessment.md](operational/threat_assessment.md)
- [vulnerability_brief.md](operational/vulnerability_brief.md)

**tactical** (ended: yes):
- [detection_packages/01_ASP_NET_Dynamic_Compilation_Pipeline_Code_Injection_CVE_2026.md](tactical/detection_packages/01_ASP_NET_Dynamic_Compilation_Pipeline_Code_Injection_CVE_2026.md)
- [detection_packages/02_HTTP_sys_HTTP_2_and_HTTP_3_Range_Request_Over_read_CVE_2026.md](tactical/detection_packages/02_HTTP_sys_HTTP_2_and_HTTP_3_Range_Request_Over_read_CVE_2026.md)
- [detection_packages/03_IIS_Path_Equivalence_Bypass_CVE_2026_105519.md](tactical/detection_packages/03_IIS_Path_Equivalence_Bypass_CVE_2026_105519.md)
- [detection_validation_handoff.md](tactical/detection_validation_handoff.md)
- [hunt_feasibility_assessment.md](tactical/hunt_feasibility_assessment.md)
- [hunt_leads.md](tactical/hunt_leads.md)
- [kql_detection_rules.md](tactical/kql_detection_rules.md)
- [kql_rules/01_ASP_NET_Dynamic_Compilation_Pipeline_Code_Injection_CVE_2026.md](tactical/kql_rules/01_ASP_NET_Dynamic_Compilation_Pipeline_Code_Injection_CVE_2026.md)
- [kql_rules/02_HTTP_sys_HTTP_2_and_HTTP_3_Range_Request_Over_read_CVE_2026.md](tactical/kql_rules/02_HTTP_sys_HTTP_2_and_HTTP_3_Range_Request_Over_read_CVE_2026.md)
- [kql_rules/03_IIS_Path_Equivalence_Bypass_CVE_2026_105519.md](tactical/kql_rules/03_IIS_Path_Equivalence_Bypass_CVE_2026_105519.md)
- [multi_gpu_memory_log.json](tactical/multi_gpu_memory_log.json)

**strategic** (ended: did not run)
