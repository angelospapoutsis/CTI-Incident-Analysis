# 2026-027: Critical Vulnerabilities in Citrix NetScaler Products

| | |
|---|---|
| Source | [2026-027: Critical Vulnerabilities in Citrix NetScaler Products](https://cert.europa.eu/publications/security-advisories/2026-027/), CERT-EU, 2026-12-10, CC BY 4.0 |
| Input | the report's text, 929 words |
| Run | 2026-12-22, local LLM (ministral-3:8b) on one 8 GB GPU |

This folder is what the pipeline wrote, as it wrote it. Nobody has reviewed the content: a level that ended without an error has run, which does not show that its reports are right. The problems found by rule in this run are listed below.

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
- [mitre_batches/AP10_Out_of_Bounds_Write_in_Application_Firewall_and_API_Security.layer.json](core/mitre_batches/AP10_Out_of_Bounds_Write_in_Application_Firewall_and_API_Security.layer.json)
- [mitre_batches/AP10_Out_of_Bounds_Write_in_Application_Firewall_and_API_Security.raw.txt](core/mitre_batches/AP10_Out_of_Bounds_Write_in_Application_Firewall_and_API_Security.raw.txt)
- [mitre_batches/AP11_Out_of_Bounds_Read_in_Core_Packet_Processing_CVE_2026_141120.layer.json](core/mitre_batches/AP11_Out_of_Bounds_Read_in_Core_Packet_Processing_CVE_2026_141120.layer.json)
- [mitre_batches/AP11_Out_of_Bounds_Read_in_Core_Packet_Processing_CVE_2026_141120.raw.txt](core/mitre_batches/AP11_Out_of_Bounds_Read_in_Core_Packet_Processing_CVE_2026_141120.raw.txt)
- [mitre_batches/AP12_Privilege_Escalation_in_NetScaler_Management_Plane_CVE_2026.layer.json](core/mitre_batches/AP12_Privilege_Escalation_in_NetScaler_Management_Plane_CVE_2026.layer.json)
- [mitre_batches/AP12_Privilege_Escalation_in_NetScaler_Management_Plane_CVE_2026.raw.txt](core/mitre_batches/AP12_Privilege_Escalation_in_NetScaler_Management_Plane_CVE_2026.raw.txt)
- [mitre_batches/AP1_Improper_Authentication_Bypass_in_NetScaler_SVM_CVE_2026_141.layer.json](core/mitre_batches/AP1_Improper_Authentication_Bypass_in_NetScaler_SVM_CVE_2026_141.layer.json)
- [mitre_batches/AP1_Improper_Authentication_Bypass_in_NetScaler_SVM_CVE_2026_141.raw.txt](core/mitre_batches/AP1_Improper_Authentication_Bypass_in_NetScaler_SVM_CVE_2026_141.raw.txt)
- [mitre_batches/AP2_Memory_Overflow_in_NetScaler_Gateway_and_AAA_Virtual_Server.layer.json](core/mitre_batches/AP2_Memory_Overflow_in_NetScaler_Gateway_and_AAA_Virtual_Server.layer.json)
- [mitre_batches/AP2_Memory_Overflow_in_NetScaler_Gateway_and_AAA_Virtual_Server.raw.txt](core/mitre_batches/AP2_Memory_Overflow_in_NetScaler_Gateway_and_AAA_Virtual_Server.raw.txt)
- [mitre_batches/AP3_Memory_Overflow_in_Load_Balancing_and_Content_Switching_CVE.layer.json](core/mitre_batches/AP3_Memory_Overflow_in_Load_Balancing_and_Content_Switching_CVE.layer.json)
- [mitre_batches/AP3_Memory_Overflow_in_Load_Balancing_and_Content_Switching_CVE.raw.txt](core/mitre_batches/AP3_Memory_Overflow_in_Load_Balancing_and_Content_Switching_CVE.raw.txt)
- [mitre_batches/AP4_Out_of_Bounds_Write_in_Data_Paths_CVE_2026_141113.layer.json](core/mitre_batches/AP4_Out_of_Bounds_Write_in_Data_Paths_CVE_2026_141113.layer.json)
- [mitre_batches/AP4_Out_of_Bounds_Write_in_Data_Paths_CVE_2026_141113.raw.txt](core/mitre_batches/AP4_Out_of_Bounds_Write_in_Data_Paths_CVE_2026_141113.raw.txt)
- [mitre_batches/AP5_Out_of_Bounds_Write_in_Dynamic_Routing_Daemon_CVE_2026_14111.layer.json](core/mitre_batches/AP5_Out_of_Bounds_Write_in_Dynamic_Routing_Daemon_CVE_2026_14111.layer.json)
- [mitre_batches/AP5_Out_of_Bounds_Write_in_Dynamic_Routing_Daemon_CVE_2026_14111.raw.txt](core/mitre_batches/AP5_Out_of_Bounds_Write_in_Dynamic_Routing_Daemon_CVE_2026_14111.raw.txt)
- [mitre_batches/AP6_Memory_Overflow_in_SSL_TLS_DTLS_Processing_CVE_2026_141115.layer.json](core/mitre_batches/AP6_Memory_Overflow_in_SSL_TLS_DTLS_Processing_CVE_2026_141115.layer.json)
- [mitre_batches/AP6_Memory_Overflow_in_SSL_TLS_DTLS_Processing_CVE_2026_141115.raw.txt](core/mitre_batches/AP6_Memory_Overflow_in_SSL_TLS_DTLS_Processing_CVE_2026_141115.raw.txt)
- [mitre_batches/AP7_Memory_Corruption_in_Global_Server_Load_Balancing_CVE_2026_1.layer.json](core/mitre_batches/AP7_Memory_Corruption_in_Global_Server_Load_Balancing_CVE_2026_1.layer.json)
- [mitre_batches/AP7_Memory_Corruption_in_Global_Server_Load_Balancing_CVE_2026_1.raw.txt](core/mitre_batches/AP7_Memory_Corruption_in_Global_Server_Load_Balancing_CVE_2026_1.raw.txt)
- [mitre_batches/AP8_HTTP_Request_Smuggling_and_DoS_in_HTTP_1_x_2_and_QUIC_CVE_20.layer.json](core/mitre_batches/AP8_HTTP_Request_Smuggling_and_DoS_in_HTTP_1_x_2_and_QUIC_CVE_20.layer.json)
- [mitre_batches/AP8_HTTP_Request_Smuggling_and_DoS_in_HTTP_1_x_2_and_QUIC_CVE_20.raw.txt](core/mitre_batches/AP8_HTTP_Request_Smuggling_and_DoS_in_HTTP_1_x_2_and_QUIC_CVE_20.raw.txt)
- [mitre_batches/AP9_Memory_Corruption_in_Advanced_Policy_Expression_Evaluation_C.layer.json](core/mitre_batches/AP9_Memory_Corruption_in_Advanced_Policy_Expression_Evaluation_C.layer.json)
- [mitre_batches/AP9_Memory_Corruption_in_Advanced_Policy_Expression_Evaluation_C.raw.txt](core/mitre_batches/AP9_Memory_Corruption_in_Advanced_Policy_Expression_Evaluation_C.raw.txt)
- [mitre_mapping_raw_output.txt](core/mitre_mapping_raw_output.txt)
- [mitre_mapping_report.json](core/mitre_mapping_report.json)
- [optional_fields_included_end.json](core/optional_fields_included_end.json)
- [required_fields_list_end.json](core/required_fields_list_end.json)
- [required_fields_list_schema_values_evaluation.json](core/required_fields_list_schema_values_evaluation.json)
- [text_to_generate_cti.json](core/text_to_generate_cti.json)
- [updated_CTI_bundle.json](core/updated_CTI_bundle.json)
- [validated_CTI_bundle.json](core/validated_CTI_bundle.json)
- [validated_CTI_first_round.json](core/validated_CTI_first_round.json)
- [validated_CTI_with_valid_ids.json](core/validated_CTI_with_valid_ids.json)
- [validated_CTI_with_valid_ids.pre_mitre.json](core/validated_CTI_with_valid_ids.pre_mitre.json)
- [Validation and missing fields extraction_end.json](core/Validation%20and%20missing%20fields%20extraction_end.json)
- [Validation and missing fields extraction_final.json](core/Validation%20and%20missing%20fields%20extraction_final.json)
- [validation_errors_end.json](core/validation_errors_end.json)
- [validation_errors_schema_values_evaluation.json](core/validation_errors_schema_values_evaluation.json)

**tactical** (ended: did not run)

**operational** (ended: did not run)

**strategic** (ended: did not run)
