# Critical Vulnerabilities Impacting ASP.NET and .NET Framework Require Immediate Patching

| | |
|---|---|
| Source | [Critical Vulnerabilities Impacting ASP.NET and .NET Framework Require Immediate Patching](https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching), CISA, 2026-12-10, US government work; joint advisories are marked TLP:CLEAR |
| Input | the report's text, 685 words |
| Run | 2026-12-17, local LLM (llama3.1:8b) on one 8 GB GPU |

This folder is what the pipeline wrote, as it wrote it. Nobody has reviewed the content: a level that ended without an error has run, which does not show that its reports are right. The problems found by rule in this run are listed below.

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
- [mitre_batches/AP1_File_Transfer_Gateway_Path_Traversal_Exploitation.layer.json](core/mitre_batches/AP1_File_Transfer_Gateway_Path_Traversal_Exploitation.layer.json)
- [mitre_batches/AP1_File_Transfer_Gateway_Path_Traversal_Exploitation.raw.txt](core/mitre_batches/AP1_File_Transfer_Gateway_Path_Traversal_Exploitation.raw.txt)
- [mitre_batches/AP2_Web_Shell_Placement_in_Gateway_Web_Root.layer.json](core/mitre_batches/AP2_Web_Shell_Placement_in_Gateway_Web_Root.layer.json)
- [mitre_batches/AP2_Web_Shell_Placement_in_Gateway_Web_Root.raw.txt](core/mitre_batches/AP2_Web_Shell_Placement_in_Gateway_Web_Root.raw.txt)
- [mitre_batches/AP3_Local_Service_Account_Creation.layer.json](core/mitre_batches/AP3_Local_Service_Account_Creation.layer.json)
- [mitre_batches/AP3_Local_Service_Account_Creation.raw.txt](core/mitre_batches/AP3_Local_Service_Account_Creation.raw.txt)
- [mitre_batches/AP4_Payments_Database_Record_Querying.layer.json](core/mitre_batches/AP4_Payments_Database_Record_Querying.layer.json)
- [mitre_batches/AP4_Payments_Database_Record_Querying.raw.txt](core/mitre_batches/AP4_Payments_Database_Record_Querying.raw.txt)
- [mitre_batches/AP5_Exfiltration_over_HTTPS_to_Staging_Server.layer.json](core/mitre_batches/AP5_Exfiltration_over_HTTPS_to_Staging_Server.layer.json)
- [mitre_batches/AP5_Exfiltration_over_HTTPS_to_Staging_Server.raw.txt](core/mitre_batches/AP5_Exfiltration_over_HTTPS_to_Staging_Server.raw.txt)
- [mitre_batches/AP6_Historian_Web_Interface_Authentication_Bypass.layer.json](core/mitre_batches/AP6_Historian_Web_Interface_Authentication_Bypass.layer.json)
- [mitre_batches/AP6_Historian_Web_Interface_Authentication_Bypass.raw.txt](core/mitre_batches/AP6_Historian_Web_Interface_Authentication_Bypass.raw.txt)
- [mitre_batches/AP7_Backdoor_Installation_on_Historian_Host.layer.json](core/mitre_batches/AP7_Backdoor_Installation_on_Historian_Host.layer.json)
- [mitre_batches/AP7_Backdoor_Installation_on_Historian_Host.raw.txt](core/mitre_batches/AP7_Backdoor_Installation_on_Historian_Host.raw.txt)
- [mitre_batches/AP8_Backdoor_Command_and_Control_Beaconing.layer.json](core/mitre_batches/AP8_Backdoor_Command_and_Control_Beaconing.layer.json)
- [mitre_batches/AP8_Backdoor_Command_and_Control_Beaconing.raw.txt](core/mitre_batches/AP8_Backdoor_Command_and_Control_Beaconing.raw.txt)
- [mitre_batches/AP9_Process_Setpoint_Modification.raw.txt](core/mitre_batches/AP9_Process_Setpoint_Modification.raw.txt)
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
- [Validation and missing fields extraction_end.json](core/Validation%20and%20missing%20fields%20extraction_end.json)
- [Validation and missing fields extraction_final.json](core/Validation%20and%20missing%20fields%20extraction_final.json)
- [validation_errors_end.json](core/validation_errors_end.json)
- [validation_errors_schema_values_evaluation.json](core/validation_errors_schema_values_evaluation.json)

**tactical** (ended: did not run)

**operational** (ended: did not run)

**strategic** (ended: did not run)
