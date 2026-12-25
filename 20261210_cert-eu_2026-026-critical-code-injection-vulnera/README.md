# 2026-026: Critical Code Injection Vulnerability in Cisco Secure Email Gateway

| | |
|---|---|
| Source | [2026-026: Critical Code Injection Vulnerability in Cisco Secure Email Gateway](https://cert.europa.eu/publications/security-advisories/2026-026/), CERT-EU, 2026-12-10, CC BY 4.0 |
| Input | the report's text, 917 words |
| Run | 2026-12-22, local LLM (ministral-3:8b) on one 8 GB GPU |

This folder is what the pipeline wrote, as it wrote it. Nobody has reviewed the content: a level that ended without an error has run, which does not show that its reports are right. The problems found by rule in this run are listed below.

## Result

| run | hours | objects | attack-patterns | IOCs | IOCs not in text | ATT&CK accepted | shared with server | error cells | LLM calls | max prompt tok | truncated |
|---|---|---|---|---|---|---|---|---|---|---|---|
| server (Mistral-Small-3.2-24B Q5_K_M) | 1.94 | 97 | 29 | 8 | 0 | 39 | 39 | 0 | 0 | None | 0 |
| 20261210_cert-eu_2026-026-critical-code-injection-vulnera | 0.52 | 24 | 2 | 5 | 0 | 2 | 0 | 0 | 11 | 16343 | 0 |

20261210_cert-eu_2026-026-critical-code-injection-vulnera ran on its own source, not on the server's text, so only its own row counts: CERT-EU, published 2026-12-10, CC BY 4.0, https://cert.europa.eu/publications/security-advisories/2026-026/

## Problems

Found by run_problems.py from the run's own files. The checks look at form, not at whether the content is right.

- 1 answer was not valid JSON (call 1)
- ATT&CK: 5 mappings proposed, 2 accepted, 1 rejected by the checks, 2 refuted in the review; 1 x technique … was not among the candidates offered for this behaviour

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
- [mitre_batches/AP1_Crafted_Email_with_Arbitrary_Code_in_SMTP_Headers.layer.json](core/mitre_batches/AP1_Crafted_Email_with_Arbitrary_Code_in_SMTP_Headers.layer.json)
- [mitre_batches/AP1_Crafted_Email_with_Arbitrary_Code_in_SMTP_Headers.raw.txt](core/mitre_batches/AP1_Crafted_Email_with_Arbitrary_Code_in_SMTP_Headers.raw.txt)
- [mitre_batches/AP2_Arbitrary_Code_Injection_via_Anti_Spam_Engine.layer.json](core/mitre_batches/AP2_Arbitrary_Code_Injection_via_Anti_Spam_Engine.layer.json)
- [mitre_batches/AP2_Arbitrary_Code_Injection_via_Anti_Spam_Engine.raw.txt](core/mitre_batches/AP2_Arbitrary_Code_Injection_via_Anti_Spam_Engine.raw.txt)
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

**tactical** (ended: did not run)

**operational** (ended: did not run)

**strategic** (ended: did not run)
