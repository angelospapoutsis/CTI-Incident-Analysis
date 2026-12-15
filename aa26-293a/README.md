# SafePay ransomware (CISA AA26-293A)

| | |
|---|---|
| Source | [#StopRansomware: SafePay Ransomware](https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-293a), joint advisory, 2026-10-20 |
| Input | a 528-word summary of the advisory's facts ([input.md](input.md)) |
| Run | 2026-12-15, local LLM (Mistral Small 3.2 24B, Q5_K_M, llama.cpp) on one GPU, MITRE ATT&CK Enterprise v19; the three web-search sections of the strategic stage use an OpenAI model (gpt-5.5) with live web search |
| Viewpoint | products are written for a pharmaceutical organisation, the pipeline's sector setting |

The pipeline runs in four stages. The core turns the report into a validated STIX 2.1 bundle mapped to ATT&CK; the tactical, operational and strategic stages each read that bundle and write products for a different audience. Every step below names what it does, why, and the file it produced.

## Core: from report to STIX bundle

| Step | What it does and why | Output |
|---|---|---|
| 1. Generation | The model reads the report and writes a STIX 2.1 bundle: threat actor, malware, attack patterns, indicators, vulnerabilities, observables and the relationships between them. This is the structured form every later step works on. | [01_generated_bundle.json](core/01_generated_bundle.json), 97 objects |
| 2. Schema validation | Every object is checked against the STIX 2.1 schemas, held in a vector store, for required fields, optional fields and value formats, so that problems are found by code rather than by eye. | [findings](core/02_validation_findings.json), [required fields](core/02_required_fields.json), [optional fields](core/02_optional_fields.json) |
| 3. Repair | The model rewrites the bundle with the step 2 findings in front of it. | [03_repaired_bundle.json](core/03_repaired_bundle.json), 97 objects |
| 4. Second validation | The repaired bundle goes through the same checks, focused on what step 2 flagged. | [04_validation_findings.json](core/04_validation_findings.json) |
| 5. Hallucination check | The model is prompted again to correct the objects that still fail validation, and the result is parsed again. Here it changed nothing, so the bundle is the same as step 3. | none |
| 6. Identifiers and score | Every STIX identifier is replaced with a valid UUID, references to objects that do not exist are removed, and every remaining reference is checked to resolve. The bundle is then scored: completeness 100%, correctness 95.08%. | [06_bundle_with_valid_ids.json](core/06_bundle_with_valid_ids.json), [findings](core/06_validation_findings.json) |
| 7. ATT&CK mapping | For each of the 29 attack patterns, candidate techniques are retrieved from the ATT&CK catalogue by embedding search, and the model picks from that list instead of recalling IDs from memory. Code then checks that each chosen ID exists in v19 and fits the behaviour: 72 proposed, 46 accepted. | [Navigator layer](core/07_attack_navigator_layer.json), [mapping report](core/07_mitre_mapping_report.json), [matrix figure](core/07_mitre_attack_mapping.png) |
| 8. Enrichment | The confirmed techniques are written back into the bundle together with ATT&CK mitigations and the ATT&CK groups recorded using the same techniques (context, not attribution), and MISP galaxy tags are added for other platforms. | [08_final_bundle.json](core/08_final_bundle.json), 453 objects, 39 distinct techniques; [MISP tags](core/08_misp_event_tags.json) |

![ATT&CK techniques mapped for this incident](core/07_mitre_attack_mapping.png)

## Tactical: for detection engineers and hunters

| Product | What it does and why |
|---|---|
| [Threat hunt hypotheses](tactical/hunt_hypotheses.md) | Turns each observed behaviour into a hypothesis an analyst can test, with the log sources it needs. |
| [Detection, validation and handoff](tactical/detection_validation_handoff.md) | One deployable package per technique: Sigma rule, required telemetry, known evasions, false-positive tuning and a validation test, so a detection engineer does not have to redo the analysis. |
| [Hunt leads](tactical/hunt_leads.md) | A ranked shortlist of specific behaviours and artifacts worth a look, one step before a hypothesis. |
| [KQL detection rules](tactical/kql_detection_rules.md) | The detections rewritten in KQL so they run as written in Microsoft Sentinel and Defender advanced hunting. |
| [Hunt feasibility](tactical/hunt_feasibility_assessment.md) | For each lead, whether the logging, detections and analyst time exist to run the hunt. |

## Operational: for the SOC lead, incident response and the TI team

| Product | What it does and why |
|---|---|
| [Source reliability](operational/source_reliability_assessment.md) | Grades the reporting with the Admiralty Code, so every later judgement carries the weight of its source. |
| [Diamond Model](operational/diamond_model_analysis.md) | Adversary, capability, infrastructure and victim, with the pivots an analyst can follow. |
| [Adversary emulation plan](operational/adversary_emulation_report.md) | The observed tradecraft as a controlled lab exercise, with a safe substitute for each behaviour. |
| [Attack flow](operational/attack_flow_analysis.md) | The intrusion stage by stage, from initial access to impact. |
| [Actor to TTP map](operational/actor_ttp_mapping.md) | A tactic and technique table for the actor, each linked to attack.mitre.org. |
| [Vulnerability brief](operational/vulnerability_brief.md) | The exploited CVEs with what vulnerability management needs to act on them. |
| [CVE chaining](operational/cve_chaining.md) | How the CVEs combine with the other techniques, rather than each in isolation. |
| [Threat actor profile](operational/threat_actor_profile.md) | Targeting, tooling, TTPs, indicators and risk in one place. |
| [Threat assessment](operational/threat_assessment.md) | Kill chain with detectable indicators for the SOC, plus a two-sentence summary for leadership. |
| [Risk mitigation plan](operational/risk_mitigation_plan.md) | Actions tied to a technology stack, each naming the tool and the finding it counters. |
| [Cross-functional course of action](operational/cross_functional_coa.md) | What each team does, in what order, and what it waits on from the others. |

## Strategic: for the CISO and the board

| Product | What it does and why |
|---|---|
| [Stakeholder brief](strategic/stakeholder_brief.md) | A short plain-language note: the threat, whether we appear exposed, likely impact, and what is being done. |
| [Exposure checklist](strategic/exposure_checklist.md) | The worksheet that answers "have we been hit?" against the incident's indicators; [worked example](strategic/exposure_checklist_WORKED_EXAMPLE.md), illustrative only. |
| [Executive brief](strategic/executive_brief.md) | One page for leadership, leading with business impact and closing with the decisions needed. |
| [Resilience gap assessment](strategic/resilience_gap_assessment.md) | The confirmed techniques against the defensive countermeasures that should stop them, and where those are absent or partial. |

The three sections below look beyond the incident to the sector around it. They draw on live web search (run 2026-12-15) rather than on the bundle, and every claim marked [REPORTED] carries its source link.

| Section | Product | What and why |
|---|---|---|
| Sector threat landscape | [Industry threat report](strategic/landscape/10_industry_threat_report.md) | Recent attacks on pharmaceutical and life-sciences organisations and what they show about the sector's exposure. |
| | [Vulnerability advisory](strategic/landscape/11_vulnerability_advisory.md) | The vulnerability currently most relevant to the sector (CVE-2025-53770, on-premises SharePoint), with exposure and remediation guidance. |
| | [Geopolitical implications](strategic/landscape/09_geopolitical_implications.md) | Recent state-linked campaigns against medical and pharmaceutical research, how reporting on them differs by source, and the actors behind them. |
| | [Tariffs monitoring](strategic/landscape/08_tariffs_monitoring.md) | Current and proposed tariffs on pharmaceuticals and their ingredients, with scenarios and indicators to watch, because re-mapping suppliers changes the third parties the organisation depends on. |
| Organisation-wide threat assessment | [PRC-nexus medical-research espionage](strategic/org_threats/01_prc_medical_research.md), [Russia (APT28, APT29)](strategic/org_threats/02_russia_apt28_apt29.md), [Iran (TA453)](strategic/org_threats/03_iran_ta453.md), [DPRK clusters](strategic/org_threats/04_dprk_clusters.md), [Qilin ransomware](strategic/org_threats/05_qilin.md) | One assessment per actor that the sector faces beyond SafePay: intent, capability, recent activity and what it means for the organisation. |
| Third-party risk | [Third-party risk assessment](strategic/third_party_risk_assessment.md) | Takes the vulnerability advisory and asks which providers and shared services carry it into the organisation, and what to ask of them. |
