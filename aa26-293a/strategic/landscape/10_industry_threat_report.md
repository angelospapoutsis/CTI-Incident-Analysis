## 1. Title

**Industry-Specific Cybersecurity Threat Report: Pharmaceutical and Life Sciences Sector — Strategic Threat Landscape as of 15 December 2026**

## 2. Executive Summary

[ASSESSMENT] The pharmaceutical and life-sciences sector is operating in a converged threat environment where cyber incidents can simultaneously affect **R&D/IP**, **clinical-trial integrity**, **patient/participant privacy**, **manufacturing continuity**, **GxP compliance**, and **medicine supply chains**.

[REPORTED] Health-ISAC’s 2026 Global Health Sector Threat Landscape report states that ransomware was the most persistent and damaging health-sector cyber threat in 2025 and that Health-ISAC tracked **455 ransomware events** across the health sector in 2025. https://health-isac.org/wp-content/uploads/2026-Annual-Threat-Report_Proof-4.pdf

[REPORTED] Health-ISAC identified **Qilin, INC Ransom, SAFEPAY, Sinobi, and WorldLeaks** as the five most active ransomware groups against health-sector entities in 2025, with Qilin accounting for **77** tracked health-sector victims and INC Ransom for **50**. https://health-isac.org/wp-content/uploads/2026-Annual-Threat-Report_Proof-4.pdf

[REPORTED] Recent sector-relevant incidents show the operational risk clearly: West Pharmaceutical Services disclosed in May 2026 that data was exfiltrated, systems were encrypted, and the company took systems offline globally before restoring manufacturing, shipping, receiving, and commercial operations. https://investor.westpharma.com/static-files/2b757d1f-a6e3-40f7-b4f1-8897d13d4b02

[REPORTED] Novo Nordisk disclosed in June 2026 that unauthorized access to internal IT systems exposed a limited amount of de-identified clinical-trial participant information, including trial participation, sex, year of birth, biomarkers, health/immunogenicity data, and lifestyle factors. https://www.clinicalresearchnewsonline.com/news/2026/06/23/novo-nordisk-clinical-trial-data-targeted-in-data-attack

[REPORTED] CrowdStrike reported in October and December 2026 that China-nexus VAPOR PANDA used the ARTEX agentic offensive framework to scale activity against hundreds of organizations, including U.S.-based pharmaceutical targets in an October 2026 engagement set. https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/ and https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/

[ASSESSMENT] The most important recent shift for pharma leadership is not simply “more ransomware”; it is the blending of ransomware, data theft, identity abuse, cloud compromise, third-party leverage, and AI-assisted intrusion at a pace that compresses detection and decision timelines.

[ASSESSMENT] For a global pharmaceutical enterprise, the highest-consequence scenarios are: ransomware or destructive activity in manufacturing and distribution; theft or manipulation of clinical-trial data; exfiltration of compound, biologics, formulation, process, and regulatory IP; compromise of CRO/CDMO or SaaS/eClinical platforms; and identity-led compromise of privileged research, cloud, and GxP environments.

## 3. Industry Threat Landscape (active threat actors targeting the sector, prevalent attack vectors, trends and shifts in adversary behaviour)

### Active and relevant threat actors

[REPORTED] **Qilin** was the most active ransomware group against health-sector entities tracked by Health-ISAC in 2025, rising from **23** health-sector victims in 2024 to **77** in 2025. https://health-isac.org/wp-content/uploads/2026-Annual-Threat-Report_Proof-4.pdf

[REPORTED] **INC Ransom** was the second most active health-sector ransomware group tracked by Health-ISAC in 2025, with **50** health-sector victims; Health-ISAC describes its access methods as including vulnerability exploitation, supply-chain compromise, and social engineering. https://health-isac.org/wp-content/uploads/2026-Annual-Threat-Report_Proof-4.pdf

[REPORTED] **SAFEPAY** grew from **3** health-sector victims in 2024 to **23** in 2025 in Health-ISAC tracking, and Health-ISAC described it as the ransomware group with the sharpest year-over-year percentage increase in victim count. https://health-isac.org/wp-content/uploads/2026-Annual-Threat-Report_Proof-4.pdf

[REPORTED] **Sinobi** was first observed in summer 2025 and used stolen credentials and exploitation of public-facing applications, according to Health-ISAC’s 2026 report. https://health-isac.org/wp-content/uploads/2026-Annual-Threat-Report_Proof-4.pdf

[REPORTED] **WorldLeaks** emerged in 2025 and, according to Health-ISAC, prioritized data theft and extortion rather than encryption. https://health-isac.org/wp-content/uploads/2026-Annual-Threat-Report_Proof-4.pdf

[REPORTED] **Medusa** ransomware was the subject of a March 2025 FBI/CISA/MS-ISAC #StopRansomware advisory, which stated that Medusa had affected over **300** victims across sectors including medical, education, legal, insurance, technology, and manufacturing as of February 2025. https://www.cisa.gov/sites/default/files/2025-03/aa25-071a-stopransomware-medusa-ransomware.pdf

[REPORTED] **Scattered Spider** was updated in a July 2025 CISA advisory as using targeted spearphishing, vishing, help-desk social engineering, credential theft, third-party service compromise, data exfiltration, and in some cases ransomware deployment. https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a

[REPORTED] **Lazarus / Operation DreamJob** targeted the South Korean pharmaceutical sector in March 2026, according to ESET’s APT Activity Report covering October 2025–March 2026. https://web-assets.esetstatic.com/wls/en/papers/threat-reports/eset-apt-activity-report-q4-2025-q1-2026.pdf

[REPORTED] **VAPOR PANDA**, a China-nexus adversary tracked by CrowdStrike, used ARTEX with large language models in October 2026 against more than 200 organizations worldwide, including 19 U.S.-based organizations in pharmaceutical, semiconductor, defense, nuclear, and financial sectors. https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/

[REPORTED] CYFIRMA’s 2026 pharmaceutical sector lens identifies China-linked groups such as APT41, APT27, APT10, and APT9 as historically relevant to pharmaceutical, biotechnology, and medical research targeting for IP, trade secrets, and sensitive research data. https://www.cyfirma.com/research/sector-lens-pharmaceutical/

### Prevalent attack vectors

[REPORTED] Microsoft’s 2025 Digital Defense Report states that Microsoft Incident Response observed initial access through phishing or social engineering in **28%** of breaches, unpatched web assets in **18%**, and exposed remote services in **12%**. https://www.microsoft.com/en-us/security/security-insider/threat-landscape/microsoft-digital-defense-report-2025

[REPORTED] Health-ISAC’s 2026 report highlights ransomware, phishing, third-party compromise, and exploitation of newly discovered software flaws among top risks facing the health sector. https://www.globenewswire.com/news-release/2026/01/26/3225834/0/en/health-isac-2026-report-details-rising-cyber-threats-across-health-sector.html

[REPORTED] The HHS Health Industry Cybersecurity Practices publication identifies social engineering, ransomware, loss or theft of equipment or data, insider data loss, and attacks against network-connected medical devices as the five current common threats facing the Healthcare and Public Health sector. https://hhscyber.hhs.gov/Documents/HICP/HICP-Main-508.pdf

[REPORTED] ReliaQuest’s Health-ISAC sectoral ransomware and data-leak report for October–December 2025 recommends phishing-resistant MFA for VPN and remote access, blocking unauthorized exfiltration tools such as Rclone, and rapidly patching internet-facing systems using CISA’s KEV catalog, especially for Ivanti and Fortinet products. https://health-isac.org/wp-content/uploads/Reliaquest_ALL_HealthCareSectoral.pdf

[ASSESSMENT] For pharma, identity is now the control plane most likely to determine blast radius because research platforms, eClinical systems, SaaS collaboration spaces, cloud analytics, manufacturing execution interfaces, and vendor portals are increasingly federated through SSO and privileged cloud roles.

### Trends and recent shifts

[REPORTED] Health-ISAC reported that AI-enabled attacks ranked as the **#1 concern for 2026** in its November 2025 member survey results. https://health-isac.org/annual-threat-report-health-sector-2026/

[REPORTED] CrowdStrike reported in December 2026 that VAPOR PANDA used ARTEX to target approximately **290 organizations** in almost **60 countries and territories**, demonstrating the ability of agentic offensive frameworks to scale targeting. https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/

[REPORTED] Microsoft’s 2025 Digital Defense Report states that attackers are turning to AI to scale phishing and automate intrusions, and that threat actors increasingly use ClickFix-style social engineering and device-code phishing. https://www.microsoft.com/en-us/security/security-insider/threat-landscape/microsoft-digital-defense-report-2025

[REPORTED] Microsoft reported that cybercrime is industrializing through access brokers, infostealers, ransomware, and business email compromise services. https://www.microsoft.com/en-us/security/security-insider/threat-landscape/microsoft-digital-defense-report-2025

[ASSESSMENT] The operational shift is toward faster, more automated reconnaissance and exploitation, while the business-impact model remains human: extort the victim, threaten patients or trial participants, pressure supply continuity, and create regulatory exposure.

[ASSESSMENT] Data-theft-only extortion is particularly relevant to pharma because R&D, trial, regulatory, and commercial datasets remain valuable after the immediate incident; unlike payment-card data, stolen trial datasets or molecule/process IP cannot be “reissued.”

## 4. Notable Incidents and Breaches (recent, real, with dates and sources)

| Date | Entity | Sector relevance | What happened |
|---|---|---|---|
| **May 2026** | **West Pharmaceutical Services** | Drug-delivery systems, packaging, manufacturing supply chain | [REPORTED] West disclosed that it determined on **7 May 2026** that it had experienced a material cybersecurity attack involving data exfiltration and encryption of systems; it detected intrusion on **4 May 2026**, took systems offline globally, and later restored core enterprise systems and restarted manufacturing, receiving, and shipping. https://investor.westpharma.com/static-files/2b757d1f-a6e3-40f7-b4f1-8897d13d4b02 |
| **June 2026** | **Novo Nordisk** | Clinical trials, patient/participant data, pharma R&D | [REPORTED] Novo Nordisk disclosed unauthorized access to a limited number of internal IT systems and exposure of de-identified clinical-trial participant data, including patient IDs, trial participation, sex, year of birth, biomarkers, health/immunogenicity data, and lifestyle factors. https://www.clinicalresearchnewsonline.com/news/2026/06/23/novo-nordisk-clinical-trial-data-targeted-in-data-attack |
| **December 2026** | **Wockhardt Limited** | Global pharmaceutical manufacturer | [REPORTED] Wockhardt informed Indian exchanges on **7 December 2026** that it had identified a cybersecurity incident involving a ransomware attack and had activated incident response and restoration measures. https://nsearchives.nseindia.in/corporate/WOCKPHARMA_07122026180429_Covering_Letter_regulation_30.pdf |
| **August 2025** | **Inotiv** | Pharmaceutical / biotechnology research services | [REPORTED] Inotiv disclosed that it detected a ransomware attack on **8 August 2025** that affected availability of and access to certain networks, internal data storage, and internal business applications; Qilin later claimed responsibility, according to TechRadar/BleepingComputer reporting. https://www.techradar.com/pro/security/pharma-giant-inotiv-hit-by-ransomware-attack-says-operations-were-affected |
| **March 2026** | **Stryker** | Medical technology / life-sciences manufacturing ecosystem | [REPORTED] Stryker said in March 2026 that a cyberattack disrupted its global networks, affected Microsoft programs, and that the full restoration timeline and business impact were not yet known. https://apnews.com/article/stryker-cyberattack-iran-medical-equipment-products-8dd418618a3bd4fa4c97caf7978c11ee |
| **August 2026** | **McKesson** | Pharmaceutical distribution and healthcare supply chain | [REPORTED] McKesson filed an SEC Form 8-K stating that it discovered a cybersecurity incident affecting information systems on **25 August 2026** and had not determined materiality as of the filing date. https://www.sec.gov/Archives/edgar/data/927653/000092765326000247/mck-20260825.htm |
| **October–December 2026** | **VAPOR PANDA / ARTEX campaign** | Espionage risk to pharmaceutical targets | [REPORTED] CrowdStrike reported that VAPOR PANDA used ARTEX beginning **17 October 2026** against more than 200 organizations, including U.S.-based pharmaceutical organizations, and later updated the campaign scale to about 290 organizations in nearly 60 countries and territories. https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/ and https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/ |
| **March 2026** | **Operation DreamJob targeting South Korean pharmaceutical sector** | Pharma espionage, recruitment lures, malware | [REPORTED] ESET reported that Operation DreamJob, tracked under the broad Lazarus umbrella, targeted the South Korean pharmaceutical sector in March 2026 using weaponized MFC applications and a new BlindingCan variant. https://web-assets.esetstatic.com/wls/en/papers/threat-reports/eset-apt-activity-report-q4-2025-q1-2026.pdf |

## 5. Regulatory and Compliance Landscape (GDPR, HIPAA, FDA/EMA, NIS2 and similar; enforcement trends)

[REPORTED] HHS OCR issued a proposed HIPAA Security Rule update on **27 December 2024**, described by HHS as intended to improve cybersecurity and better protect the U.S. healthcare system from rising cyberattacks. https://www.hhs.gov/hipaa/for-professionals/security/hipaa-security-rule-nprm/index.html

[REPORTED] HHS stated that from **2018–2023**, large breach reports increased **102%**, the number of individuals affected increased **1002%**, and large breaches caused by hacking and ransomware increased **89%** and **102%**, respectively. https://www.hhs.gov/hipaa/for-professionals/security/hipaa-security-rule-nprm/index.html

[REPORTED] HHS OCR announced on **23 April 2026** four HIPAA Security Rule ransomware settlements affecting over **427,000** individuals and totaling **$1.165 million** in payments to OCR. https://www.hhs.gov/press-room/ocr-settles-four-ransomware-investigations.html

[REPORTED] HHS OCR announced on **29 July 2026** a ransomware settlement with OSF Healthcare System, stating that the incident involved Nephilim ransomware, exfiltration of PHI for **53,907** individuals, and alleged failures including accurate and thorough risk analysis and timely breach notification. https://www.hhs.gov/press-room/hhs-ocr-settles-ransomware-investigation-with-healthcare-system.html

[REPORTED] The EU NIS2 Directive covers the health sector including **manufacture of pharmaceutical products including vaccines**, and also covers other critical sectors such as chemicals, medical-device manufacturing, digital infrastructure, managed service providers, and research organizations. https://digital-strategy.ec.europa.eu/en/faqs/directive-measures-high-common-level-cybersecurity-across-union-nis2-directive-faqs

[REPORTED] NIS2 requires a staged incident reporting model with an early warning within **24 hours**, incident notification within **72 hours**, and a final report no later than **one month** after awareness. https://digital-strategy.ec.europa.eu/en/faqs/directive-measures-high-common-level-cybersecurity-across-union-nis2-directive-faqs

[REPORTED] NIS2 establishes maximum administrative fines of at least **€10 million or 2%** of worldwide annual turnover for essential entities and **€7 million or 1.4%** for important entities, whichever is higher. https://digital-strategy.ec.europa.eu/en/faqs/directive-measures-high-common-level-cybersecurity-across-union-nis2-directive-faqs

[REPORTED] FDA’s September 2025 E6(R3) Good Clinical Practice guidance states that clinical-trial data and records security should be managed throughout the data lifecycle and that controls should include user management, prevention/detection/mitigation of security breaches, backup, disaster recovery, patching, monitoring, and penetration testing as appropriate. https://www.fda.gov/media/169090/download

[REPORTED] FDA’s December 2026 E6(R3) Good Clinical Practice Annex 2 final guidance addresses decentralized and pragmatic trials and real-world data, emphasizing quality by design and risk-proportionate controls for participant protection and reliability of results. https://www.fda.gov/regulatory-information/search-fda-guidance-documents/e6r3-good-clinical-practice-annex-2

[REPORTED] EMA’s guideline on computerized systems and electronic data in clinical trials states that computerized systems should have security processes and features to prevent unauthorized access and unwarranted data changes and to maintain blinding where applicable. https://www.ema.europa.eu/en/documents/regulatory-procedural-guideline/guideline-computerised-systems-and-electronic-data-clinical-trials_en.pdf

[REPORTED] FDA’s data-integrity notifications page states that drug sponsors and applicants are responsible for ensuring study-data integrity and compliance with FDA regulations, and lists a **28 March 2025** notification that certain studies conducted by Raptim Research Pvt. Ltd. were unacceptable. https://www.fda.gov/drugs/drug-safety-and-availability/notifications-data-integrity

[ASSESSMENT] The enforcement trend is moving from “privacy breach response” toward demonstrable cyber risk management, auditable control evidence, supplier oversight, and resilience of regulated data and operations.

## 6. Attacker Motivations and Targets

[REPORTED] Microsoft’s 2025 Digital Defense Report states that among Microsoft Incident Response engagements where motivation was known, **37%** involved data theft, **33%** had an extortion component, **19%** involved ransomware or destructive activity, and only **4%** were motivated by espionage. https://www.microsoft.com/en-us/security/security-insider/threat-landscape/microsoft-digital-defense-report-2025

[REPORTED] PwC’s 2026 Annual Threat Dynamics report states that pharmaceuticals and life sciences face security challenges because of lifesaving treatments, medication production, patented methods and data, cutting-edge innovation, and intellectual property, and that threat actors target the sector for intelligence collection and financially motivated ransomware/extortion. https://www.pwc.com/gx/en/issues/cybersecurity/cyber-threat-intelligence/annual-threat-dynamics.html

[REPORTED] Intel 471’s 2026 life-sciences and healthcare threat report summary states that compromised data and access vendors sell PHI and network credentials, and that initial access brokers and ransomware groups including INC, Qilin, and RansomHub target healthcare providers, pharmaceutical companies, and biotechnology firms. https://www.intel471.com/resources/whitepapers/an-underground-view-cyber-threats-to-life-sciences-and-health-care

[REPORTED] ESET reported that North Korea-aligned Operation DreamJob targeted the South Korean pharmaceutical sector in March 2026 using recruitment-themed lures and BlindingCan malware. https://web-assets.esetstatic.com/wls/en/papers/threat-reports/eset-apt-activity-report-q4-2025-q1-2026.pdf

[ASSESSMENT] Financially motivated actors prioritize interruption leverage and monetizable data: PHI, trial-participant data, employee PII, payer/reimbursement records, supplier contracts, quality records, SAP/ERP data, and business email.

[ASSESSMENT] Espionage actors prioritize durable strategic value: compound libraries, biologics and cell/gene therapy know-how, formulation and manufacturing process data, trial results, regulatory strategies, AI/ML research models, target-discovery data, and M&A or licensing intelligence.

[ASSESSMENT] Hacktivist and geopolitical actors are more likely to exploit the sector’s public sensitivity—drug pricing, animal testing, access to medicines, geopolitical alignment, or government contracts—than to execute technically complex GxP attacks, but their leaks and disruption can still create disproportionate reputational and regulatory impact.

## 7. Industry-Specific Challenges (unique vulnerabilities, legacy and OT/GxP risk, supply chain and cold chain)

[REPORTED] Health-ISAC’s 2026 report states that supply-chain and third-party compromise are growing concerns and that even organizations with strong internal security can remain vulnerable through a partner, platform, managed service provider, or widely used software solution. https://www.globenewswire.com/news-release/2026/01/26/3225834/0/en/health-isac-2026-report-details-rising-cyber-threats-across-health-sector.html

[REPORTED] PwC’s 2026 report states that pharmaceuticals and life sciences face expanding attack surfaces because of emerging technologies such as AI, growing reliance on third-party suppliers, increased digitization, and hybrid/multi-cloud environments. https://www.pwc.com/gx/en/issues/cybersecurity/cyber-threat-intelligence/annual-threat-dynamics.html

[REPORTED] FDA E6(R3) requires computerized systems used in clinical trials to remain fit for purpose, protect confidentiality and integrity, retain relevant metadata, use audit trails, and ensure transferred data preserves integrity and confidentiality. https://www.fda.gov/media/169090/download

[REPORTED] EMA’s clinical-trial computerized systems guideline requires access controls, documented authorization levels, records of access-right changes, security training, and processes for identifying and handling security incidents. https://www.ema.europa.eu/en/documents/regulatory-procedural-guideline/guideline-computerised-systems-and-electronic-data-clinical-trials_en.pdf

[REPORTED] HHS’s HICP guidance identifies attacks against network-connected medical devices that may affect patient safety as one of the five current common HPH-sector threats. https://hhscyber.hhs.gov/Documents/HICP/HICP-Main-508.pdf

[REPORTED] HHS’s Hospital Resiliency Landscape Analysis states that supply-chain risk is pervasive for hospitals and that only **49%** of surveyed hospitals stated they had adequate coverage for supply-chain risk management. https://hhscyber.hhs.gov/landscape-analysis.html

[ASSESSMENT] Pharma-specific cyber risk is difficult because regulated environments reward stability while adversaries exploit delay: validated systems, legacy lab equipment, chromatography data systems, historians, MES, LIMS, ERP, QMS, building-management systems, cold-chain monitoring, and OT/ICS often cannot be patched or reconfigured quickly without change control and validation impact.

[ASSESSMENT] The third-party ecosystem is a primary attack path: CROs hold trial data; CDMOs hold process and batch records; logistics providers hold cold-chain and distribution data; specialty pharmacies and patient-support vendors hold PHI; and SaaS providers host eTMF, ePRO/eCOA, EDC, pharmacovigilance, and regulatory submission workflows.

[ASSESSMENT] A ransomware event in manufacturing can become a product-availability, batch-release, quality, serialization, or recall-management issue even if production control systems are not directly encrypted, because business, QA, lab, release, and distribution systems are interdependent.

## 8. Best Practices and Recommendations (immediate, short-term, long-term)

### Immediate: 0–30 days

[ASSESSMENT] Establish an executive “minimum viable resilience” program focused on the highest-consequence scenarios: loss of global identity, ransomware in manufacturing, compromise of trial systems, loss of cloud research data, and failure of a critical CRO/CDMO/logistics provider.

[REPORTED] CISA/FBI/MS-ISAC’s Medusa advisory recommends timely patching, network segmentation, and restricting lateral movement from initially infected devices. https://www.cisa.gov/sites/default/files/2025-03/aa25-071a-stopransomware-medusa-ransomware.pdf

[REPORTED] The FBI’s 2025 IC3 report recommends immutable/offline backups, removal of default credentials, least privilege, MFA for webmail/VPN/critical accounts, EDR visibility, network segmentation, and prioritizing known exploited vulnerabilities on internet-facing systems. https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf

[ASSESSMENT] Mandate phishing-resistant MFA for privileged, remote-access, cloud, research, clinical, and manufacturing-adjacent accounts; remove SMS/voice MFA for administrators and help-desk reset paths.

[ASSESSMENT] Freeze and review help-desk identity-reset procedures against Scattered Spider-style vishing: require step-up verification, manager approval for privileged resets, callback to authoritative numbers, and alerting on MFA enrollment changes.

[ASSESSMENT] Inventory crown-jewel data locations: compound/formulation repositories, LIMS, ELN, EDC, eTMF, pharmacovigilance, regulatory submission repositories, MES/EBR, QMS, ERP, and manufacturing historians.

[ASSESSMENT] Run tabletop exercises for West Pharmaceutical-style global system shutdown and Novo-style clinical-trial data exposure, including Legal, Quality, Clinical Operations, Manufacturing, Regulatory Affairs, Pharmacovigilance, Communications, and Supply Chain.

### Short-term: 30–120 days

[REPORTED] HHS HICP identifies ten cybersecurity practices: email protection, endpoint protection, access management, data protection/DLP, asset management, network management, vulnerability management, SOC/incident response, network-connected medical devices, and cybersecurity oversight/governance. https://hhscyber.hhs.gov/Documents/HICP/HICP-Main-508.pdf

[ASSESSMENT] Apply those HICP practices to pharma-specific environments by mapping them to R&D, clinical, manufacturing/GxP, commercial, and third-party systems rather than treating them as generic IT controls.

[ASSESSMENT] Build a supplier cyber tiering model that elevates CROs, CDMOs, eClinical vendors, serialization providers, cold-chain logistics, specialty pharmacies, API suppliers, MSPs, and cloud/SaaS providers into continuous monitoring and incident-notification obligations.

[ASSESSMENT] Implement egress governance for sensitive research and trial repositories: restrict mass export, monitor anomalous queries, detect Rclone/Mega/S3/SharePoint exfiltration patterns, and alert on bulk download of trial, biomarker, and regulatory files.

[ASSESSMENT] Review GxP backup and restore evidence: verify that validated-system backups are restorable, immutable, segregated, periodically tested, and mapped to recovery time objectives acceptable for batch disposition and supply continuity.

[ASSESSMENT] Create a clinical-data integrity incident playbook that distinguishes confidentiality breach, unauthorized access, possible data alteration, audit-trail compromise, unblinding, and regulatory notification pathways.

[ASSESSMENT] Hunt for agentic-offensive-framework indicators by monitoring abnormal enumeration, tool staging, rapid credential attempts, AI-like iterative exploitation patterns, and unusual code generation or web-shell creation in cloud and internet-facing systems.

### Long-term: 120 days and beyond

[ASSESSMENT] Move toward zero-trust segmentation across research, corporate, clinical, manufacturing, and OT/GxP zones, with identity-aware access, privileged access workstations, and monitored break-glass workflows.

[ASSESSMENT] Modernize validated environments through a security-by-validation approach: pre-approved patch windows, compensating controls, standard secure build patterns, validated EDR exceptions, and Quality-approved emergency-change procedures.

[ASSESSMENT] Establish a sector-grade cyber resilience metric set for leadership: crown-jewel coverage, privileged MFA coverage, mean time to revoke access, restoration test success, supplier notification times, EDR/identity logging coverage, and manufacturing recovery confidence.

[ASSESSMENT] Integrate cyber intelligence into business decisions: pipeline acquisitions, China/Russia/North Korea exposure, CRO/CDMO selection, cloud research platforms, digital manufacturing, AI model development, and patient-support programs.

[ASSESSMENT] Treat AI governance as a cyber-control domain: protect model weights, training datasets, prompts, API keys, lab automation integrations, code repositories, and research notebooks; monitor for unauthorized model export and prompt-injection paths in R&D workflows.

## 9. Case Studies (recent, real)

### Case Study 1 — West Pharmaceutical Services: ransomware as manufacturing and supply-chain risk

[REPORTED] West Pharmaceutical Services disclosed that it detected intrusion on **4 May 2026**, determined on **7 May 2026** that it had experienced a material cybersecurity attack, and that the incident involved data exfiltration and encryption of certain systems. https://investor.westpharma.com/static-files/2b757d1f-a6e3-40f7-b4f1-8897d13d4b02

[REPORTED] West stated that it proactively took systems offline globally for containment and later restored core enterprise systems while restarting critical manufacturing, receiving, and shipping processes at all sites. https://investor.westpharma.com/static-files/2b757d1f-a6e3-40f7-b4f1-8897d13d4b02

[ASSESSMENT] This case demonstrates that ransomware against a pharma supplier can become a supply-continuity issue even when the public facts do not show compromise of process-control systems.

[ASSESSMENT] Key controls to validate are segmented manufacturing dependencies, pre-approved manual workarounds, immutable backups of ERP/MES/QMS interfaces, crisis communications with customers, and regulatory/quality decision trees for shipping and release operations.

### Case Study 2 — Novo Nordisk: clinical-trial data exposure and integrity implications

[REPORTED] Novo Nordisk disclosed in June 2026 that unauthorized access to internal IT systems exposed a limited amount of de-identified information related to clinical-trial participants. https://www.clinicalresearchnewsonline.com/news/2026/06/23/novo-nordisk-clinical-trial-data-targeted-in-data-attack

[REPORTED] Reported exposed categories included patient ID, trial participation, sex, year of birth, biomarkers, health/immunogenicity data, and lifestyle factors such as smoking, alcohol use, and BMI. https://www.clinicalresearchnewsonline.com/news/2026/06/23/novo-nordisk-clinical-trial-data-targeted-in-data-attack

[REPORTED] Novo Nordisk stated that it temporarily took certain internal IT systems offline as part of its response and was bringing affected systems back online in a controlled and safe manner. https://www.clinicalresearchnewsonline.com/news/2026/06/23/novo-nordisk-clinical-trial-data-targeted-in-data-attack

[ASSESSMENT] For pharma, the strategic lesson is that clinical incidents must be assessed through two lenses: privacy impact to participants and data-integrity impact to trial reliability, audit trails, blinding, and regulatory confidence.

[ASSESSMENT] A mature response should include participant re-identification risk assessment, clinical-system audit-trail review, unblinding assessment, CRO/eClinical vendor review, and early alignment with regulatory, privacy, and ethics stakeholders.

### Case Study 3 — VAPOR PANDA / ARTEX: AI-assisted espionage pressure on pharma

[REPORTED] CrowdStrike reported that beginning **17 October 2026**, VAPOR PANDA used ARTEX against more than **200** organizations, including 19 U.S.-based organizations across pharmaceutical, semiconductor, defense, nuclear, and financial sectors. https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/

[REPORTED] CrowdStrike reported in December 2026 that the campaign had expanded to approximately **290** organizations in almost **60** countries and territories. https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/

[REPORTED] CrowdStrike stated that ARTEX agents attacked many targets at once, attempted many access paths, wrote code instead of only using public tools, and looked up vulnerabilities online during intrusions. https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/

[ASSESSMENT] For pharma, ARTEX-style activity changes the defensive assumption from “high-skill operator scarcity limits campaigns” to “automation enables broad simultaneous probing of cloud, identity, and internet-facing weaknesses.”

[ASSESSMENT] Defensive priority should shift toward rapid exposure management, cloud identity hardening, detection of anomalous enumeration and password spraying, and SOC playbooks that can triage many low-to-medium fidelity signals quickly.

### Case Study 4 — Operation DreamJob: recruitment lures against pharmaceutical targets

[REPORTED] ESET reported that Operation DreamJob, an activity cluster tracked under the broad Lazarus umbrella, targeted the South Korean pharmaceutical sector in March 2026. https://web-assets.esetstatic.com/wls/en/papers/threat-reports/eset-apt-activity-report-q4-2025-q1-2026.pdf

[REPORTED] ESET reported that the activity used weaponized MFC applications, a new BlindingCan variant, and a recruitment-themed RAR archive exploiting WinRAR path-traversal vulnerabilities CVE-2025-8088 and CVE-2025-6218. https://web-assets.esetstatic.com/wls/en/papers/threat-reports/eset-apt-activity-report-q4-2025-q1-2026.pdf

[ASSESSMENT] Recruitment-themed campaigns are especially relevant to pharma because senior scientists, computational biologists, regulatory specialists, manufacturing engineers, and AI/ML researchers are high-value targets with portable knowledge and privileged access to collaboration platforms.

[ASSESSMENT] Defensive focus should include executive/scientist phishing protection, hardened archive handling, EDR coverage for developer and research endpoints, monitoring of personal-email recruitment interactions on corporate devices, and rapid patching of user-facing tools such as archive utilities and document readers.

## Sources

1. Health-ISAC, **“Annual Threat Report – Health Sector 2026”**, 26 January 2026. https://health-isac.org/annual-threat-report-health-sector-2026/  
2. Health-ISAC, **“2026 Health Sector Cyber Threat Landscape”**, January 2026. https://health-isac.org/wp-content/uploads/2026-Annual-Threat-Report_Proof-4.pdf  
3. Health-ISAC / GlobeNewswire, **“Health-ISAC 2026 Report Details Rising Cyber Threats Across Health Sector”**, 26 January 2026. https://www.globenewswire.com/news-release/2026/01/26/3225834/0/en/health-isac-2026-report-details-rising-cyber-threats-across-health-sector.html  
4. ReliaQuest / Health-ISAC, **“Ransomware & Data-Leak Sites — Health Care Sectoral Threat Landscape”**, reporting period October–December 2025. https://health-isac.org/wp-content/uploads/Reliaquest_ALL_HealthCareSectoral.pdf  
5. West Pharmaceutical Services, **Form 8-K/A cybersecurity incident disclosure**, filed 20 May 2026. https://investor.westpharma.com/static-files/2b757d1f-a6e3-40f7-b4f1-8897d13d4b02  
6. SecurityWeek, **“West Pharmaceutical Services Hit by Disruptive Ransomware Attack”**, 12 May 2026. https://www.securityweek.com/west-pharmaceutical-services-hit-by-disruptive-ransomware-attack/  
7. Clinical Research News, **“Novo Nordisk Clinical Trial Data Targeted in Data Attack”**, 23 June 2026. https://www.clinicalresearchnewsonline.com/news/2026/06/23/novo-nordisk-clinical-trial-data-targeted-in-data-attack  
8. Fierce Biotech, **“Novo reports data breach, tells clinical trial patients to ‘remain vigilant’”**, 11 June 2026. https://www.fiercebiotech.com/pharma/novo-reports-cybersecurity-breach-tells-clinical-trial-patients-remain-vigilant  
9. Wockhardt Limited, **SEBI Regulation 30 ransomware disclosure**, 7 December 2026. https://nsearchives.nseindia.in/corporate/WOCKPHARMA_07122026180429_Covering_Letter_regulation_30.pdf  
10. TechRadar, **“Pharma giant Inotiv hit by ransomware attack, says operations were affected”**, August 2025. https://www.techradar.com/pro/security/pharma-giant-inotiv-hit-by-ransomware-attack-says-operations-were-affected  
11. Associated Press, **“US medical equipment company Stryker says cyberattack disrupted its global networks”**, 11 March 2026. https://apnews.com/article/stryker-cyberattack-iran-medical-equipment-products-8dd418618a3bd4fa4c97caf7978c11ee  
12. McKesson Corporation, **SEC Form 8-K cybersecurity incident disclosure**, 28 August 2026. https://www.sec.gov/Archives/edgar/data/927653/000092765326000247/mck-20260825.htm  
13. CISA/FBI/MS-ISAC, **#StopRansomware: Medusa Ransomware**, 12 March 2025. https://www.cisa.gov/sites/default/files/2025-03/aa25-071a-stopransomware-medusa-ransomware.pdf  
14. CISA, **Scattered Spider Cybersecurity Advisory**, updated 29 July 2025. https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a  
15. FBI IC3, **2025 IC3 Annual Report**, 2026. https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf  
16. Microsoft, **Microsoft Digital Defense Report 2025**, 2025. https://www.microsoft.com/en-us/security/security-insider/threat-landscape/microsoft-digital-defense-report-2025  
17. CrowdStrike, **“VAPOR PANDA Uses AI-Driven ARTEX to Scale a Global Espionage Campaign”**, 29 October 2026. https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/  
18. CrowdStrike, **“New Details Emerge on VAPOR PANDA’s Ongoing Global ARTEX Campaign”**, 10 December 2026. https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/  
19. ESET, **APT Activity Report, October 2025–March 2026**, published 2026. https://web-assets.esetstatic.com/wls/en/papers/threat-reports/eset-apt-activity-report-q4-2025-q1-2026.pdf  
20. CYFIRMA, **“Sector Lens: Pharmaceutical”**, November 2026. https://www.cyfirma.com/research/sector-lens-pharmaceutical/  
21. PwC, **Annual Threat Dynamics 2026**, 2026. https://www.pwc.com/gx/en/issues/cybersecurity/cyber-threat-intelligence/annual-threat-dynamics.html  
22. Intel 471, **“An Underground View: Cyber Threats to Life Sciences and Health Care”**, 2026. https://www.intel471.com/resources/whitepapers/an-underground-view-cyber-threats-to-life-sciences-and-health-care  
23. HHS, **2025 HIPAA Security Rule Notice of Proposed Rulemaking**, issued 27 December 2024 / published January 2025. https://www.hhs.gov/hipaa/for-professionals/security/hipaa-security-rule-nprm/index.html  
24. HHS OCR, **“OCR Settles Four HIPAA Security Rule Ransomware Investigations”**, 23 April 2026. https://www.hhs.gov/press-room/ocr-settles-four-ransomware-investigations.html  
25. HHS OCR, **“OCR Settles Ransomware Investigation with Healthcare System”**, 29 July 2026. https://www.hhs.gov/press-room/hhs-ocr-settles-ransomware-investigation-with-healthcare-system.html  
26. European Commission, **NIS2 Directive FAQ**, accessed 15 December 2026. https://digital-strategy.ec.europa.eu/en/faqs/directive-measures-high-common-level-cybersecurity-across-union-nis2-directive-faqs  
27. FDA, **E6(R3) Good Clinical Practice Guidance for Industry**, September 2025. https://www.fda.gov/media/169090/download  
28. FDA, **E6(R3) Good Clinical Practice: Annex 2**, December 2026. https://www.fda.gov/regulatory-information/search-fda-guidance-documents/e6r3-good-clinical-practice-annex-2  
29. EMA, **Guideline on computerised systems and electronic data in clinical trials**, 2023. https://www.ema.europa.eu/en/documents/regulatory-procedural-guideline/guideline-computerised-systems-and-electronic-data-clinical-trials_en.pdf  
30. FDA, **Notifications on Data Integrity**, accessed 15 December 2026. https://www.fda.gov/drugs/drug-safety-and-availability/notifications-data-integrity  
31. HHS 405(d), **Health Industry Cybersecurity Practices: Managing Threats and Protecting Patients**, 2023 edition. https://hhscyber.hhs.gov/Documents/HICP/HICP-Main-508.pdf  
32. HHS Cyber Gateway, **Hospital Resiliency Landscape Analysis**, accessed 15 December 2026. https://hhscyber.hhs.gov/landscape-analysis.html