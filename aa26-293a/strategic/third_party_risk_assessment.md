## Third-Party and Ecosystem Risk Assessment

### 1. Incident Summary, Read First
| Field | Detail |
|-------|--------|
| Provider / vendor affected | Microsoft SharePoint Server (on-premises) |
| Incident type | Vulnerability |
| Incident status | Confirmed |
| Source of this report | Microsoft MSRC, CISA, NHS England, Unit 42, Tenable, Team Cymru |
| Immediate action required | Yes: assess exposure and patch supported SharePoint versions immediately |

### 2. Institutional Service Exposure
| Service | Provider Dependency | Exposure Level | Current Status |
|---------|---------------------|----------------|----------------|
| Clinical trial data exchange with CROs and sites | Not available in source material | Not available in source material | Not available in source material |
| Regulatory submissions to FDA, EMA, national agencies | Not available in source material | Not available in source material | Not available in source material |
| Manufacturing and batch records with CDMOs and suppliers | Not available in source material | Not available in source material | Not available in source material |
| Research collaboration (R&D IP, preclinical results) | Not available in source material | Not available in source material | Not available in source material |
| Distribution and cold-chain logistics partner data exchange | Not available in source material | Not available in source material | Not available in source material |

### 3. Operational and Participant Impact
| Impact Area | Assessment | Confirmed / Estimated |
|-------------|------------|-----------------------|
| Clinical trial data exchange | Potential exposure of trial protocols, site documentation, adverse-event data if SharePoint is used for these files | Requires Review |
| Regulatory submissions | Potential exposure of submission dossiers or supporting documents if stored in SharePoint | Requires Review |
| Manufacturing and supply continuity | Potential disruption to batch-record support, deviation/CAPA evidence, validation packages if SharePoint is compromised | Requires Review |
| Participant or patient data exposure | High risk if participant-linked files are stored in vulnerable SharePoint servers | Confirmed (if used for clinical data) |
| Notifications potentially required | GDPR (personal data), HIPAA (US patient data), FDA/EMA expectations around trial data integrity, NIS2 (critical entities) | Requires Review |

### 4. Concentration Risk
- Does this provider support multiple critical services here? Yes / No / Unknown: **Yes** (if SharePoint is used across multiple services)
- Are other pharmaceutical organisations likely affected by the same incident? Yes / No / Unknown: **Yes** (Unit 42 reported targeting of government, schools, healthcare including hospitals, and large enterprises)
- Is there a single-provider dependency that amplifies exposure beyond this incident? Yes / No / Unknown: **Yes** (if SharePoint is used for multiple critical functions)
- Concentration risk assessment:
  - If our CROs, CDMOs, or clinical sites use on-premises SharePoint, they may also be affected.
  - Shared infrastructure means one supplier incident can reach many organisations at once.

### 5. Regulatory and Notification Flags
- Does this third-party incident trigger OUR notification obligations? Yes / No / Requires Review: **Requires Review**
- Basis for determination:
  - GDPR (if personal data of participants or staff is exposed).
  - HIPAA (if US patient data is involved).
  - FDA and EMA expectations around trial data integrity if clinical-trial records are compromised.
  - NIS2 or equivalent for critical entities if manufacturing or supply continuity is affected.
- Recommended compliance action:
  - Assess whether SharePoint stores personal, clinical, or regulatory data.
  - Prepare notification templates under GDPR, HIPAA, and FDA/EMA regimes as needed.

### 6. Monitoring and Response Actions
| Action | Owner | Priority | Timeline |
|--------|-------|----------|----------|
| Establish exposure of on-premises SharePoint farms | IT Operations / Third Party Risk | Critical | Immediate |
| Patch supported SharePoint versions (KB5002768, KB5002754, KB5002753, KB5002760, KB5002759) | IT Operations | Critical | By 1 August 2025 |
| Initiate compromise assessment for exposed SharePoint servers (post-17 July 2025) | Cyber Threat Intelligence / IT Security | Critical | Immediate |
| Hunt for Microsoft-observed and CISA-reported artifacts (e.g., `spinstall0.aspx`, web shells, machine-key theft) | Cyber Threat Intelligence | High | Within 48 hours |
| Rotate SharePoint machine keys and reset credentials for privileged accounts | IT Security / Identity Management | High | Within 72 hours |
| Isolate suspect SharePoint servers from internet and internal networks if compromised | IT Operations / IT Security | Critical | Immediate |
| Review connections to manufacturing execution systems, historians, document-control repositories | OT/GxP Security | High | Within 48 hours |
| Require CROs, CDMOs, logistics partners to attest patch status and compromise-assessment results | Third Party Risk | High | Within 72 hours |
| Deploy detections for exploitation, web-shell execution, machine-key access, credential dumping | Cyber Threat Intelligence / IT Security | High | Immediate |

### 7. Intelligence Gaps
- What information would materially change this assessment?
  - Confirmation of whether on-premises SharePoint is deployed here and its exposure level.
  - Details of which services or data types are stored in vulnerable SharePoint servers.
  - Evidence of compromise affecting our environment or third-party partners.
- Recommended monitoring sources while the incident develops:
  - [Microsoft MSRC Advisory](https://www.microsoft.com/en-us/msrc/blog/2025/07/customer-guidance-for-sharepoint-vulnerability-cve-2025-53770)
  - [CISA KEV Catalog](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/3ea54c6)
  - [NHS England Cyber Alerts](https://digital.nhs.uk/cyber-alerts/2025/cc-4683)
  - [Unit 42 Threat Brief](https://unit42.paloaltonetworks.com/microsoft-sharepoint-cve-2025-49704-cve-2025-49706-cve-2025-53770/)