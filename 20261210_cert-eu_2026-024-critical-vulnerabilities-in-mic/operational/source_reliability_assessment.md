# Source Reliability and Credibility Assessment (Admiralty / NATO System)

This assesses the trustworthiness of the REPORTING our current intelligence pack rests on, not the
threat itself. Five documents are graded: the incident report (the single
source of the STIX bundle and of every incident-derived product in this pack) and the four
externally sourced strategic landscape products. Reliability grades the source's track record
(A-F); credibility grades whether each claim is corroborated (1-6).

## Document A: 2026-024: Critical Vulnerabilities in Microsoft IIS, .NET Framework and HTTP.sys (CERT-EU, 2026-12-10)

### **1. Source Inventory**

| #  | Source Name/Org               | Source Type                     | Date       | Primary/Secondary | Originator (if traceable)          |
|----|-------------------------------|---------------------------------|------------|--------------------|------------------------------------|
| 1  | CERT-EU                       | Governmental CERT (EU-level)     | 2026-12-10 | Primary            | Self-reported                      |
| 2  | Microsoft                     | Vendor Advisory                  | 2026-12-08/10 | Secondary          | Microsoft Security Response Team   |
| 3  | Searchlight Cyber             | Researcher/ISAC                 | 2026-12-08 | Secondary          | Searchlight Cyber (discovered CVE-2026-142748) |
| 4  | VulnCheck                     | Exploit Developer               | Not stated  | Secondary          | Unverified                         |
| 5  | GreyNoise                     | Threat Intelligence             | Not stated  | Secondary          | Unverified                         |

---

### **2. Admiralty Code Grading**

#### **CERT-EU (Primary Source)**
| Key Claim                                                                                     | Reliability (A-F) | Justification                                                                                     | Credibility (1-6) | Justification                                                                                                                                                                                                 | Rating       |
|-----------------------------------------------------------------------------------------------|------------------|----------------------------------------------------------------------------------------------------|------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------|
| **CVE-2026-142748 exists and is a critical RCE in ASP.NET (.NET Framework)**                 | B                | CERT-EU is a reputable EU-level CERT with a track record of reliable advisories. No prior red flags. | 1                | Corroborated by Microsoft ([4]), Searchlight Cyber ([2], [3]), and GreyNoise (in-wild exploitation). Independent sources confirm the vulnerability’s existence, CVSS score (9.8), and exploitability.         | B1           |
| **CVE-2026-145705 exists as an HTTP.sys info disclosure flaw (CVSS 7.5)**                   | B                | Same reliability rationale as above.                                                          | 1                | Corroborated by Microsoft ([6]) and iis2bleed.com ([5]), with technical details aligned across sources.                                                                                                      | B1           |
| **CVE-2026-105519 is an unauthenticated bypass vulnerability (CVSS 8.1, active exploitation)** | B                | CERT-EU’s reliability holds; Microsoft confirms the update and exploitation ([7], [8]).          | 1                | Corroborated by Microsoft ([7], [8]) with direct attribution to active exploitation. No conflicting reports in provided material.                                                                             | B1           |
| **Affected platforms listed (e.g., .NET 3.5/4.x, Windows Server 2016–2025)**                 | B                | Aligns with Microsoft’s update guides ([4], [8]).                                               | 2                | Single-sourced for some OS versions (e.g., "Windows 11 23H2 not listed"). Microsoft’s advisories ([6]) lack explicit confirmation, but no contradictions exist.               | B2           |
| **Mitigation: Disable HTTP/2/3 for CVE-2026-145705**                                       | B                | Technical guidance aligns with iis2bleed.com ([5]).                                           | 2                | Single-sourced by CERT-EU and [5], but no vendor or independent validation in provided material.                                                                                                      | B2           |
| **Recommendation: Rotate machine keys post-patch**                                          | A                | Standard practice for config leaks; no conflicting data.                                       | 1                | Supported by Microsoft ([4]) and iis2bleed.com ([5]). Widely accepted in the industry.                                                                                                                 | A1           |

---

#### **Secondary Sources**

| Source               | Key Claim                                                                                     | Reliability (A-F) | Justification                                                                                     | Credibility (1-6) | Justification                                                                                                                                                                                                 | Rating       |
|----------------------|-----------------------------------------------------------------------------------------------|------------------|----------------------------------------------------------------------------------------------------|------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------|
| **Microsoft**        | CVE-2026-142748 not initially exploited (later contradicted by GreyNoise)                     | A                | Microsoft is a trusted vendor with transparent disclosure.                                         | 3                | Initially claimed no exploitation ([4]), but later admitted in-wild activity via GreyNoise (unverified in doc). Single-sourced claim of "no exploitation" at first release date.                          | A3           |
|                      | CVE-2026-105519 active exploitation confirmed ([7], [8])                                     | A                | Direct vendor attribution to exploitation.                                                          | 1                | Corroborated by Microsoft’s own blog ([7]) and update guide ([8]).                                                                                                                                      | A1           |
| **Searchlight Cyber**| CVE-2026-142748 affects default IIS installations; exploit chain details                     | B                | Researcher with a history of credible disclosures (e.g., [3] linked).                            | 1                | Corroborated by Microsoft ([4]) and VulnCheck’s PoC. Technical specifics align across sources.                                                                                                         | B1           |
| **iis2bleed.com**    | CVE-2026-145705 technical details (e.g., 8.3 short names, HTTP/2 requirements)               | B                | Independent researcher blog; no prior red flags.                                                  | 2                | Single-sourced for some claims (e.g., "Windows Server 2016 not tested"). Microsoft ([6]) lacks explicit confirmation but does not contradict.                                                          | B2           |
| **GreyNoise**        | In-wild exploitation of CVE-2026-142748                                                        | F                | Provenance unverifiable in provided material; no URL or timestamp.                               | 3                | Single-sourced claim (cited by Searchlight Cyber but not linked directly). GreyNoise’s reliability cannot be judged without additional context.                                                          | F3           |
| **VulnCheck**        | Published PoC for CVE-2026-142748                                                           | F                | No provenance or URL provided in document; anonymous exploit developer.                          | 5                | Improbable to verify independently. Claim relies on Searchlight Cyber’s attribution, which is secondary.                                                                                                   | F5           |

---

### **3. Provenance and Bias Flags**

| Flag Type               | Affected Source/Claim                                                                       | Evidence                                                                                     | Impact on Confidence                          |
|-------------------------|-------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------|-----------------------------------------------|
| Single-sourced claims   | CVE-2026-145705’s impact on Windows 11 23H2 (not listed as affected)                       | Only iis2bleed.com ([5]) mentions this; Microsoft ([6]) does not confirm or deny.           | Moderate: Limits credibility for OS scope.     |
|                         | Mitigation for CVE-2026-145705 (disable HTTP/2/3) cannot be fully validated.               | No vendor or third-party validation in provided material.                                  | High: Technical guidance lacks external corroboration. |
| Circular reporting      | Microsoft’s initial claim that CVE-2026-142748 was "not exploited" later contradicted by... | GreyNoise (unverified) and Searchlight Cyber (secondary).                                   | Low: No direct circularity; secondary sources introduce uncertainty. |
|                         | ...GreyNoise’s exploitation claim relies on Searchlight Cyber’s attribution.               | GreyNoise not linked directly in document; attributed via Searchlight Cyber only.         | Moderate: Weakens chain of evidence.          |
| Anonymous sourcing      | VulnCheck’s PoC and GreyNoise’s observations                                                        | No URLs, timestamps, or verifiable originators provided.                                   | High: Critical for exploit validation.       |
| Recency/version drift   | CVE-2026-105519 added to advisory after initial publication (v1.0 → v1.1)                   | History section shows update on 10/12/2026.                                               | Low: Standard practice; no bias detected.    |
| Vendor-marketing bias   | Microsoft’s Azure WAF mitigations promoted as interim solutions                             | No overt bias detected; technical guidance is neutral.                                     | None identified.                              |

## **4. Overall Confidence Assessment**

### **1. Overall confidence level: Moderate**
The body of reporting yields **moderate** analytic confidence due to strong primary sources (CERT-EU, Microsoft) corroborating core vulnerability claims but critical gaps in provenance for secondary actors and uncorroborated technical specifics.

### **2. Justification**
Core claims about the existence of **CVE-2026-142748**, **CVE-2026-145705**, and **CVE-2026-105519** are well-supported by multiple independent sources (Microsoft, Searchlight Cyber, iis2bleed.com), with reliability grades ranging from A to B. However:
- **Secondary sources lack transparency**: GreyNoise’s claims about exploitation remain unverified (F reliability) and circularly cited through Searchlight Cyber.
- **Single-sourcing persists for platform-specific details**: Affected OS versions (e.g., Windows 11 23H2 exclusion) and mitigation guidance (HTTP/2/3 disablement) rely on limited corroboration, introducing ambiguity.
- **Microsoft’s initial denial of exploitation** for CVE-2026-142748 contradicts later alignment with GreyNoise without full disclosure of evidence.

### **Likelihood of claims being accurate**
| **Claim Category**               | **Likelihood of Accuracy**                                                                                     |
|-----------------------------------|--------------------------------------------------------------------------------------------------------------|
| Vulnerability existence           | Very likely (corroborated by multiple independent sources)                                                 |
| Exploitation confirmation         | Likely (Microsoft confirms CVE-2026-105519; GreyNoise’s claims for CVE-2026-142748 are plausible but unverified)   |
| Affected platforms                | Unlikely to be fully accurate (single-sourced exclusions lack vendor confirmation)                          |
| Mitigation guidance               | Roughly even chance of effectiveness (standard practice but uncorroborated for specific CVEs)                 |

---

## **5. Intelligence Gaps and Collection Recommendations**

### **1. Key claims requiring independent corroboration**
- **Windows 11 23H2 exclusion for CVE-2026-145705**: No explicit confirmation from Microsoft; risk of misconfiguration if assumed unaffected.
- **HTTP/2/3 disablement as mitigation**: Lacking vendor validation beyond iis2bleed.com; could be overbroad or ineffective without broader testing.
- **GreyNoise’s exploitation claims for CVE-2026-142748**: While Searchlight cites it, the original GreyNoise report lacks provenance. Cross-check with **FireEye** or **Recorded Future** for independent telemetry.
- **VulnCheck’s Proof-of-Concept validity**: Unverified originator; validate against **Zero Day Initiative (ZDI)** or **Rapid7** for exploit chain accuracy.

### **2. Source types/originators to strengthen assessment**
- **Vendor-specific ISACs** (e.g., **ISACA, ICS-CERT**) for platform-specific validation of affected OS versions.
- **Commercial threat intel platforms** (e.g., **Mandiant, CrowdStrike**) to cross-validate GreyNoise’s exploitation claims with their own telemetry.
- **Independent vulnerability databases** (e.g., **NVD via CISA, CVSS updates from FIRST**) for consistency in patch coverage and severity scoring.
- **Government-aligned CERTs** (e.g., **CISA, NCSC-UK**) to confirm mitigation effectiveness in operational environments.

### **3. Claims NOT to be actioned at current confidence**
- **Disable HTTP/2/3 globally as a blanket mitigation**: Risk of false positives or service disruption without vendor-backed validation.
- **Assume Windows 11 23H2 is unaffected by CVE-2026-145705**: Patch testing required; no corroboration exists for exclusion.
- **Rely on GreyNoise’s exploitation data alone**: Circular reporting (via Searchlight) introduces bias. Prioritize sources with direct telemetry (e.g., **SentinelOne, Darktrace**).
- **Deploy machine key rotation without patching first**: Standard practice but lacks explicit Microsoft endorsement for this specific CVE context; test in non-production environments first.