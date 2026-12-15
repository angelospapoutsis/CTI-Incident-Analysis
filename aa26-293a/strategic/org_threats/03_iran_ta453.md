# Threat Assessment: TA453 / Charming Kitten (Iran)

## 1. Actor Overview

TA453, also tracked publicly as Charming Kitten, APT42, Mint Sandstorm, Yellow Garuda and ITG18, is an Iran-aligned espionage actor with overlapping public tracking across Google, Mandiant, Proofpoint, Microsoft, PwC and IBM reporting [REPORTED] https://cloud.google.com/blog/topics/threat-intelligence/untangling-iran-apt42-operations. ([cloud.google.com](https://cloud.google.com/blog/topics/threat-intelligence/untangling-iran-apt42-operations))

Mandiant assessed in 2024 that APT42 is an Iranian state-sponsored cyber espionage actor operating on behalf of the Islamic Revolutionary Guard Corps Intelligence Organization, using enhanced social engineering to gain access to victim networks and cloud environments [REPORTED] https://cloud.google.com/blog/topics/threat-intelligence/untangling-iran-apt42-operations. ([cloud.google.com](https://cloud.google.com/blog/topics/threat-intelligence/untangling-iran-apt42-operations))

MITRE ATT&CK lists APT42 as Group G1044, describes it as an Iranian-sponsored cyber espionage and surveillance group active since at least 2015, and notes spearphishing, PINEFLOWER Android malware, collection from compromised systems and exfiltration using native features and open-source tools [REPORTED] https://attack.mitre.org/groups/G1044/. ([attack.mitre.org](https://attack.mitre.org/groups/G1044/))

Google Threat Intelligence Group renamed APT42 or CALANQUE to CALANQUE ION under its 2026 naming system [REPORTED] https://cloud.google.com/blog/topics/threat-intelligence/updated-cyber-threat-actor-naming-system. ([cloud.google.com](https://cloud.google.com/blog/topics/threat-intelligence/updated-cyber-threat-actor-naming-system?hl=en))

The actor’s primary motivation is very likely intelligence collection in support of Iranian state priorities, including surveillance, foreign policy insight, regime security priorities and collection against high-value individuals [ASSESSMENT] [High].

TA453 has direct historic relevance to life sciences because Proofpoint reported in 2021 that TA453 targeted senior medical professionals specializing in genetics, neurology and oncology research in the United States and Israel in a late-2020 credential phishing campaign [REPORTED] https://www.proofpoint.com/us/blog/threat-insight/badblood-ta453-targets-us-and-israeli-medical-research-personnel-credential. ([proofpoint.com](https://www.proofpoint.com/us/blog/threat-insight/badblood-ta453-targets-us-and-israeli-medical-research-personnel-credential))

This assessment found no retrieved 2025 or 2026 reporting that explicitly identifies this organisation as a TA453 victim [ASSESSMENT] [Medium].

## 2. Recent and Relevant Activity (2025-2026)

On 12 February 2026, Google Threat Intelligence Group reported that APT42 used Gemini as an engineering platform to accelerate development of specialized malicious tools, including debugging, code generation and research into exploitation techniques [REPORTED] https://cloud.google.com/blog/topics/threat-intelligence/distillation-experimentation-integration-ai-adversarial-use. ([cloud.google.com](https://cloud.google.com/blog/topics/threat-intelligence/distillation-experimentation-integration-ai-adversarial-use?trk=public_post_comment-text))

On 12 February 2026, Google Threat Intelligence Group also reported that APT42’s Gemini misuse triggered safety responses and that Google disabled assets associated with the activity [REPORTED] https://cloud.google.com/blog/topics/threat-intelligence/distillation-experimentation-integration-ai-adversarial-use. ([cloud.google.com](https://cloud.google.com/blog/topics/threat-intelligence/distillation-experimentation-integration-ai-adversarial-use?trk=public_post_comment-text))

In September 2026 reporting, Google Threat Intelligence Group stated that CALANQUE ION, previously tracked as APT42, continued to misuse generative AI models including Gemini to identify target email addresses, conduct OSINT research, translate content for localized pretext lures, develop tactical infrastructure, attempt software reverse-engineering and summarize exfiltrated data [REPORTED] https://cloud.google.com/blog/topics/threat-intelligence/from-prompting-to-autonomy-the-evolution-of-adversarial-ai. ([cloud.google.com](https://cloud.google.com/blog/topics/threat-intelligence/from-prompting-to-autonomy-the-evolution-of-adversarial-ai?hl=en&trk=article-ssr-frontend-pulse_little-text-block))

In November 2026 reporting, Google Threat Intelligence Group stated that CALANQUE ION continued to leverage LLMs including Gemini to augment reconnaissance and targeted social engineering [REPORTED] https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold. ([cloud.google.com](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold))

On 11 March 2026, Proofpoint reported that, on 8 March 2026, TA453 conducted a credential phishing attempt against a U.S. think-tank target during the Iran conflict [REPORTED] https://www.proofpoint.com/us/blog/threat-insight/iran-conflict-drives-heightened-espionage-activity-against-middle-east-targets. ([proofpoint.com](https://www.proofpoint.com/us/blog/threat-insight/iran-conflict-drives-heightened-espionage-activity-against-middle-east-targets))

Proofpoint reported that the 2026 TA453 campaign used the attacker-owned freemail account McManus.Michael@hotmail[.]com to spoof Michael McManus of the Henry Jackson Society and target an individual at a U.S. think tank [REPORTED] https://www.proofpoint.com/us/blog/threat-insight/iran-conflict-drives-heightened-espionage-activity-against-middle-east-targets. ([proofpoint.com](https://www.proofpoint.com/us/blog/threat-insight/iran-conflict-drives-heightened-espionage-activity-against-middle-east-targets))

Proofpoint reported that the TA453 thread began before the conflict with benign outreach to a personal account and later continued with corporate accounts after the war began, indicating continued intelligence collection against traditional targets during conflict [REPORTED] https://www.proofpoint.com/us/blog/threat-insight/iran-conflict-drives-heightened-espionage-activity-against-middle-east-targets. ([proofpoint.com](https://www.proofpoint.com/us/blog/threat-insight/iran-conflict-drives-heightened-espionage-activity-against-middle-east-targets))

Proofpoint reported that the 2026 TA453 lure used a Middle East air defense roundtable theme, a benign OneDrive-hosted PDF, an attacker-owned transfergocompany[.]com domain and a OneDrive-themed credential phishing page hosted on Netlify at fileportalshare.netlify[.]app [REPORTED] https://www.proofpoint.com/us/blog/threat-insight/iran-conflict-drives-heightened-espionage-activity-against-middle-east-targets. ([proofpoint.com](https://www.proofpoint.com/us/blog/threat-insight/iran-conflict-drives-heightened-espionage-activity-against-middle-east-targets))

On 30 June 2025, NSA, CISA, FBI and DC3 warned that IRGC-affiliated cyber actors, including hacktivists and Iranian government-affiliated actors, might target U.S. devices and networks, historically exploiting poorly secured networks, internet-connected devices, outdated software and default or common passwords [REPORTED] https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4229506/nsa-cisa-fbi-and-dc3-warn-iranian-cyber-actors-may-target-vulnerable-us-network/. ([nsa.gov](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4229506/nsa-cisa-fbi-and-dc3-warn-iranian-cyber-actors-may-target-vulnerable-us-network/))

The same 30 June 2025 U.S. government notice stated that Iranian state-sponsored or affiliated threat actors were likely to significantly increase DDoS campaigns and could conduct ransomware attacks, especially affecting U.S. critical infrastructure [REPORTED] https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4229506/nsa-cisa-fbi-and-dc3-warn-iranian-cyber-actors-may-target-vulnerable-us-network/. ([nsa.gov](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4229506/nsa-cisa-fbi-and-dc3-warn-iranian-cyber-actors-may-target-vulnerable-us-network/))

On 4 March 2026, Healthcare IT News reported that Health-ISAC warned U.S. hospitals and health systems to prepare for DDoS and cyber spillover from the Iran conflict, including risk to websites, patient portals, VPNs and internet-exposed OT or IoT supporting clinical and facility operations [REPORTED] https://www.healthcareitnews.com/news/iran-war-prompts-us-hospitals-prep-potential-ddos-attacks. ([healthcareitnews.com](https://www.healthcareitnews.com/news/iran-war-prompts-us-hospitals-prep-potential-ddos-attacks))

On 21 April 2026, Health-ISAC reported elevated Iran-linked cyber risk across U.S. healthcare, medtech and care delivery supply chains following a disruptive 11 March attack on Stryker claimed by Handala, while noting that widespread direct intrusions into hospitals had not been publicly confirmed [REPORTED] https://health-isac.org/healthcare-in-the-crosshairs-iran-linked-cyber-threats-raise-risk-for-hospitals-medtech-and-care-delivery-supply-chains/. ([health-isac.org](https://health-isac.org/healthcare-in-the-crosshairs-iran-linked-cyber-threats-raise-risk-for-hospitals-medtech-and-care-delivery-supply-chains/))

Microsoft’s 2026 Digital Defense Report, covering July 2025 through June 2026, reported that Iranian actors continued to target research and academia, IT and telecommunications, critical infrastructure, government and defense supply chains, NGOs and dissident communities, and that Iranian activity shifted toward more disruptive and destructive approaches including data destruction and OT targeting for retaliation [REPORTED] https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/msc/documents/presentations/CSR/2026-Microsoft-Digital-Defense-Report.pdf. ([cdn-dynmedia-1.microsoft.com](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/msc/documents/presentations/CSR/2026-Microsoft-Digital-Defense-Report.pdf?asset_id=ADVOCACY_205_6abe8ffd380ae2f0d763ec7d&cpost_id=6abf7fb597ec3b6ecfcd06df&post_id=100011377884446&sn_type=LINKEDIN&user_id=699323eb0147fe165e01e09f#page=41))

The 2025 and 2026 public record supports a bifurcated view: TA453 itself remains primarily an espionage, credential theft and cloud access threat, while the wider Iran-linked ecosystem creates higher spillover risk to healthcare, suppliers and OT-dependent environments [ASSESSMENT] [Medium].

## 3. Intent and Targeting Against Our Estate

Research and drug discovery systems, including compound formulations, preclinical data, electronic lab notebooks, scientific compute and research file shares, are likely attractive to TA453 because TA453 has historic medical research targeting and because Microsoft reported Iranian targeting concentration against research and academia in the July 2025 to June 2026 reporting period [ASSESSMENT] [High].

Clinical operations, including clinical trial management systems, trial master files, unblinded interim results and participant data, are likely attractive if TA453 obtains Microsoft 365 or SharePoint access, because the actor’s reporting emphasizes credential theft, cloud access and selective intelligence collection rather than indiscriminate criminal monetization [ASSESSMENT] [Medium].

Microsoft Entra ID, Microsoft 365, SharePoint and the OAuth application estate are very likely the most relevant initial compromise and collection surfaces because retrieved reporting repeatedly describes credential harvesting, Microsoft or OneDrive-themed phishing, cloud collection and Microsoft 365 data collection [ASSESSMENT] [High].

Senior scientists, clinical leaders, medical affairs personnel, geopolitical risk leaders and executives are likely the highest-value human targets because TA453 has targeted senior medical professionals, researchers, academics, think-tank personnel, diplomats and high-profile users [ASSESSMENT] [High].

CROs, CDMOs, suppliers and distributors are likely secondary exposure paths because TA453 uses trusted-persona social engineering and could exploit professional collaboration relationships, but this assessment found no retrieved reporting that TA453 has directly targeted this organisation’s third parties [ASSESSMENT] [Medium].

Manufacturing and GxP OT or ICS are unlikely to be TA453’s first-choice objective based on retrieved TA453-specific reporting, but wider Iran-linked actors and affiliates create a credible spillover concern for manufacturing support networks, exposed remote access and public-facing logistics dependencies [ASSESSMENT] [Medium].

Engineering workstations that bridge the corporate network and GxP environment are likely high-consequence assets if an identity compromise enables data staging, remote access abuse, tool transfer or pivoting toward validated systems [ASSESSMENT] [Medium].

## 4. Known TTPs

- Open-source reconnaissance through professional and public sources is supported by the NCSC advisory, which maps TA453 activity to Gather Victim Identity Information T1589 and Search Open Websites/Domains T1593 [REPORTED] https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf. ([ncsc.gov.uk](https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf#page=1))

- Use of fake social media or networking profiles to impersonate respected experts is mapped by NCSC to Establish Accounts: Social Media Accounts T1585.001 [REPORTED] https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf. ([ncsc.gov.uk](https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf#page=1))

- Creation or use of webmail accounts for initial outreach is mapped by NCSC to Establish Accounts: Email Accounts T1585.002, and Proofpoint’s 2026 reporting describes TA453 use of McManus.Michael@hotmail[.]com [REPORTED] https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf [REPORTED] https://www.proofpoint.com/us/blog/threat-insight/iran-conflict-drives-heightened-espionage-activity-against-middle-east-targets. ([ncsc.gov.uk](https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf#page=1))

- Registration of malicious or typosquatted domains resembling legitimate organizations is mapped by NCSC and MITRE to Acquire Infrastructure: Domains T1583.001 [REPORTED] https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf [REPORTED] https://attack.mitre.org/groups/G1044/. ([ncsc.gov.uk](https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf#page=1))

- Use of anonymized infrastructure and virtual private servers is mapped by MITRE to Acquire Infrastructure: Virtual Private Server T1583.003 [REPORTED] https://attack.mitre.org/groups/G1044/. ([attack.mitre.org](https://attack.mitre.org/groups/G1044/))

- Persona impersonation and rapport-building with journalists, event organizers, respected experts and known contacts is mapped by MITRE to Social Engineering: Impersonation T1684.001 [REPORTED] https://attack.mitre.org/groups/G1044/. ([attack.mitre.org](https://attack.mitre.org/groups/G1044/))

- Spearphishing links delivered directly or via document links are mapped by MITRE and NCSC to Phishing: Spearphishing Link T1566.002 [REPORTED] https://attack.mitre.org/groups/G1044/ [REPORTED] https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf. ([attack.mitre.org](https://attack.mitre.org/groups/G1044/))

- Links embedded in documents hosted on OneDrive, Google Drive or other file-sharing platforms are mapped by NCSC to Phishing: Spearphishing Attachment T1566.001 where documents deliver the link [REPORTED] https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf. ([ncsc.gov.uk](https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf#page=1))

- Credential harvesting through actor-controlled pages that mirror legitimate sign-in services is mapped by MITRE to Input Capture T1056 and Multi-Factor Authentication Interception T1111 where cloned or fake websites capture MFA tokens [REPORTED] https://attack.mitre.org/groups/G1044/. ([attack.mitre.org](https://attack.mitre.org/groups/G1044/))

- Abuse or theft of Microsoft app-specific passwords is Unmapped, analyst review needed for this ATT&CK v19 assessment, because the previous assessment’s T1697 mapping is not used here and no replacement ATT&CK v19 technique ID is asserted [ASSESSMENT] [High].

- Use of valid accounts after credential theft is mapped by NCSC to Valid Accounts T1078 [REPORTED] https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf. ([ncsc.gov.uk](https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf#page=1))

- Email mailbox access and theft of emails and attachments is mapped by NCSC to Email Collection: Remote Email Collection T1114.002 [REPORTED] https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf. ([ncsc.gov.uk](https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf#page=1))

- Mail-forwarding rules for continuing mailbox visibility are mapped by NCSC to Email Collection: Email Forwarding Rule T1114.003 [REPORTED] https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf. ([ncsc.gov.uk](https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf#page=1))

- Cloud storage data collection from Microsoft 365 environments is mapped by MITRE to Data from Cloud Storage T1530 [REPORTED] https://attack.mitre.org/groups/G1044/. ([attack.mitre.org](https://attack.mitre.org/groups/G1044/))

- Use of Dropbox, OneDrive, Google Sites and similar web services in spearphishing flows is mapped by MITRE to Web Service T1102 [REPORTED] https://attack.mitre.org/groups/G1044/. ([attack.mitre.org](https://attack.mitre.org/groups/G1044/))

- PowerShell payload execution and custom backdoors, including NICECURL and TAMECAT, are mapped by MITRE to Command and Scripting Interpreter: PowerShell T1059.001 and related APT42 software entries [REPORTED] https://attack.mitre.org/groups/G1044/. ([attack.mitre.org](https://attack.mitre.org/groups/G1044/))

- Web protocol command and control over HTTPS for NICECURL and related tools is mapped by MITRE to Application Layer Protocol: Web Protocols T1071.001 and Encrypted Channel: Asymmetric Cryptography T1573.002 [REPORTED] https://attack.mitre.org/groups/G1044/. ([attack.mitre.org](https://attack.mitre.org/groups/G1044/))

- Base64 encoding of command and control traffic is mapped by MITRE to Data Encoding: Standard Encoding T1132.001 [REPORTED] https://attack.mitre.org/groups/G1044/. ([attack.mitre.org](https://attack.mitre.org/groups/G1044/))

- Security software discovery through WMI is mapped by MITRE to Software Discovery: Security Software Discovery T1518.001 and Windows Management Instrumentation T1047 [REPORTED] https://attack.mitre.org/groups/G1044/. ([attack.mitre.org](https://attack.mitre.org/groups/G1044/))

- AI-supported reconnaissance and social engineering is mapped by MITRE to Query Public AI Services T1682 for APT42 [REPORTED] https://attack.mitre.org/groups/G1044/. ([attack.mitre.org](https://attack.mitre.org/groups/G1044/))

- Direct TA453 destructive impact against GxP OT or ICS is Unmapped, analyst review needed, because retrieved TA453-specific reporting supports espionage and credential theft more strongly than destructive OT operations [ASSESSMENT] [Medium].

## 5. Predicted Scenarios

### Most Likely Scenario

TA453 is likely to target senior scientists, clinical leaders, executives or policy-facing personnel with highly tailored, rapport-based credential phishing that leads to Microsoft 365, SharePoint or mailbox access and selective exfiltration of research, clinical or strategy material [ASSESSMENT] [High].

The single best disruption point is phishing-resistant identity control for high-value users, especially FIDO2 or certificate-based authentication, hardened conditional access, removal of legacy authentication and rapid revocation of suspicious sessions [ASSESSMENT] [High].

### Worst Case Scenario

TA453 or a related Iran-aligned operator is unlikely but plausible to compromise a high-privilege identity or third-party account that bridges collaboration, engineering and manufacturing support systems, enabling data theft, operational disruption by follow-on actors, or regulatory-impacting loss of integrity in GxP-supporting environments [ASSESSMENT] [Low].

The single best disruption point is enforced separation between corporate identity, engineering administration and GxP or OT access, backed by privileged access workstations, just-in-time access, monitored jump hosts and emergency isolation playbooks [ASSESSMENT] [High].

## 6. Detection and Mitigation Priorities

1. Enforce phishing-resistant MFA for executives, senior scientists, clinical operations leaders, regulatory leaders, medical affairs and all privileged users because TA453 very likely depends on credential theft and MFA-interception tradecraft [ASSESSMENT] [High].

2. Hunt Entra ID and Microsoft 365 for impossible travel, atypical device prompts, new device registration, suspicious OAuth grants, application-specific password activity, recovery method changes and sign-ins from anonymized infrastructure because reporting supports TA453 credential harvesting, MFA interception and Microsoft 365 collection [ASSESSMENT] [High].

3. Monitor SharePoint, OneDrive and Exchange for unusual bulk downloads, mailbox item access, eDiscovery-like activity, forwarding rule creation, inbox rule anomalies and access to clinical trial, ELN and trial master file repositories because TA453 has reported email collection and cloud storage collection tradecraft [ASSESSMENT] [High].

4. Block, detonate or warn on newly registered domains, lookalike domains, Netlify-hosted phishing pages, URL shorteners and OneDrive or Google Drive themed lures targeting high-value personnel because 2026 TA453 reporting used OneDrive and Netlify themed credential phishing [ASSESSMENT] [High].

5. Add detections for benign first-contact emails followed by later credential links, especially invitations to panels, roundtables, research reviews, policy discussions, journalistic interviews or collaboration requests, because TA453 repeatedly builds rapport before delivering phishing links [ASSESSMENT] [High].

6. Conduct executive and scientist-focused reporting drills using realistic conference, research collaboration and media interview lures because generic phishing training is unlikely to reflect TA453’s targeted social engineering quality [ASSESSMENT] [Medium].

7. Review third-party access for CROs, CDMOs, suppliers and distributors, with conditional access, least privilege, expiry dates and separate collaboration workspaces, because TA453 could likely exploit trusted collaboration patterns even without directly targeting core systems first [ASSESSMENT] [Medium].

8. Harden portals, VPNs, remote access, internet-exposed IoT and OT-supporting systems against wider Iran-linked spillover, including DDoS arrangements with ISPs and CDNs, because Health-ISAC and Healthcare IT News reported heightened Iran-related cyber risk to healthcare-facing public services and exposed operational technology [ASSESSMENT] [Medium].

9. Segment engineering workstations from GxP and OT environments, restrict administrative tooling to privileged access workstations and rehearse manufacturing support isolation because a credential-led intrusion becomes materially more damaging if it reaches validated systems [ASSESSMENT] [Medium].

10. Maintain an actor-specific watchlist for the 2026 TA453 indicators reported by Proofpoint, including McManus.Michael@hotmail[.]com, transfergocompany[.]com and fileportalshare.netlify[.]app, with historical searches across email, proxy, DNS and EDR telemetry [ASSESSMENT] [High].

## 7. Intelligence Gaps

- No retrieved 2025 or 2026 reporting confirms TA453 targeting a named pharmaceutical manufacturer, CRO, CDMO or clinical trial sponsor [ASSESSMENT] [Medium].

- No retrieved reporting confirms this organisation as a TA453 victim [ASSESSMENT] [Medium].

- It remains unclear whether the 2020 medical research targeting was an outlier or a durable TA453 collection priority against life sciences [ASSESSMENT] [Medium].

- The extent to which TA453 can operationalize AI-assisted reconnaissance against life sciences collaboration networks is not yet answered by retrieved reporting [ASSESSMENT] [Medium].

- Public reporting does not establish whether TA453 has operational tasking against clinical trial data, FDA or EMA regulatory submissions, manufacturing quality data or validated GxP systems [ASSESSMENT] [Medium].

- Collection should prioritize Health-ISAC exchanges, M365 sign-in telemetry, executive protection telemetry, inbound collaboration lures, supplier identity logs, dark web monitoring for trial and research document exposure, and government partner reporting on Iran-linked healthcare targeting [ASSESSMENT] [High].

## 8. Leadership Summary

TA453 is very likely to pose its highest near-term business risk to our identity, Microsoft 365, SharePoint and executive or scientist collaboration workflows through tailored credential theft rather than destructive attacks [ASSESSMENT] [High]. In a wider Iran conflict, spillover against health entities makes resilience of portals, remote access, suppliers and manufacturing support connectivity a likely board-level continuity issue even if no reporting identifies us as a victim [ASSESSMENT] [Medium].

## Sources

1. https://cloud.google.com/blog/topics/threat-intelligence/untangling-iran-apt42-operations, published 1 May 2024.  
2. https://attack.mitre.org/groups/G1044/, created 8 January 2025, last modified 22 September 2026, retrieved 15 December 2026.  
3. https://cloud.google.com/blog/topics/threat-intelligence/updated-cyber-threat-actor-naming-system, published 24 July 2026.  
4. https://www.proofpoint.com/us/blog/threat-insight/badblood-ta453-targets-us-and-israeli-medical-research-personnel-credential, published 30 March 2021.  
5. https://cloud.google.com/blog/topics/threat-intelligence/distillation-experimentation-integration-ai-adversarial-use, published 12 February 2026.  
6. https://cloud.google.com/blog/topics/threat-intelligence/from-prompting-to-autonomy-the-evolution-of-adversarial-ai, published September 2026, exact day not shown in retrieved page.  
7. https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold, published November 2026, exact day not shown in retrieved page.  
8. https://www.proofpoint.com/us/blog/threat-insight/iran-conflict-drives-heightened-espionage-activity-against-middle-east-targets, published 11 March 2026.  
9. https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4229506/nsa-cisa-fbi-and-dc3-warn-iranian-cyber-actors-may-target-vulnerable-us-network/, published 30 June 2025.  
10. https://www.healthcareitnews.com/news/iran-war-prompts-us-hospitals-prep-potential-ddos-attacks, published 4 March 2026, updated 5 March 2026.  
11. https://health-isac.org/healthcare-in-the-crosshairs-iran-linked-cyber-threats-raise-risk-for-hospitals-medtech-and-care-delivery-supply-chains/, published 21 April 2026.  
12. https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/msc/documents/presentations/CSR/2026-Microsoft-Digital-Defense-Report.pdf, Microsoft Digital Defense Report 2026, reporting period July 2025 through June 2026.  
13. https://www.ncsc.gov.uk/sites/default/files/pdfs/news/spear-phishing-campaigns-targets-of-interest.pdf, published 26 January 2023.