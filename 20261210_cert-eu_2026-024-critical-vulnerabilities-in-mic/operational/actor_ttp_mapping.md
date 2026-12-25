## 1. Threat Actor TTP Mapping

### Unknown Microsoft IIS Exploiter Group

| MITRE Tactic | Technique ID & Name |
|--------------|---------------------|
| Execution | [T1203 - Exploitation for Client Execution](https://attack.mitre.org/techniques/T1203) |
| Privilege Escalation | [T1068 - Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068) |

## 2. Emerging TTP Analysis

1. **Techniques shared across multiple actors:** Not applicable. This bundle has a single actor; this analysis activates automatically once a second actor is added.

2. **Most prevalent techniques (by number of actors using them):**
   - [T1068 - Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068) - 1 actor(s)
   - [T1203 - Exploitation for Client Execution](https://attack.mitre.org/techniques/T1203) - 1 actor(s)

3. **Defensive gaps:** measured in the *Threat Hunt Hypotheses* section, which maps each technique to log sources and Event IDs; a gap is any technique there with no telemetry or detection in your environment.

## 3. Recommendations

1. **Priority techniques to detect (by prevalence, then kill-chain order):**
   - [T1203 - Exploitation for Client Execution](https://attack.mitre.org/techniques/T1203) (Execution)
   - [T1068 - Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068) (Privilege Escalation)

2. **Defensive improvements aligned to observed TTPs:** build detections for the priority techniques above (see the *Red Team Emulation* and *Threat Hunt Hypotheses* sections), and re-run this table as more actors are tracked to surface shared TTPs.