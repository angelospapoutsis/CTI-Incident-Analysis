# Problems seen in 20261210_cisa_critical-vulnerabilities-impacting-asp-n

Found by run_problems.py from the run's own files. The checks look at form, not at whether the content is right.

- Error in cell 97: RuntimeError: 'validated_CTI_with_valid_ids.json' does not correspond to the source text: none of its 14 named objects occur in the report. An upstream cell most likely faile
- Error in cell 99: JSONDecodeError: Expecting value: line 84 column 20 (char 2868)
- 2 model calls were cut at the output limit (52 minutes; calls 18, 25)
- IOC values that are not in the source text: 192.0.2.140, 198.51.100.73, 203.0.113.118, manifests.harborlull.example, relay.kilnshade.example, vault-drop.ledgermire.example
- ATT&CK: 104 mappings proposed, 0 accepted, 104 rejected by the checks, 0 refuted in the review; 104 x stix_object_ref … is not an attack-pattern in the bundle; 94 x supporting sentence is not verbatim in the source text; 9 x tactic … is not a valid tactic for … (valid: …)
