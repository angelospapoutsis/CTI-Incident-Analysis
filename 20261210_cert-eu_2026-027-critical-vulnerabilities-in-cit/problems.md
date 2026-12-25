# Problems seen in 20261210_cert-eu_2026-027-critical-vulnerabilities-in-cit

Found by run_problems.py from the run's own files. The checks look at form, not at whether the content is right.

- Error in cell 102: AttributeError: 'str' object has no attribute 'get'
- Error in cell 104: TypeError: string indices must be integers, not 'str'
- IOC values that are not in the source text: 13.1-37.295, 13.1-64.42, 14.1-73.63, Citrix NetScaler ADC and NDcPP
- ATT&CK: 40 mappings proposed, 8 accepted, 11 rejected by the checks, 13 refuted in the review; 9 x technique … was not among the candidates offered for this behaviour; 6 x tactic … is not a valid tactic for … (valid: …); 2 x supporting sentence is not verbatim in the source text
