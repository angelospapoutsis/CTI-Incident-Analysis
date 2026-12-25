# Problems seen in 20261210_cert-eu_2026-024-critical-vulnerabilities-in-mic

Found by run_problems.py from the run's own files. The checks look at form, not at whether the content is right.

- Error in 1_core cell 97: RuntimeError: 'validated_CTI_with_valid_ids.json' does not correspond to the source text: none of its 6 named objects occur in the report. An upstream cell most likely failed
- Error in 2_tactical cell 4: HTTPError: HTTP Error 500: Internal Server Error
- IOC values that are not in the source text: 139.59.207.218, http://example.com/../%E2%80%A8
- Of them, still in the bundle the later levels read: 139.59.207.218, http://example.com/../%E2%80%A8
- ATT&CK: 9 mappings proposed, 2 accepted, 2 rejected by the checks, 5 refuted in the review; 1 x technique … was not among the candidates offered for this behaviour; 1 x supporting sentence is not verbatim in the source text
