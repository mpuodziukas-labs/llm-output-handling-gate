# Controls

This is a control template, not an operating control. Each row names a NIST control this repo supports and the command that shows it. "Supports" means the repo is evidence toward the control. It does not mean that any system has put the control in place or that the control works there.

<!-- controls:begin sha=1d35b965 -->
| framework | control | control title | what this repo does | proving command |
|---|---|---|---|---|
| NIST SP 800-53 Rev 5 | SI-15 | Information Output Filtering | Measures how many synthetic attacks the per-sink encoders neutralize and how many benign outputs they alter. | `make regen` |
| NIST SP 800-53 Rev 5 | SA-11 | Developer Testing and Evaluation | Runs unit and property tests for every sink encoder. | `make test` |
| NIST SP 800-53 Rev 5 | SA-11(7) | Verify Scope of Testing and Evaluation | Applies seven single-line source edits and requires the tests to fail on each. | `make mutants` |
| NIST SSDF (SP 800-218) | PW.8 | Test Executable Code to Identify Vulnerabilities | Runs unit and property tests for every sink encoder. | `make test` |
| NIST SSDF (SP 800-218) | PS.2 | Provide a Mechanism for Verifying Software Release Integrity | Checks two gate runs give byte-identical results and runs a hygiene scan. | `bash scripts/verify.sh` |
<!-- controls:end -->

The OSCAL file [controls/assessment-results.json](controls/assessment-results.json) also holds the 3 SP 800-53 and AI RMF rows. The receipts-to-oscal tool wrote it in OSCAL 1.1.x from one run of each command. It leaves out the CSF 2.0, SSDF and AI 600-1 rows, because the tool reads only SP 800-53 and AI RMF ids. A script writes this page. To change it, edit the row source and rebuild.
