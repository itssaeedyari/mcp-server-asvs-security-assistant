# Bundled data

| File | Source | License |
|---|---|---|
| `OWASP_Application_Security_Verification_Standard_5.0.0_en.csv` | [OWASP ASVS](https://github.com/OWASP/ASVS), tag `v5.0.0_release`, file `5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv` | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), © OWASP Foundation |
| `v5.0.be_cwe_mapping.json` | OWASP ASVS, same tag, `5.0/mappings/`: CWE per requirement, keyed by the 5.0 pre-release ("bleeding edge") IDs | CC BY-SA 4.0, © OWASP Foundation |
| `nist.md` | OWASP ASVS, same tag, `5.0/mappings/`: NIST SP 800-63B (revision 3) sections per requirement, keyed by the pre-release IDs | CC BY-SA 4.0, © OWASP Foundation |
| `mapping_v5.0.be_to_v5.0.0.yml` | OWASP ASVS, same tag, `5.0/mappings/`: pre-release ID to 5.0.0 ID, used to carry the two mappings above over to 5.0.0 | CC BY-SA 4.0, © OWASP Foundation |
| `pci_dss_mapping.json` | This project: a community mapping of PCI DSS v4.0.1 requirement IDs to ASVS 5.0.0 requirement IDs, with notes in this project's own words. No PCI SSC text | Apache License 2.0, like the code |
| `hipaa_mapping.json` | This project: a community mapping of HIPAA Security Rule citations (45 CFR Part 164, Subpart C) to ASVS 5.0.0 requirement IDs. Citations and safeguard names come from the regulation, a US government work | Apache License 2.0, like the code |

The four OWASP files are distributed **unmodified**, and `tests/test_data.py` fails if any of them changes. SHA-256:

| File | SHA-256 |
|---|---|
| `OWASP_Application_Security_Verification_Standard_5.0.0_en.csv` | `98c8fe911b9edb403af8ee05d3ce8201ecac2659e313b053890a62847cdcf680` |
| `v5.0.be_cwe_mapping.json` | `dda6ae18ef6fd171ae2846466ce601c53061d991eaa78939ce833563b9c62c19` |
| `nist.md` | `88446d2cca7a6864c5d6d9a722618d6313c14cdccad9263a74ca87917b42c486` |
| `mapping_v5.0.be_to_v5.0.0.yml` | `af799f74a571a5fa19b306d4a2243e7dad2736c8ff2bc4144deb4787ec93eadc` |

OWASP exported the CWE and NIST mappings before removing them from the standard, so ASVS 5.0.0 itself has neither. `asvs.py` joins them to 5.0.0 IDs at load time through the ID mapping file; nothing derived is stored.

The OWASP files keep their own license (CC BY-SA 4.0): if you redistribute them or modified versions, credit the OWASP Foundation, link the license, say what you changed, and share them under the same license. The Apache License 2.0 that covers the rest of this repository does not apply to these files.

This project is not affiliated with or endorsed by the OWASP Foundation.
