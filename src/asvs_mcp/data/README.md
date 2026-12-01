# Bundled data

| File | Source | License |
|---|---|---|
| `OWASP_Application_Security_Verification_Standard_5.0.0_en.csv` | [OWASP ASVS](https://github.com/OWASP/ASVS), tag `v5.0.0_release`, file `5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv` | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), © OWASP Foundation |
| `pci_dss_mapping.json` | This project: a community mapping of PCI DSS v4.0.1 requirement IDs to ASVS 5.0.0 requirement IDs, with notes in this project's own words. No PCI SSC text | Apache License 2.0, like the code |

The CSV is distributed **unmodified**. Its SHA-256 is
`98c8fe911b9edb403af8ee05d3ce8201ecac2659e313b053890a62847cdcf680`, and `tests/test_data.py` fails if the file changes.

The CSV keeps its own license (CC BY-SA 4.0): if you redistribute it or a modified version, credit the OWASP Foundation, link the license, say what you changed, and share it under the same license. The Apache License 2.0 that covers the rest of this repository does not apply to this file.

This project is not affiliated with or endorsed by the OWASP Foundation.
