# Changelog

Notable changes to this project, newest first. Each released version links to its full release notes. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-04

Results are now exact and small. Every ID a tool returns names its standard and version, search and the scan tools return a few short lines by default, and an ID in a search query is looked up instead of ranked. The server also knows more: CWE, NIST and HIPAA mappings, recommendations and gap analysis. **Search and scan results have a new format and every returned ID has a new form. Read Upgrading before you update.**

### Added

- **Canonical IDs.** Every requirement ID in a result carries its standard and version: `ASVS-5.0.0:V6.2.1`, `PCI-DSS-4.0.1:8.3.6`. An assistant can cite an ID exactly as returned, and it cannot be mistaken for an ID of ASVS 4.0.x or another PCI DSS version. As input, the short forms (`V6.2.1`, `8.3.6`) still work in every tool, in any letter case, and so does the canonical form.
- **IDs of another version are refused.** `ASVS-4.0.3:V2.1.1` and `PCI-DSS-3.2.1:8.3.6` get an error that names the version this server holds. They are never answered with the requirement that happens to have the same number here.
- **Exact lookup in search.** A requirement ID anywhere in a `search_asvs_requirements` query (`"V6.2.1"`, `"what does V6.2.1 require?"`) returns that requirement with score 1.0, without keyword ranking. A section or chapter ID (`"V6.2"`) returns the requirements under it, and a CWE ID (`"CWE-89"`) returns the requirements OWASP mapped to that weakness, both in ID order. Inside a sentence, a section or chapter ID needs its prefix (`"what is in ASVS-5.0.0:V6.2?"`), so that "TLS v1.2" stays a search for TLS, and an ID without its prefix needs the capital V the standard prints, so that "jQuery v3.2.1" stays a search too.
- **`detail` parameter** on `scan_code_for_security_issues`, `audit_http_security_headers` and `audit_directory`. `detail=true` returns the full report, as these tools always did before this version.
- **An ID rule in every tool description.** It tells the assistant to cite the `id` it was given and never to shorten, reformat or guess one.
- **A rule against converting units.** The server instructions tell the assistant to repeat a number, length or period exactly as a requirement states it.
- **CWE and NIST SP 800-63B sections** on requirement records, from OWASP's own mapping files. The files are bundled unmodified and checked by checksum (#14).
- **HIPAA Security Rule mapping**: a community mapping of safeguards in 45 CFR 164.308 and 164.312 to ASVS requirement IDs. Requirement records, detailed scanner findings and directory reports carry the citations (#14).
- New tools (#14):
  - `get_hipaa_mapping`: from an ASVS requirement to its HIPAA safeguards, or from a citation to its requirements.
  - `get_compliance_gap_analysis`: what is still missing for PCI DSS or HIPAA at an ASVS level.
  - `recommend_asvs_controls`: what to work on first, ranked by level, frameworks and a description of the application.
  - `list_asvs_chapters`: the chapter overview as a tool.
- **Rate limit** on tool calls: 100 a minute by default. Set `ASVS_MCP_RATE_LIMIT` to change it, `0` for no limit. List parameters are capped, and each audit log line has a `request_id` (#14).
- `benchmark_mcp.py`: measures the latency and size of search and scan results and checks that every returned ID is canonical. It exits 1 when search misses a target.
- `SECURITY.md`: report vulnerabilities through GitHub private vulnerability reporting (#12).
- This changelog.

### Changed

- **`search_asvs_requirements` returns short matches**: `{"matches":[{"id","title","score"}],"total":n}`. `title` is the start of the requirement, 80 characters at most, and `score` is relative to the best match, from 0.45 to 1.0.
  - It returns 3 matches by default and 50 at most. It used to return 10 by default.
  - `total` says how many requirements matched. When it is larger than the number returned, call again with a higher `limit` to get every requirement on a topic: "password requirements" matches 25 requirements, among them all 12 of section V6.2.
  - Matches that score under 0.45 of the best one are left out, so a query can return fewer matches than `limit`, or none.
  - The level, section, CWE and PCI DSS IDs are no longer in search results. `get_asvs_requirement` returns them, with the full text.
  - An empty query returns no matches. It used to list the filtered requirements in ID order; `get_asvs_requirement` on a chapter or section and `generate_asvs_checklist` list requirements.
  - Repeated searches are answered from an in-memory cache.
- **`scan_code_for_security_issues` and `audit_http_security_headers` return lean findings by default**: `{"findings":[{"line","id","pci","cwe"}]}`, most severe first. `line` and `pci` are present when the finding has them. Findings on the same line for the same requirement and CWE count once.
- **`audit_directory` returns a lean report by default**: `{"files": <count>, "findings":[{"id","pci","cwe","count","at":[{"file","line"}]}]}`, one entry per requirement and CWE with up to 10 places, and `"truncated": true` when the file limit was reached.
- Search and scan results are compact JSON text, without the line breaks and indentation they had before.
- In `get_pci_dss_mapping`, `get_hipaa_mapping`, `get_compliance_gap_analysis`, `recommend_asvs_controls` and the checklist, the fields are the same and the IDs in them are canonical. This includes IDs used as keys, such as in `mapped_pci_dss_controls` and `by_asvs_requirement`.
- Tool errors keep a leading quote in their message (#14).
- README: cut down to the essentials with links to the wiki (#9), and a Glama badge (#10). CONTRIBUTING: a full release checklist (#13).
- **`generate_asvs_checklist` sends its checklist once, as text.** It used to send a second copy as structured content (`{"result": "..."}`), which doubled the size of the result.

### Upgrading

Results from 0.1.x do not match 0.2.0. If you only talk to the server through an AI assistant, there is nothing to do. If your code or prompts read tool results, change them as follows.

- **IDs:** compare against the canonical form, or strip the prefix. `"ASVS-5.0.0:V6.2.1".split(":")[1]` gives `V6.2.1`. CWE IDs, NIST sections and HIPAA citations are unchanged.
- **Search:** read `matches` instead of `results`. The `query`, `asvs_version` and `count` fields are gone. Call `get_asvs_requirement` with an `id` for the level, text and mappings.
- **Scans:** pass `detail=true` to get the 0.1.x report (`summary`, `severity`, `asvs_level`, `issue_description`, `remediation_step`, `evidence`, `hipaa_refs`, and `gap_analysis` for a directory). Without it, read `id` instead of `asvs_requirement_id` and `pci` instead of `pci_dss_ids`.
- **Result text:** search and the three scan tools still return JSON as text, now on one line without spaces. A JSON parser reads it as before.
- **PCI DSS compliance assistant:** if you use both servers, update both. From this version on they exchange canonical IDs.

## [0.1.1] - 2026-12-02

Documentation release. The server and the Docker image behave as in 0.1.0.

### Added

- **Quick tour GIF** at the top of the README. `scripts/make_demo_gif.py` renders it from real tool calls (#1).

### Changed

- The README no longer has a roadmap section (#1).
- The quick tour GIF and links such as `LICENSE`, `NOTICE`, `CONTRIBUTING.md` and `examples/` use absolute GitHub URLs, so they work on the PyPI project page (#3, #5).
- For contributors: `pillow` joins the `dev` extra for the GIF script.

## [0.1.0] - 2026-12-01

First release: an independent, community-maintained MCP server for OWASP ASVS 5.0.0.

### Added

- **The standard, bundled.** All 345 ASVS 5.0.0 requirements from OWASP's official file (CC BY-SA 4.0, verified by checksum): `get_asvs_requirement`, `search_asvs_requirements` (plain-language search with level and chapter filters) and `generate_asvs_checklist` (levels 1-3).
- **Security checks.** `scan_code_for_security_issues` (Python, JavaScript/TypeScript, Java, PHP, Go, Ruby, C#), `audit_http_security_headers` (raw response headers or an nginx config) and `audit_directory` (a whole project, read-only). Every finding names its ASVS requirement, level and CWE.
- **PCI DSS link.** A community mapping of PCI DSS v4.0.1 requirement IDs to ASVS, IDs only, with notes where the standards conflict: `get_pci_dss_mapping`, PCI DSS IDs on findings and checklists, and `unified_compliance_review_prompt` for a combined review with the [PCI DSS compliance assistant](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant).
- **Safe by design.** Read-only and offline. Secrets and card numbers are masked in every result, and scanned content is marked as untrusted data.

[Unreleased]: https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/compare/v0.2.0...develop
[0.2.0]: https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/releases/tag/v0.2.0
[0.1.1]: https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/releases/tag/v0.1.1
[0.1.0]: https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/releases/tag/v0.1.0
