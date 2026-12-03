# mcp-server-asvs-security-assistant

<!-- mcp-name: io.github.itssaeedyari/mcp-server-asvs-security-assistant -->

[![CI](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/actions/workflows/ci.yml/badge.svg)](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/itssaeedyari/mcp-server-asvs-security-assistant)](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/releases)
[![License](https://img.shields.io/github/license/itssaeedyari/mcp-server-asvs-security-assistant)](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/blob/main/LICENSE)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Status](https://img.shields.io/badge/status-experimental-yellow)
[![Glama MCP server](https://glama.ai/mcp/servers/itssaeedyari/mcp-server-asvs-security-assistant/badges/score.svg)](https://glama.ai/mcp/servers/itssaeedyari/mcp-server-asvs-security-assistant)

An **independent, community-maintained open-source [MCP](https://modelcontextprotocol.io) server** that brings the **OWASP Application Security Verification Standard (ASVS) 5.0.0** into your AI assistant. Ask it which security requirements apply to what you are building, search all 345 requirements in plain language, get a checklist for the ASVS level your application needs, see what to do first and what is still missing for PCI DSS or HIPAA, and check code, HTTP headers, nginx configuration and whole projects against the standard. The standard ships with the server, so it works offline as soon as it is installed.

![Quick tour: connect with uvx, ask about the standard, scan code and headers, then audit a whole project with PCI DSS](https://raw.githubusercontent.com/itssaeedyari/mcp-server-asvs-security-assistant/main/docs/demo.gif)

> **⚠️ Disclaimer & Legal Notice**
>
> * **Experimental Release:** This tool is released as an **experimental, community-maintained open-source project**. It is provided *"as-is"* without warranties of any kind and is under active development.
> * **ASVS Content:** The bundled OWASP ASVS 5.0.0 file and OWASP's CWE and NIST mapping files are © OWASP Foundation and licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). They are distributed unmodified; see [NOTICE](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/blob/main/NOTICE).
> * **No Official Affiliation:** This project is an independent developer utility and is **not** affiliated with, endorsed, sponsored, or certified by the OWASP Foundation or PCI Security Standards Council. OWASP is a registered trademark of the OWASP Foundation, Inc. *PCI DSS* and *PCI Security Standards Council* are registered trademarks of PCI Security Standards Council, LLC.
> * **PCI DSS Mapping:** The PCI DSS v4.0.1 mapping is a community mapping of requirement IDs. It contains no PCI SSC text and does not mean that meeting an ASVS requirement satisfies a PCI DSS requirement.
> * **HIPAA Mapping:** The HIPAA mapping is a community mapping of Security Rule citations (45 CFR Part 164, Subpart C) to ASVS requirement IDs. It is not endorsed by the U.S. Department of Health and Human Services, it is not legal advice, and it does not mean that meeting an ASVS requirement satisfies a HIPAA safeguard.
> * **Not a Verification:** Results support application security work. They are not an ASVS verification or certification, and they do not replace a security review by qualified people.

## What it does

- **Look up the standard:** fetch any requirement, section or chapter by ID (`V6.2.1`, `V6.2`, `V6`).
- **Search in plain language:** "how should we store passwords?", "JWT validation", "SSRF". Acronyms such as XSS, SQLi, CSP, MFA and OTP are understood, and results can be filtered by level and chapter. A requirement ID or CWE ID in the question is looked up exactly instead of searched for.
- **Exact IDs, small results:** every ID comes back in one canonical form (`ASVS-5.0.0:V6.2.1`, `PCI-DSS-4.0.1:8.3.6`), so an assistant can cite it without guessing. Search and the scans return a few short lines by default and the full detail when asked.
- **Build level checklists:** every requirement that applies at level 1, 2 or 3, grouped by chapter and section, ready to work through.
- **See what to do first:** `recommend_asvs_controls` ranks the requirements you still need: lower level first, then the ones that also help with PCI DSS or HIPAA, then the ones that match a short description of your application.
- **Find compliance gaps:** tell `get_compliance_gap_analysis` which requirements are in place and it lists what is still missing for PCI DSS or HIPAA, control by control.
- **Check your code:** flag injection (SQL, OS command, template, `eval`), DOM XSS sinks, path traversal, unsafe deserialization, XXE, disabled TLS certificate checks, JWT signature bypasses, insecure randomness, weak cryptography and password hashing, hardcoded secrets, cookie flags, permissive CORS, debug mode and secrets written to logs, in Python, JavaScript/TypeScript, Java, PHP, Go, Ruby and C#.
- **Check your headers and web server:** HSTS, Content-Security-Policy, clickjacking protection, `nosniff`, Referrer-Policy, CORS, cookie attributes and prefixes and version disclosure in raw HTTP response headers, plus TLS protocols and ciphers, HTTPS redirects, `server_tokens` and `autoindex` in nginx configuration.
- **Audit a whole project:** `audit_directory` walks a local folder read-only and returns the requirements it fails with the files and lines, or with `detail=true` one gap analysis grouped by severity and ASVS requirement, with totals per chapter and level.
- **Connect application security to PCI DSS:** map ASVS requirements to PCI DSS v4.0.1 requirement IDs and back, with notes where the two standards conflict. With the [PCI DSS compliance assistant](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant) connected too, the two servers work as one; see [Working with the PCI DSS compliance assistant](#working-with-the-pci-dss-compliance-assistant).
- **Connect application security to HIPAA:** map ASVS requirements to HIPAA Security Rule safeguards and back. Privacy Rule and breach notification duties are covered by the [privacy compliance assistant](https://github.com/itssaeedyari/mcp-server-privacy-compliance-assistant), not here.

Every finding names its ASVS requirement, a CWE and, where the mapping has them, the PCI DSS requirements it relates to. With `detail=true` it also has a severity, the level the requirement belongs to, the HIPAA safeguards, a description and a fix.

### Mappings

Every requirement record shows what it maps to. Mapped means "helps with", never "satisfies".

| Mapping | Source | Covers |
|---|---|---|
| CWE | Official: OWASP's own [mapping files](https://github.com/OWASP/ASVS/tree/v5.0.0_release/5.0/mappings), bundled unmodified and checked by checksum | 204 of the 345 requirements |
| NIST SP 800-63B (revision 3) | Official: the same OWASP mapping files | 32 authentication and session requirements |
| PCI DSS v4.0.1 | Community mapping by this project, requirement IDs only | 61 PCI DSS requirements |
| HIPAA Security Rule | Community mapping by this project. Every citation was checked against 45 CFR 164.308 and 164.312, every link against the ASVS 5.0.0 text, and tests check that every ID exists. No auditor or lawyer has reviewed it | 20 safeguards, 68 requirements |

OWASP wrote its CWE and NIST mappings for the 5.0 pre-release and took them out of the standard before 5.0.0. This server carries them over to 5.0.0 IDs with OWASP's own ID mapping file, so requirements that are new in 5.0.0 have no CWE or NIST section. The HIPAA mapping covers the technical safeguards and the administrative safeguards an application can enforce; physical and organizational safeguards have no ASVS counterpart and are not mapped.

### ASVS levels

| Level | Meant for |
|---|---|
| 1 | The minimum for every application (70 requirements) |
| 2 | Most applications that handle sensitive data, such as personal or payment data (253, including level 1) |
| 3 | The most critical applications: high-value transactions, health data, critical infrastructure (all 345) |

## Quickstart

You need [uv](https://docs.astral.sh/uv/) (it installs Python 3.11+ for you if needed). There is nothing to download or build: the standard is part of the package. Add the server to your client and it starts with `uvx mcp-server-asvs-security-assistant`.

### Connect a client

Ready-made configs are in [`examples/`](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/tree/main/examples).

| Client | Example | Where it goes |
|---|---|---|
| Claude Desktop | [`claude_desktop_config.json`](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/blob/main/examples/claude_desktop_config.json) | Settings > Developer > Edit Config |
| Cursor | [`cursor_mcp.json`](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/blob/main/examples/cursor_mcp.json) | `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` |
| VS Code | [`vscode_mcp.json`](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/blob/main/examples/vscode_mcp.json) | `.vscode/mcp.json` (project), or **MCP: Open User Configuration** for every project |
| Claude Code | `claude mcp add asvs -- uvx mcp-server-asvs-security-assistant` | Run it in a terminal |
| Any client, via Docker | [`docker_mcp.json`](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/blob/main/examples/docker_mcp.json) | Your client's MCP config; see [Docker](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/Installation#docker) |

```json
{
  "mcpServers": {
    "asvs": {
      "command": "uvx",
      "args": ["mcp-server-asvs-security-assistant"]
    }
  }
}
```

VS Code uses `"servers"` instead of `"mcpServers"` and adds `"type": "stdio"` to the entry. Desktop apps may not see your shell's `PATH`: if the server does not start, replace `"uvx"` with the full path from `which uvx` (`where uvx` on Windows).

Then ask, for example: *"Which ASVS level 2 requirements cover session management?"*, *"Review this login handler for security issues"* or *"Audit /path/to/my/project against ASVS level 2."*

pip, Docker, installing from source and configuration are covered in [Installation](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/Installation). If something does not work, see [Troubleshooting and FAQ](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/Troubleshooting-and-FAQ).

## Tools

Every ID in a result is canonical: it names its standard and version, as in `ASVS-5.0.0:V6.2.1` and `PCI-DSS-4.0.1:8.3.6`. Cite it exactly as returned. As input, the short form (`V6.2.1`, `8.3.6`) works too. ASVS 5.0.0 numbering differs from ASVS 4.0.x, so an ID that names another version (`ASVS-4.0.3:V2.1.1`) is refused, not answered from 5.0.0.

| Tool | Returns |
|---|---|
| `get_asvs_requirement` | Full record for a requirement (`"V6.2.1"`) with its CWE, NIST SP 800-63B sections, PCI DSS IDs and HIPAA safeguards, or a summary list of the requirements under a section (`"V6.2"`) or chapter (`"V6"`) with counts per level |
| `search_asvs_requirements` | The best matches for a plain-language query, 3 by default and 50 at most, each with its `id`, a short `title` and a `score`, with optional filters by level and chapter. A requirement ID (`"V6.2.1"`) or CWE ID (`"CWE-89"`) in the query is answered exactly |
| `list_asvs_chapters` | The 17 chapters with their sections and requirement counts per level |
| `recommend_asvs_controls` | The requirements to work on first between your current and target level, ranked by level, the frameworks you name and your application's description, with the reasons for each rank |
| `generate_asvs_checklist` | Markdown checklist for a level, grouped by chapter and section, with PCI DSS IDs next to the requirements that help meet them |
| `get_pci_dss_mapping` | The PCI DSS v4.0.1 requirement IDs an ASVS requirement helps meet, or the ASVS requirements behind a PCI DSS requirement, with notes where the standards conflict |
| `get_hipaa_mapping` | The HIPAA Security Rule safeguards an ASVS requirement helps implement, or the ASVS requirements behind a citation (`"164.312(b)"`, `"164.312"`), each marked standard, required or addressable |
| `get_compliance_gap_analysis` | For PCI DSS or HIPAA at an ASVS level: the controls that still have missing requirements, the missing requirements, and the share of mapped requirements in place |
| `scan_code_for_security_issues` | Findings in a code snippet or file: the line, ASVS requirement, PCI DSS IDs and CWE of each, or the full findings with `detail=true` |
| `audit_http_security_headers` | The same for raw HTTP response headers or an nginx config. `detail=true` also lists the headers it found |
| `audit_directory` | The requirements a project folder fails, each with its PCI DSS IDs, CWE, count, file paths and lines. With `detail=true`: the gap analysis grouped by severity and requirement, with totals per chapter, level, PCI DSS requirement and HIPAA safeguard |

Search and the three scan tools return compact JSON that holds IDs, not text, so a result costs few tokens. A scan returns lean findings by default:

```json
{"findings":[{"line":7,"id":"ASVS-5.0.0:V12.3.2","pci":["PCI-DSS-4.0.1:4.2.1"],"cwe":"CWE-295"}]}
```

With `detail=true`, every finding has a `severity`, an `asvs_requirement_id`, the `asvs_level` of that requirement, a `cwe`, an `issue_description` and a `remediation_step`, plus `pci_dss_ids` and `hipaa_refs` when the mappings have them, and a line or location and evidence where available. Secret values are masked in both forms:

```json
{
  "severity": "high",
  "asvs_requirement_id": "ASVS-5.0.0:V12.3.2",
  "asvs_level": 2,
  "cwe": "CWE-295",
  "pci_dss_ids": ["PCI-DSS-4.0.1:4.2.1"],
  "hipaa_refs": ["164.312(e)(2)(i)"],
  "issue_description": "TLS certificate or hostname verification is disabled.",
  "remediation_step": "Keep certificate and hostname verification on. For internal or self-signed certificates, trust that specific CA ...",
  "line": 7,
  "evidence": "<scanned_artifact>r = requests.get(url, verify=False)</scanned_artifact>"
}
```

The scanners are line-based heuristics: fast, offline and language-agnostic, but blind to data flow. Treat findings as leads for review, not proof. Every rule, with its ASVS requirement and CWE, is listed in [Scanner Rules](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/Scanner-Rules). Parameters, example output, the resources and the prompts are in the [Tools Reference](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/Tools-Reference).

<a id="working-with-the-pci-dss-compliance-assistant"></a>

## Working with the PCI DSS compliance assistant

This server stands on its own. If your application handles payment card data, also connect the [PCI DSS compliance assistant](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant), which looks up PCI DSS v4.0.1 from a dataset you build from your own copy of the standard and scans for card data, PCI configuration issues and payment page scripts. MCP servers do not call each other: the assistant in your client uses both, and each server tells it how to use the other.

Use [`examples/both_servers.json`](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/blob/main/examples/both_servers.json) to connect both; the PCI DSS assistant needs its dataset built once (see its [Quickstart](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant#quickstart)). Then ask, for example: *"Run a combined PCI DSS and ASVS level 2 review of /path/to/shop"*, or pick `unified_compliance_review_prompt` from your client's prompt list. Both servers return the same canonical IDs (`ASVS-5.0.0:V12.3.2`, `PCI-DSS-4.0.1:4.2.1`), so their findings can be matched on them. The shared IDs, the mapping and where the two standards disagree are covered in [Working with PCI DSS](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/Working-with-PCI-DSS).

## Security model

The server is read-only and offline: it makes no file writes, network calls or subprocess calls, and tests enforce this. Tests also check that the bundled ASVS file and OWASP's mapping files are byte for byte the official ones. Inputs are size-capped, tool calls are limited to 100 a minute (set `ASVS_MCP_RATE_LIMIT` to change it, `0` for no limit), card numbers and secrets are masked in every result, and anything quoted from scanned input is wrapped in `<scanned_artifact>` tags so the model treats it as data. `audit_directory` stays inside the folder you give it: it refuses system folders and your home folder itself, and never follows symlinks. Details are in [How It Works](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/How-It-Works#security-model).

## Documentation

The [wiki](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki) has the full documentation:

- [Installation](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/Installation): uvx, pip, Docker, from source, updating
- [Connecting Clients](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/Connecting-Clients): every client, tips, testing with the MCP Inspector
- [Tools Reference](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/Tools-Reference) and [Scanner Rules](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/Scanner-Rules)
- [How It Works](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/How-It-Works): architecture, the bundled standard, search, the scanners, security model, configuration
- [Working with PCI DSS](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/Working-with-PCI-DSS)
- [Troubleshooting and FAQ](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/Troubleshooting-and-FAQ)

## Changelog

What changed in each version, and what to do when you update, is in [CHANGELOG.md](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/blob/main/CHANGELOG.md).

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/blob/main/CONTRIBUTING.md) first: it covers the workflow (open an issue, agree on the approach, then send a pull request into `develop`), setup, the checks to run, how to add a scanner rule, and the content rules: the ASVS file stays unmodified, and no real secrets, credentials or personal data may enter the repository.

## License

The code in this repository is released under the [Apache License 2.0](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/blob/main/LICENSE); see also [NOTICE](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/blob/main/NOTICE). The bundled OWASP files (the ASVS file and the three OWASP mapping files in `src/asvs_mcp/data/`) are not covered by that license: they remain © OWASP Foundation under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
