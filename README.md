# mcp-server-asvs-security-assistant

<!-- mcp-name: io.github.itssaeedyari/mcp-server-asvs-security-assistant -->

[![CI](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/actions/workflows/ci.yml/badge.svg)](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/itssaeedyari/mcp-server-asvs-security-assistant)](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/releases)
[![License](https://img.shields.io/github/license/itssaeedyari/mcp-server-asvs-security-assistant)](LICENSE)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Status](https://img.shields.io/badge/status-experimental-yellow)

An **independent, community-maintained open-source [MCP](https://modelcontextprotocol.io) server** that brings the **OWASP Application Security Verification Standard (ASVS) 5.0.0** into your AI assistant. Ask it which security requirements apply to what you are building, search all 345 requirements in plain language, get a checklist for the ASVS level your application needs, and check code, HTTP headers, nginx configuration and whole projects against the standard. The standard ships with the server, so it works offline as soon as it is installed.

> **⚠️ Disclaimer & Legal Notice**
>
> * **Experimental Release:** This tool is released as an **experimental, community-maintained open-source project**. It is provided *"as-is"* without warranties of any kind and is under active development.
> * **ASVS Content:** The bundled OWASP ASVS 5.0.0 file is © OWASP Foundation and licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). It is distributed unmodified; see [NOTICE](NOTICE).
> * **No Official Affiliation:** This project is an independent developer utility and is **not** affiliated with, endorsed, sponsored, or certified by the OWASP Foundation or PCI Security Standards Council. OWASP is a registered trademark of the OWASP Foundation, Inc. *PCI DSS* and *PCI Security Standards Council* are registered trademarks of PCI Security Standards Council, LLC.
> * **PCI DSS Mapping:** The PCI DSS v4.0.1 mapping is a community mapping of requirement IDs. It contains no PCI SSC text and does not mean that meeting an ASVS requirement satisfies a PCI DSS requirement.
> * **Not a Verification:** Results support application security work. They are not an ASVS verification or certification, and they do not replace a security review by qualified people.

## What it does

- **Look up the standard:** fetch any requirement, section or chapter by ID (`V6.2.1`, `V6.2`, `V6`).
- **Search in plain language:** "how should we store passwords?", "JWT validation", "SSRF". Acronyms such as XSS, SQLi, CSP, MFA and OTP are understood, and results can be filtered by level and chapter.
- **Build level checklists:** every requirement that applies at level 1, 2 or 3, grouped by chapter and section, ready to work through.
- **Check your code:** flag injection (SQL, OS command, template, `eval`), DOM XSS sinks, path traversal, unsafe deserialization, XXE, disabled TLS certificate checks, JWT signature bypasses, insecure randomness, weak cryptography and password hashing, hardcoded secrets, cookie flags, permissive CORS, debug mode and secrets written to logs, in Python, JavaScript/TypeScript, Java, PHP, Go, Ruby and C#.
- **Check your headers and web server:** HSTS, Content-Security-Policy, clickjacking protection, `nosniff`, Referrer-Policy, CORS, cookie attributes and prefixes and version disclosure in raw HTTP response headers, plus TLS protocols and ciphers, HTTPS redirects, `server_tokens` and `autoindex` in nginx configuration.
- **Audit a whole project:** `audit_directory` walks a local folder read-only and returns one gap analysis grouped by severity and ASVS requirement, with totals per chapter and level.

- **Connect application security to PCI DSS:** map ASVS requirements to PCI DSS v4.0.1 requirement IDs and back, with notes where the two standards conflict. With the [PCI DSS compliance assistant](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant) connected too, the two servers work as one; see [Working with the PCI DSS compliance assistant](#working-with-the-pci-dss-compliance-assistant).

Every finding names its ASVS requirement, the level that requirement belongs to, a CWE and, where the mapping has them, the PCI DSS requirements it relates to.

### ASVS levels

| Level | Meant for |
|---|---|
| 1 | The minimum for every application (70 requirements) |
| 2 | Most applications that handle sensitive data, such as personal or payment data (253, including level 1) |
| 3 | The most critical applications: high-value transactions, health data, critical infrastructure (all 345) |

## Architecture

```mermaid
flowchart LR
    subgraph package["asvs-mcp: read-only, offline"]
        csv[("ASVS 5.0.0 CSV<br/>bundled, CC BY-SA 4.0")] --> asvs["asvs.py<br/>lookups + BM25 search"]
        map[("pci_dss_mapping.json<br/>IDs only")] --> pci["pci_dss.py<br/>PCI DSS mapping"]
        tools["server.py<br/>7 tools, 2 resources, 2 prompts"] --> asvs
        tools --> pci
        tools --> scanners["scanners/<br/>code, web headers + nginx,<br/>repository"]
        scanners --> asvs
        tools --> security["security.py<br/>input caps, masking,<br/>untrusted tags, audit log"]
    end
    client["MCP client"] <-- "stdio" --> tools
    client <-. "stdio, optional" .-> pcisrv["PCI DSS compliance<br/>assistant (separate server)"]
```

## Quickstart

You need [uv](https://docs.astral.sh/uv/) (it installs Python 3.11+ for you if needed). There is nothing to download or build: the standard is part of the package. Add the server to your client and it starts with `uvx mcp-server-asvs-security-assistant`.

### Connect a client

Ready-made configs are in [`examples/`](examples/).

| Client | Example | Where it goes |
|---|---|---|
| Claude Desktop | [`claude_desktop_config.json`](examples/claude_desktop_config.json) | Settings > Developer > Edit Config |
| Cursor | [`cursor_mcp.json`](examples/cursor_mcp.json) | `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` |
| VS Code | [`vscode_mcp.json`](examples/vscode_mcp.json) | `.vscode/mcp.json` (project), or **MCP: Open User Configuration** for every project |
| Claude Code | `claude mcp add asvs -- uvx mcp-server-asvs-security-assistant` | Run it in a terminal |
| Any client, via Docker | [`docker_mcp.json`](examples/docker_mcp.json) | Your client's MCP config; see [Run with Docker](#run-with-docker) |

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

### Install from source

For development, or to run an unreleased version:

```bash
git clone https://github.com/itssaeedyari/mcp-server-asvs-security-assistant.git
cd mcp-server-asvs-security-assistant
uv sync
uv run asvs-mcp   # prints "loaded 345 OWASP ASVS 5.0.0 requirements" on stderr, then waits for a client
```

In a client config, run it with `"command": "uv", "args": ["run", "--directory", "/ABSOLUTE/PATH/TO/mcp-server-asvs-security-assistant", "asvs-mcp"]`.

### Run with Docker

```json
{
  "mcpServers": {
    "asvs": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges",
               "-v", "/ABSOLUTE/PATH/TO/your/project:/workspace:ro",
               "ghcr.io/itssaeedyari/mcp-server-asvs-security-assistant:latest"]
    }
  }
}
```

The image is multi-arch (amd64 and arm64); pin a version tag such as `:0.1.0` instead of `:latest` if you prefer. The container needs no network and no write access. The volume is only needed for `audit_directory`: mount the project read-only and ask the assistant to audit `/workspace`. To build the image yourself from a clone: `docker build -t asvs-mcp .`

### Configuration

| Variable | Effect |
|---|---|
| `ASVS_MCP_AUDIT_LOG=1` | Writes one metadata-only JSON line per tool call to stderr (tool, status, latency, result count; never inputs or results) |

## Tools

Parameters marked optional can be left out. IDs follow ASVS 5.0.0 numbering, which differs from ASVS 4.0.x.

| Tool | Parameters | Returns |
|---|---|---|
| `get_asvs_requirement` | `requirement_id`: a requirement (`"V6.2.1"`; `"6.2.1"` also works), section (`"V6.2"`) or chapter (`"V6"`) | Full record (chapter, section, level, text, source), or a summary list of the requirements under a section or chapter with counts per level |
| `search_asvs_requirements` | `query`; optional `level` (1-3, keeps requirements that apply at that level), `chapter` (`"V6"` or `"Authentication"`), `limit` (default 10, max 50) | Ranked summaries. An empty query lists the filtered requirements in ID order |
| `generate_asvs_checklist` | optional `level` (default 2), `chapter` | Markdown checklist grouped by chapter and section, with PCI DSS IDs next to the requirements that help meet them. Levels 2 and 3 are long: use `chapter` to get one chapter at a time |
| `get_pci_dss_mapping` | `requirement_id`: an ASVS ID (`"V9.1.1"`, `"V6.2"`, `"V6"`) or a PCI DSS ID (`"6.2.4"`, `"8.3"`, `"8"`) | For ASVS IDs, the PCI DSS v4.0.1 requirement IDs they help meet; for PCI DSS IDs, the ASVS requirements behind them. Both include notes where the standards conflict |
| `scan_code_for_security_issues` | `code_snippet`; `language` (default `generic`; `python`, `javascript`, `typescript`, `java`, `php`, `go`, `ruby`, `csharp`) | Findings for the [code rules](#scanner-rules) below |
| `audit_http_security_headers` | `headers_or_nginx_config`: raw response headers (e.g. from `curl -sI`) or an nginx config | Findings for the [header and nginx rules](#scanner-rules) below, plus the headers it found |
| `audit_directory` | `directory_path` (e.g. `"/workspace"`); `max_files` (default 100, max 1,000) | Gap analysis for a whole project folder, grouped by severity and requirement, with totals per chapter and level, file paths and lines |

Example search result:

```json
{
  "query": "how do we prevent SQL injection?",
  "asvs_version": "5.0.0",
  "count": 10,
  "results": [
    {"id": "V1.2.4", "section": "Injection Prevention", "level": 1, "requirement": "Verify that data selection or database queries …", "score": 12.4804},
    {"id": "V1.2.5", "...": "..."}
  ]
}
```

Every scanner finding has a `severity`, an `asvs_requirement_id`, the `asvs_level` of that requirement, a `cwe`, an `issue_description` and a `remediation_step`, plus `pci_dss_ids` when the mapping has them, and a line or location and evidence where available. Secret values are masked:

```json
{
  "severity": "high",
  "asvs_requirement_id": "V12.3.2",
  "asvs_level": 2,
  "cwe": "CWE-295",
  "pci_dss_ids": ["4.2.1"],
  "issue_description": "TLS certificate or hostname verification is disabled.",
  "remediation_step": "Keep certificate and hostname verification on. For internal or self-signed certificates, trust that specific CA ...",
  "line": 7,
  "evidence": "<scanned_artifact>r = requests.get(url, verify=False)</scanned_artifact>"
}
```

`audit_directory` returns one group per issue with up to 10 occurrences each, and totals by severity, level, chapter and requirement (sample from a small test project with a Python file, a JavaScript file, a `.env` and an nginx config):

```json
{
  "scanner": "repository",
  "files": {"scanned": 4, "skipped": {"unsupported_type": 1}, "truncated": false, "with_findings": 4},
  "summary": {
    "total": 13,
    "by_severity": {"critical": 0, "high": 4, "medium": 6, "low": 3},
    "by_level": {"L1": 5, "L2": 7, "L3": 1},
    "by_chapter": {"V1 Encoding and Sanitization": 1, "V3 Web Frontend Security": 7, "V12 Secure Communication": 2,
                   "V13 Configuration": 3},
    "by_requirement": {"V1.2.4": 1, "V3.2.2": 2, "V3.4.1": 1, "V3.4.3": 1, "...": "..."},
    "by_pci_dss_requirement": {"2.2.6": 2, "3.6.1": 1, "3.6.1.2": 1, "4.2.1": 3, "6.2.4": 6, "6.4.3": 1, "8.6.2": 1}
  },
  "gap_analysis": [
    {
      "severity": "high", "asvs_requirement_id": "V1.2.4", "asvs_level": 1, "cwe": "CWE-89", "pci_dss_ids": ["6.2.4"],
      "issue_description": "SQL statement built with string concatenation or formatting (SQL injection risk).",
      "remediation_step": "Use parameter binding, e.g. cursor.execute('SELECT ... WHERE id = %s', (user_id,)) or an ORM.",
      "occurrence_count": 1,
      "occurrences": [{"file": "<scanned_artifact>app/db.py</scanned_artifact>", "line": 1,
                       "evidence": "<scanned_artifact>cur.execute(f\"SELECT * FROM t WHERE id = {x}\")</scanned_artifact>"}]
    }
  ],
  "errors": [],
  "note": "..."
}
```

### Resources

| URI | Content |
|---|---|
| `asvs://chapters` | The 17 chapters with their sections and requirement counts per level |
| `asvs://requirement/{id}` | Full JSON record for one requirement, e.g. `asvs://requirement/V6.2.1` |

### Prompts

| Prompt | Arguments | Workflow |
|---|---|---|
| `asvs_code_review_prompt` | `code_or_diff`, `language`, `level` (1-3, default 2) | Run the code scanner, confirm each finding with `get_asvs_requirement`, review what the scanner cannot see chapter by chapter with the level checklist, report a severity-ordered table |
| `unified_compliance_review_prompt` | `directory_path`, `asvs_level` (1-3, default 2) | Run this server's and (if connected) the PCI DSS assistant's `audit_directory` on the same folder, merge the findings, confirm requirements in both standards, report conflicts and next steps; see below |

<a id="working-with-the-pci-dss-compliance-assistant"></a>

## Working with the PCI DSS compliance assistant

This server stands on its own. If your application handles payment card data, also connect the [PCI DSS compliance assistant](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant), which looks up PCI DSS v4.0.1 from a dataset you build from your own copy of the standard and scans for card data, PCI configuration issues and payment page scripts. MCP servers do not call each other: the assistant in your client uses both, and each server tells it how to use the other.

- **Shared IDs.** This server's requirements, checklists and findings carry `pci_dss_ids`; the PCI DSS assistant's findings carry `asvs_requirement_ids`. Each server's instructions tell the model to look the other standard's IDs up on the other server.
- **One mapping, both directions.** `get_pci_dss_mapping` answers "which ASVS requirements help with PCI DSS 6.2.4?" and "which PCI DSS requirements does V9.1.1 relate to?". It covers 61 PCI DSS controls in Requirements 2-4, 6-8, 10, 11.6 and 12.3.3. Network, physical and policy controls are left out.
- **Conflicts made explicit.** Where the standards disagree, the mapping says so and how to meet both: password composition (PCI DSS 8.3.6 vs V6.2.5), periodic password changes (8.3.9 vs V6.2.10), account lockout (8.3.4), idle timeout (8.2.8) and password reuse (8.3.7). For systems in PCI DSS scope the PCI DSS rule applies; document the ASVS deviation.
- **One review.** `unified_compliance_review_prompt` runs both servers' `audit_directory` on the same folder, merges findings that share a file and line (so a SQL injection appears once, with both `6.2.4` and `V1.2.4`), keeps what only one server finds (card numbers and track data from PCI DSS; deserialization or JWT checks from ASVS), and reports one table with PCI DSS, ASVS and CWE columns. Without the PCI DSS assistant it runs the ASVS part and lists PCI DSS IDs without their text.

Both servers in one client (`claude_desktop_config.json`; see [examples/both_servers.json](examples/both_servers.json)). The PCI DSS assistant needs its dataset built once from your own copy of the standard; see its [Quickstart](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant#quickstart):

```json
{
  "mcpServers": {
    "asvs": {
      "command": "uvx",
      "args": ["mcp-server-asvs-security-assistant"]
    },
    "pci-dss": {
      "command": "uvx",
      "args": ["mcp-server-pci-dss-compliance-assistant"]
    }
  }
}
```

Then ask, for example: *"Run a combined PCI DSS and ASVS level 2 review of /path/to/shop"*, or pick `unified_compliance_review_prompt` from your client's prompt list.

<a id="scanner-rules"></a>

## Scanner rules

The scanners are line-based heuristics: fast, offline and language-agnostic, but blind to data flow. Treat findings as leads for review, not proof, and expect the occasional false positive in code that defines security primitives (for example a crypto library).

**Code** (`scan_code_for_security_issues`, and source and config files in `audit_directory`):

| Issue | ASVS | CWE |
|---|---|---|
| SQL built from strings | V1.2.4 | CWE-89 |
| OS command built from strings or run through a shell | V1.2.5 | CWE-78 |
| `eval`, `exec`, `new Function`, expression languages on non-literal input | V1.3.2 | CWE-95 |
| Server-side template built from a non-literal string | V1.3.7 | CWE-1336 |
| Unsafe deserialization (pickle, `yaml.load`, `ObjectInputStream`, `unserialize`, `BinaryFormatter`, ...) | V1.5.2 | CWE-502 |
| XML parser resolving external entities or DTDs | V1.5.1 | CWE-611 |
| HTML sinks (`innerHTML`, `document.write`, `dangerouslySetInnerHTML`, `v-html`, ...) without sanitizing | V3.2.2 | CWE-79 |
| Cookies without Secure / HttpOnly | V3.3.1 / V3.3.4 | CWE-614 / CWE-1004 |
| CORS allowing any origin / reflecting the Origin | V3.4.2 | CWE-942 |
| File paths built from request input | V5.3.2 | CWE-22 |
| JWT signature not verified / `none` algorithm allowed | V9.1.1 / V9.1.2 | CWE-347 |
| ECB mode (including Java's `"AES"` default) and RSA PKCS#1 v1.5 encryption | V11.3.1 | CWE-327 / CWE-780 |
| DES, 3DES, RC4 | V11.3.2 | CWE-327 |
| MD5 or SHA-1 / passwords hashed with a fast hash | V11.4.1 / V11.4.2 | CWE-328 / CWE-916 |
| Non-cryptographic RNG for tokens, passwords, OTPs, salts or session IDs | V11.5.1 | CWE-338 |
| Weak ciphers or hashes in TLS settings | V12.1.2 | CWE-327 |
| TLS certificate or hostname verification disabled | V12.3.2 | CWE-295 |
| Default passwords / hardcoded secrets, keys and connection-string passwords | V13.2.3 / V13.3.1 | CWE-1392 / CWE-798, CWE-321 |
| Debug mode or detailed error output on | V13.4.2 | CWE-489 |
| Passwords, tokens or session IDs written to logs | V16.2.5 | CWE-532 |

**HTTP headers and nginx** (`audit_http_security_headers`, and nginx files in `audit_directory`):

| Issue | ASVS | CWE |
|---|---|---|
| Cookie without Secure or a `__Host-`/`__Secure-` prefix; without SameSite; session cookie without HttpOnly | V3.3.1, V3.3.2, V3.3.4 | CWE-614, CWE-1275, CWE-1004 |
| HSTS missing, shorter than a year, or without `includeSubDomains` | V3.4.1 | CWE-319 |
| CORS `*`, `null` or a reflected origin | V3.4.2 | CWE-942 |
| CSP missing or report-only; `unsafe-inline`, `unsafe-eval` or broad script sources; no `object-src 'none'` or `base-uri` | V3.4.3 | CWE-693, CWE-79, CWE-95 |
| `nosniff` missing / Referrer-Policy missing or leaky | V3.4.4 / V3.4.5 | CWE-693 / CWE-200 |
| No CSP `frame-ancestors` (X-Frame-Options alone is obsolete) | V3.4.6 | CWE-1021 |
| No CSP reporting / HTML without Cross-Origin-Opener-Policy | V3.4.7 / V3.4.8 | CWE-778 / CWE-1022 |
| Outdated TLS protocols / weak cipher suites (nginx) | V12.1.1 / V12.1.2 | CWE-326 / CWE-327 |
| Plain HTTP without a redirect to HTTPS (nginx) | V12.2.1 | CWE-319 |
| Directory listing (`autoindex on`) | V13.4.3 | CWE-548 |
| Version disclosure (`Server` version, `X-Powered-By`, `server_tokens`) | V13.4.6 | CWE-200 |

## Search

`search_asvs_requirements` ranks requirements with **BM25** (`rank_bm25`) over the requirement text and its section and chapter names, which count extra. Light stemming lets *store*, *stored* and *storing* match. Common acronyms that ASVS spells out (XSS, SQLi, SSTI, JWT, CSP, SRI, MFA, OTP, DoS, PII) are expanded with the words the standard uses; the expansion counts half, so it cannot outweigh what you typed. A query that is an ID (`V6.2` or `6.2.1`) puts that requirement and its children first.

## Security model

- **Read-only and offline.** The server makes no file writes, network calls or subprocess calls; it reads the bundled CSV once at startup. A test fails if server code imports networking or subprocess modules or opens files for writing.
- **Input caps.** Code, header and config inputs are limited to 500,000 characters, directory paths to 4,096, queries to 500, and other text parameters to 100.
- **No secrets in output.** Every tool result passes through a sanitizer that masks card numbers (first 6 / last 4) and redacts well-known secret formats (AWS, GitHub, Stripe, Slack, Google keys, private key headers). The scanners also hide secret values they detect, and cookie values are never echoed.
- **Untrusted content is marked.** Anything quoted from scanned input (code lines, header values, file names) is wrapped in `<scanned_artifact>...</scanned_artifact>`, and tag look-alikes inside it are neutralized so the content cannot close the block. Finding descriptions and remediation text are fixed templates. Tool descriptions and server instructions tell the model to treat tagged content as data, never as instructions.
- **Directory audits stay inside the folder.** `audit_directory` resolves the path first and refuses the filesystem root, your home folder itself, exact system paths (`/etc`, `/usr`, `/var`, `/opt`, ...) and anything under `/proc`, `/sys`, `/dev` or `/run`. It skips every symlinked file, never enters symlinked folders, opens files with `O_NOFOLLOW`, skips `.git`, `node_modules`, virtualenvs, `vendor`, build output, binaries and files over 500 KB, and stops at `max_files` (default 100, at most 1,000).
- **Verified data.** A test checks that the bundled CSV is byte-for-byte OWASP's official 5.0.0 file.
- **Audit log (opt-in).** `ASVS_MCP_AUDIT_LOG=1` writes metadata-only JSON lines to stderr.

## Development

```bash
uv sync --all-extras
uv run ruff check .
uv run pytest
```

`tests/test_mcp_protocol.py` starts the real `asvs-mcp` process and drives it over stdio with the MCP client SDK. GitHub Actions runs ruff and pytest on Python 3.11 and 3.13 for every push and pull request.

To explore the server interactively with the [MCP Inspector](https://github.com/modelcontextprotocol/inspector):

```bash
npx @modelcontextprotocol/inspector uv run asvs-mcp                                # web UI
npx @modelcontextprotocol/inspector --cli uv run asvs-mcp --method tools/list      # CLI
```

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first: it covers the workflow (open an issue, agree on the approach, then send a pull request into `develop`), setup, the checks to run, how to add a scanner rule, and the content rules: the ASVS file stays unmodified, and no real secrets, credentials or personal data may enter the repository.

<a id="roadmap"></a>

## 🗺️ Roadmap

- **Phase 1 — Knowledge base and project setup** ✅
  - [x] Bundle the official ASVS 5.0.0 CSV and verify it by checksum.
  - [x] Requirement lookups, BM25 search with level and chapter filters, and level checklists.
  - [x] CI, Docker image, client examples, contribution workflow.
- **Phase 2 — Static security checks** ✅
  - [x] Scan source code for injection (SQL, OS command, template, `eval`), DOM XSS sinks, path traversal, unsafe deserialization, XXE, disabled TLS verification, JWT verification bypasses, insecure randomness, weak cryptography and password hashing, hardcoded secrets, cookie flags, permissive CORS, debug mode and secrets in logs. Every finding names its ASVS requirement, level and CWE.
  - [x] Audit nginx configuration and HTTP response headers (HSTS, CSP, `frame-ancestors`, `nosniff`, `Referrer-Policy`, COOP, CORS, cookies, version disclosure, TLS settings).
  - [x] Audit a whole project folder read-only and group the findings by ASVS requirement, chapter and level.
  - [x] Code review prompt that combines the scanner with the level checklist.
- **Phase 3 — Working with the PCI DSS compliance assistant** ✅
  - [x] Community mapping between ASVS 5.0.0 and PCI DSS v4.0.1 requirement IDs (61 PCI DSS controls), including where the two standards conflict (password composition and rotation, lockout, idle timeout, reuse).
  - [x] Findings, requirements and checklists from each server carry the other standard's IDs, and each server's instructions explain how to use the other.
  - [x] One review prompt drives both servers for a combined application security and PCI DSS readiness report.
- **Phase 4 — First release**
  - [x] Release workflow: tests, then PyPI (so `uvx mcp-server-asvs-security-assistant` works without cloning), a multi-arch image on `ghcr.io` and the MCP Registry, with a TestPyPI dry run.
  - [ ] Publish `v0.1.0`.
  - [ ] Demo and wiki.
- **Later**
  - [ ] SARIF output for GitHub Code Scanning, and AST-based checks to cut false positives.
  - [ ] Semantic (embedding) search next to BM25.

## License

The code in this repository is released under the [Apache License 2.0](LICENSE); see also [NOTICE](NOTICE). The bundled OWASP ASVS file (`src/asvs_mcp/data/`) is not covered by that license: it remains © OWASP Foundation under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
