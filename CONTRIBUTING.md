# Contributing

Thanks for helping improve this project. Please read the content rules first: they are the things a pull request must never get wrong.

## Content rules

- **The ASVS file stays unmodified.** `src/asvs_mcp/data/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv` is OWASP's official file under CC BY-SA 4.0, and `tests/test_data.py` checks its checksum. Do not edit it; fix display issues in `asvs.py` instead. The same goes for OWASP's three mapping files next to it (CWE, NIST and the ID mapping): the CWE and NIST values a requirement shows are OWASP's, so a wrong one is reported to OWASP, not changed here.
- **Keep ASVS text in that one file.** In code, comments, tests and documentation, refer to requirements by ID (`V6.2.1`) and short descriptions in your own words. This keeps the CC BY-SA content in a single clearly licensed file, while everything else stays under Apache-2.0.
- **No PCI SSC text.** PCI DSS documents are copyrighted by PCI Security Standards Council, LLC. The PCI DSS mapping uses requirement IDs only, and its notes are short descriptions in our own words. Never paste text from PCI SSC documents anywhere in the repository, issues or pull requests.
- **No real secrets or personal data.** Never put real credentials, keys, tokens, card numbers or personal data in code, tests, issues or pull requests. Use obviously fake values.

## How to contribute

This project follows gitflow. `main` holds released versions and `develop` is where new work comes together. Both branches are protected: nobody, maintainers included, can push or force-push to them. Every change goes in through a pull request, and CI (`test (3.11)` and `test (3.13)`) must pass before it can be merged.

1. **Open an issue.** Search the existing issues first, then use the [bug report or feature request form](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/issues/new/choose). Typo fixes and other one-line changes can skip to step 3.
2. **Agree on the approach in the issue.** Comment with how you plan to solve it and wait for a maintainer to confirm and assign the issue to you. This saves you from writing code that cannot be accepted, such as a rule mapped to the wrong requirement.
3. **Fork the repository and branch from `develop`.**

   ```bash
   git clone https://github.com/<your-username>/mcp-server-asvs-security-assistant.git
   cd mcp-server-asvs-security-assistant
   git remote add upstream https://github.com/itssaeedyari/mcp-server-asvs-security-assistant.git
   git fetch upstream
   git switch -c feature/42-short-name upstream/develop
   ```

   Name the branch `feature/<issue>-<short-name>` for features and documentation, or `fix/<issue>-<short-name>` for bug fixes. Maintainers can branch in this repository instead of a fork.
4. **Make the change and run the [checks](#checks).** Keep it to one change, with tests, and add a line under Unreleased in [`CHANGELOG.md`](CHANGELOG.md) if users will notice it. Do not commit generated files, local configs or secrets.
5. **Open a pull request into `develop`**, never into `main`. Fill in the template and write `Closes #42` in the description so the pull request is linked to its issue and the issue closes when it is merged.
6. **Respond to the review.** A maintainer reviews every pull request. Answer comments by pushing new commits to the same branch, and do not force-push once the review has started, so the reviewer can see what changed. If your branch conflicts with `develop`, run `git fetch upstream && git merge upstream/develop` and push.
7. **A maintainer merges it.** Once CI passes and the review is approved, a maintainer squash-merges the pull request into `develop`. Your change ships to `main` with the next release.

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).

## Releases and hotfixes (maintainers)

- **Release:** bump the version in `pyproject.toml` and `server.json` (see [Publishing](#publishing-maintainers)) through a normal pull request into `develop`. Then open a pull request from `develop` into `main` and merge it with **Create a merge commit**, never squash: a squash gives `main` a commit that `develop` does not have, and the next release pull request conflicts. After the merge, tag and publish the release on `main`:

  ```bash
  gh release create v0.1.0 --target main --generate-notes
  ```

  If `develop` must keep moving while a release is being tested, branch `release/<version>` from `develop`, put only release fixes on it, and open pull requests from it into both `main` and `develop`.
- **Hotfix:** for an urgent fix to a released version, branch `hotfix/<issue>-<short-name>` from `main` and open a pull request into `main`. Merge it with a merge commit and publish a patch release as above. Then open a second pull request from the same branch into `develop` so the next release does not lose the fix.

## Publishing (maintainers)

Publishing a GitHub release for a tag `vX.Y.Z` on `main` runs [`.github/workflows/release.yml`](.github/workflows/release.yml). It checks that the tag matches the version, runs lint and tests, builds the package, installs the built wheel in a clean environment to check it, and then publishes:

- the package to **PyPI**, with Trusted Publishing (GitHub's OIDC token; no API token is stored anywhere);
- a multi-arch (amd64, arm64) Docker image to **ghcr.io**, tagged `X.Y.Z`, `X.Y` and `latest`;
- the server to the **MCP Registry** (`io.github.itssaeedyari/mcp-server-asvs-security-assistant`), after PyPI, because the registry checks the `mcp-name` line in the package README.

Running the workflow by hand (**Actions → Release → Run workflow**) is a dry run: it builds, tests and publishes to **TestPyPI** only.

**One-time setup**

1. On [pypi.org](https://pypi.org/manage/account/publishing/) add a *pending publisher*: project `mcp-server-asvs-security-assistant`, owner `itssaeedyari`, repository `mcp-server-asvs-security-assistant`, workflow `release.yml`, environment `pypi`. Do the same on [test.pypi.org](https://test.pypi.org/manage/account/publishing/) with environment `testpypi`.
2. In the repository's **Settings → Environments**, create `pypi` and `testpypi`. Limit `pypi` to tags matching `v*` and, if you like, require your approval before it runs.
3. After the first release, open the `mcp-server-asvs-security-assistant` package under your GitHub profile's **Packages**, make it public, and link it to this repository.
4. The MCP Registry needs no setup: the workflow's GitHub login proves you own the `io.github.itssaeedyari/` namespace.

**Release checklist**

Before the release:

- [ ] Everything for the release is merged into `develop`, and CI is green.
- [ ] If tools or scanner rules changed, the wiki's [Tools Reference](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/Tools-Reference) and [Scanner Rules](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/Scanner-Rules) pages are updated.
- [ ] If the README tour output changed, `docs/demo.gif` is re-rendered (see [Updating the demo GIF](#updating-the-demo-gif)).
- [ ] A pull request into `develop` bumps the version in `pyproject.toml` and in both `version` fields of `server.json`, with `uv lock` run afterwards. `tests/test_release_metadata.py` fails if they disagree. In the same pull request, [`CHANGELOG.md`](CHANGELOG.md) moves the Unreleased entries under a heading for the new version and date, and gets a link for it.
- [ ] Optional dry run: **Actions → Release → Run workflow** publishes to TestPyPI only. Then try the package: `uvx --index https://test.pypi.org/simple/ --index-strategy unsafe-best-match mcp-server-asvs-security-assistant@X.Y.Z`.

The release:

- [ ] Open a pull request from `develop` into `main` and merge it with **Create a merge commit**, never squash.
- [ ] Publish the release: `gh release create vX.Y.Z --target main --generate-notes`.
- [ ] Run `gh run watch` until every job of the Release workflow is green: PyPI, the ghcr.io image and the MCP Registry. PyPI never accepts the same version twice, so a fix after publishing needs a new patch version.

After the release:

- [ ] Open a pull request from `main` into `develop` and merge it with **Create a merge commit**, so `develop` is not behind `main`.
- [ ] Update the wiki: the Docker version pin on the [Installation](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/Installation) page, and any page whose setup steps changed.
- [ ] **Docker MCP Catalog** (`asvs-security-assistant`): if tools or their arguments changed, open a pull request to [docker/mcp-registry](https://github.com/docker/mcp-registry) that updates `servers/asvs-security-assistant/tools.json`. Docker's bot moves the pinned commit to the new `main` by itself.

Glama, mcp.so, awesome-mcp-servers and the MCP Registry mirrors need nothing: they pick up the release by themselves. Update a listing only if its description becomes wrong.

## Setup

```bash
uv sync --all-extras
```

There is no dataset to build or download: the ASVS file is part of the package.

## Checks

Run these before opening a pull request. CI runs the same ones on Python 3.11 and 3.13.

```bash
uv run ruff check .
uv run pytest
```

If you changed search or what a scan tool returns, also run `uv run python benchmark_mcp.py`. It measures the latency and size of the results, checks that every returned ID is canonical, and exits 1 when search misses a target.

## Adding a scanner rule

Scanners live in `src/asvs_mcp/scanners/`:

| File | Checks |
|---|---|
| `code_scanner.py` | Source code and config files: injection, deserialization, XXE, TLS and JWT verification, randomness, cryptography, secrets, cookies, CORS, debug mode, sensitive logging |
| `web_scanner.py` | Raw HTTP response headers and nginx configuration |
| `repo_scanner.py` | Walks a folder and routes files to the scanners above |

1. **Most code rules are one `Rule(...)` entry** in `RULES` in `code_scanner.py`: a regex, severity, ASVS ID, CWE, description, remediation, and optionally the languages it applies to, an `unless` pattern that suppresses it and a `context` pattern it needs. Rules that need more context (cryptography, secrets, cookies, logging) are functions in the same file.
2. **Use fixed text.** `issue_description` and `remediation_step` must be text written by you. Never put values from the scanned input in them: code, header values and file names belong in `evidence` or `location`, which are wrapped in `<scanned_artifact>` tags so a model treats them as data, not instructions.
3. **Map to the most specific requirement.** Use the ASVS 5.0.0 ID whose requirement actually covers the issue and the closest CWE, and explain the choice in the pull request. Write the short ID (`V1.2.4`): `finding()` adds the `ASVS-5.0.0:` prefix that every result carries and looks up the level from the bundled standard, and a test checks that every ID in the scanners exists.
4. **Pick a severity:** `critical` for exposed keys, `high` for directly exploitable weaknesses, `medium` for weaknesses that need more conditions or for hardening gaps, `low` for defense in depth and informational issues.
5. **Test both directions.** Add the vulnerable line to `test_rule_fires` and the safe form to `test_safe_code_is_quiet` in `tests/test_code_scanner.py` (or the equivalent in `tests/test_web_scanner.py`). When a rule could misfire on common safe code, add that case too. Use obviously fake secrets.
6. **Watch the regex pitfall** the existing rules avoid: in a negative lookahead for "not a plain string", put the whitespace inside it (`\((?!\s*"...")`), or a space before the string defeats the check.
7. **Update the rule tables** on the wiki's [Scanner Rules](https://github.com/itssaeedyari/mcp-server-asvs-security-assistant/wiki/Scanner-Rules) page.

## Updating the demo GIF

If your change alters anything the README tour shows (scanner findings, tool counts, setup commands), re-render it and commit the new `docs/demo.gif`:

```bash
uv run python scripts/make_demo_gif.py
```

It needs the DejaVu Sans Mono font. The tour calls the real tools and shows only IDs, levels, CWEs, counts, scores and this project's own finding text, never requirement text from the standard.

## Changing the PCI DSS mapping

`src/asvs_mcp/data/pci_dss_mapping.json` maps PCI DSS v4.0.1 requirement IDs to the ASVS 5.0.0 requirements that help meet them. Scanner findings get their PCI DSS IDs from it, so a change here changes findings too.

1. **IDs only.** Map a PCI DSS control (`"6.2.4"`) to a list of ASVS IDs. The file holds short IDs; the server adds the `PCI-DSS-4.0.1:` and `ASVS-5.0.0:` prefixes when it loads it. Map only what is clearly about the same control, and explain each change in the pull request with the reasoning in your own words.
2. **Notes for disagreements.** When the standards conflict or PCI DSS is stricter, add a note under `notes` with a `kind` (`conflict`, `pci_stricter` or `pci_only`), the ASVS IDs involved and a short text (under 500 characters) that says how to meet both. Paraphrase; never quote PCI SSC text.
3. **Check the IDs.** `tests/test_pci_mapping.py` checks that every ASVS ID exists and that PCI DSS IDs are well formed. If you have built the PCI DSS dataset locally with the [PCI DSS compliance assistant](https://github.com/itssaeedyari/mcp-server-pci-dss-compliance-assistant), also check that the PCI DSS IDs exist:

   ```bash
   PCI_DSS_DATA_PATH=/path/to/mcp-server-pci-dss-compliance-assistant/data/processed/pci_dss_v4_0_1.json uv run pytest tests/test_pci_mapping.py
   ```

4. **Keep the PCI DSS server consistent.** Its scanner findings carry ASVS requirement IDs. If you remap an ASVS requirement that one of its rules uses, open a matching issue there.

## Changing the HIPAA mapping

`src/asvs_mcp/data/hipaa_mapping.json` maps HIPAA Security Rule safeguards to the ASVS 5.0.0 requirements that help implement them. `get_hipaa_mapping`, `get_compliance_gap_analysis` and `recommend_asvs_controls` read it.

1. **Security Rule only.** Use citations from 45 CFR 164.308 and 164.312, written as the regulation nests them (`164.312(a)(2)(iv)`), in regulation order, with the safeguard's name and its type: `standard`, `required` or `addressable`. Check each against the [current text](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C). Privacy Rule and breach notification duties belong in the [privacy compliance assistant](https://github.com/itssaeedyari/mcp-server-privacy-compliance-assistant).
2. **Map only what an application can do.** Link a safeguard to an ASVS requirement only when the requirement's text is clearly about the same control, and explain each link in the pull request. A safeguard with no real ASVS counterpart (emergency access, backups, physical safeguards) stays out.
3. **Check the IDs.** `tests/test_compliance.py` checks the citation format, the types and that every ASVS ID exists.

## Keeping the server read-only

No file writes, network calls or subprocesses in `src/`. `tests/test_read_only.py` enforces this. Every tool goes through the `@tool` decorator in `server.py`, which applies the rate limit and the input caps from `security.py`, sanitizes the result and writes the audit log.

## Updating to a new ASVS release (maintainers)

1. Download the release's English CSV from [OWASP/ASVS](https://github.com/OWASP/ASVS) at its release tag and replace the file in `src/asvs_mcp/data/` (keep OWASP's file name).
2. Update `VERSION` in `src/asvs_mcp/asvs.py`, `OFFICIAL_SHA256` and the counts in `tests/test_data.py`, `NOTICE` and `src/asvs_mcp/data/README.md`. The `ASVS-<version>:` prefix of every returned ID follows `VERSION`; the tests and `benchmark_mcp.py` spell it out, so update it there too.
3. Requirement IDs can change between releases: recheck every ID used in code, tests and documentation.

## Pull requests

- Keep each pull request focused on one change, with tests.
- Do not commit generated files, local configs or secrets.
- By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
