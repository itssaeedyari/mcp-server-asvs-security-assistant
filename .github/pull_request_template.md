## What does this change?

<!-- One or two sentences. -->

Closes #<!-- issue number -->

## Checklist

See [CONTRIBUTING.md](../CONTRIBUTING.md) for details.

- [ ] The approach was agreed in the linked issue, and this pull request targets `develop` (only maintainer releases and hotfixes target `main`)
- [ ] The bundled ASVS CSV is unchanged, and no ASVS or PCI SSC text was copied into code, tests or docs
- [ ] No real secrets, credentials, card numbers or personal data anywhere in this pull request
- [ ] New scanner rules use fixed `issue_description` / `remediation_step` text; values from the input go only in `evidence` or `location`
- [ ] Tests cover both a case that triggers the change and one that must not
- [ ] `uv run ruff check .` and `uv run pytest` pass
- [ ] README or CONTRIBUTING updated if behavior or setup changed
