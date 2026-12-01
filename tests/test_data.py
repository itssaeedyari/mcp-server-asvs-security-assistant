# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""The bundled ASVS CSV is OWASP's official 5.0.0 file, unmodified, and loads completely."""

import hashlib
from collections import Counter
from importlib.resources import files

from asvs_mcp.asvs import CSV_FILE, get_asvs

# SHA-256 of 5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv at OWASP/ASVS tag
# v5.0.0_release. Update it (and NOTICE, src/asvs_mcp/data/README.md) only when moving to a new ASVS release.
OFFICIAL_SHA256 = "98c8fe911b9edb403af8ee05d3ce8201ecac2659e313b053890a62847cdcf680"


def test_bundled_csv_is_the_official_file():
    data = (files("asvs_mcp") / "data" / CSV_FILE).read_bytes()
    assert hashlib.sha256(data).hexdigest() == OFFICIAL_SHA256


def test_all_requirements_load():
    a = get_asvs()
    assert len(a.records) == len(a.by_id) == 345
    assert Counter(r["level"] for r in a.records) == {1: 70, 2: 183, 3: 92}
    assert len(a.chapters) == 17 and len(a.sections) == 80
    assert all(r["requirement"].startswith("Verify") for r in a.records)


def test_markdown_escapes_are_removed_for_display():
    a = get_asvs()
    assert "'__Host-'" in a.by_id["V3.3.1"]["requirement"] and "\\" not in a.by_id["V3.3.1"]["requirement"]
    assert "Sec-Fetch-*" in a.by_id["V3.2.1"]["requirement"]
