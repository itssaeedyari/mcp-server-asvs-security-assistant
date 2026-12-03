# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""The bundled ASVS CSV and mapping files are OWASP's official files, unmodified, and load completely."""

import hashlib
from collections import Counter
from importlib.resources import files

import pytest

from asvs_mcp.asvs import (
    BE_ID_MAP_FILE,
    CSV_FILE,
    CWE_FILE,
    NIST_FILE,
    get_asvs,
    official_mappings,
)

from .conftest import asvs_id

# SHA-256 of 5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv at OWASP/ASVS tag
# v5.0.0_release. Update it (and NOTICE, src/asvs_mcp/data/README.md) only when moving to a new ASVS release.
OFFICIAL_SHA256 = "98c8fe911b9edb403af8ee05d3ce8201ecac2659e313b053890a62847cdcf680"
# SHA-256 of the files in 5.0/mappings/ at the same tag.
MAPPING_SHA256 = {
    BE_ID_MAP_FILE: "af799f74a571a5fa19b306d4a2243e7dad2736c8ff2bc4144deb4787ec93eadc",
    CWE_FILE: "dda6ae18ef6fd171ae2846466ce601c53061d991eaa78939ce833563b9c62c19",
    NIST_FILE: "88446d2cca7a6864c5d6d9a722618d6313c14cdccad9263a74ca87917b42c486",
}


def test_bundled_csv_is_the_official_file():
    data = (files("asvs_mcp") / "data" / CSV_FILE).read_bytes()
    assert hashlib.sha256(data).hexdigest() == OFFICIAL_SHA256


@pytest.mark.parametrize("name", MAPPING_SHA256)
def test_bundled_mapping_files_are_the_official_files(name):
    data = (files("asvs_mcp") / "data" / name).read_bytes()
    assert hashlib.sha256(data).hexdigest() == MAPPING_SHA256[name]


def test_official_mappings_reach_5_0_0_ids():
    """Every pre-release ID maps to exactly one 5.0.0 requirement, so each mapping lands on a real requirement."""
    cwe, nist = official_mappings()
    ids = set(get_asvs().by_id)
    assert len(cwe) == 204 and len(nist) == 32 and set(cwe) | set(nist) <= ids
    assert all(c.removeprefix("CWE-").isdigit() for c in cwe.values())
    assert all(sections and all(s[0].isdigit() for s in sections) for sections in nist.values())
    assert cwe[asvs_id("V1.2.4")] == "CWE-89" and cwe[asvs_id("V6.2.1")] == "CWE-521"
    assert asvs_id("V12.3.2") not in cwe


def test_all_requirements_load():
    a = get_asvs()
    assert len(a.records) == len(a.by_id) == 345
    assert Counter(r["level"] for r in a.records) == {1: 70, 2: 183, 3: 92}
    assert len(a.chapters) == 17 and len(a.sections) == 80
    assert all(r["requirement"].startswith("Verify") for r in a.records)


def test_markdown_escapes_are_removed_for_display():
    a = get_asvs()
    cookie = a.by_id[asvs_id("V3.3.1")]["requirement"]
    assert "'__Host-'" in cookie and "\\" not in cookie
    assert "Sec-Fetch-*" in a.by_id[asvs_id("V3.2.1")]["requirement"]
