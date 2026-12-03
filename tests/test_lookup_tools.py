# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Lookup tools, search, checklists and resources against the bundled ASVS data."""

import asyncio
import json

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from asvs_mcp import server
from asvs_mcp.asvs import get_asvs

from .conftest import asvs_id

TOOLS = {"get_asvs_requirement", "search_asvs_requirements", "list_asvs_chapters", "generate_asvs_checklist",
         "get_pci_dss_mapping", "get_hipaa_mapping", "get_compliance_gap_analysis", "recommend_asvs_controls",
         "scan_code_for_security_issues", "audit_http_security_headers", "audit_directory"}


def top(query: str, **filters) -> list[str]:
    return [m["id"] for m in json.loads(server.search_asvs_requirements(query, **filters))["matches"]]


def test_all_tools_registered_read_only():
    tools = asyncio.run(server.mcp.list_tools())
    assert {t.name for t in tools} == TOOLS
    assert all(t.annotations.read_only_hint for t in tools)


@pytest.mark.parametrize("given", ["V1.2.4", "v1.2.4", "1.2.4", " ASVS V1.2.4 ", "ASVS-5.0.0:V1.2.4",
                                   " asvs-5.0.0:v1.2.4 "])
def test_requirement_lookup_accepts_id_forms(given):
    rec = server.get_asvs_requirement(given)
    assert rec["id"] == "ASVS-5.0.0:V1.2.4" and rec["level"] == 1 and "SQL" in rec["requirement"]
    assert (rec["chapter_id"], rec["section_id"]) == ("ASVS-5.0.0:V1", "ASVS-5.0.0:V1.2")
    assert rec["section"] == "Injection Prevention" and "CC BY-SA 4.0" in rec["source"]


def test_section_and_chapter_listings():
    section = server.get_asvs_requirement("V6.2")
    assert section["type"] == "section" and section["title"] == "Password Security"
    assert section["id"] == asvs_id("V6.2") and section["requirement_count"] == 12
    assert section["requirements"][0]["id"] == asvs_id("V6.2.1")
    chapter = server.get_asvs_requirement("V17")
    assert chapter["id"] == asvs_id("V17") and chapter["type"] == "chapter" and chapter["title"] == "WebRTC"
    assert sum(chapter["by_level"].values()) == chapter["requirement_count"]


def test_records_carry_the_official_cwe_and_nist_mappings():
    rec = server.get_asvs_requirement("V6.2.1")
    assert rec["cwe"] == "CWE-521" and rec["nist_800_63b"] == ["5.1.1.2"]
    assert server.get_asvs_requirement("V6.6.1")["nist_800_63b"] == ["5.1.3.2", "5.1.3.3", "5.2.10"]
    new_in_5 = server.get_asvs_requirement("V17.1.1")  # WebRTC was written after OWASP's exports
    assert "cwe" not in new_in_5 and "nist_800_63b" not in new_in_5


def test_chapter_overview_tool_matches_the_resource():
    overview = server.list_asvs_chapters()
    assert overview["total_requirements"] == 345 and len(overview["chapters"]) == 17
    auth = overview["chapters"][5]
    assert auth["id"] == asvs_id("V6") and auth["sections"][1] == {"id": asvs_id("V6.2"), "name": "Password Security",
                                                                 "requirement_count": 12}
    assert overview == json.loads(next(iter(asyncio.run(server.mcp.read_resource("asvs://chapters")))).content)


def test_unknown_ids_are_clear_errors():
    with pytest.raises(ToolError, match="No ASVS 5.0.0 requirement, section or chapter 'ASVS-5.0.0:V99.1'"):
        server.get_asvs_requirement("V99.1")
    with pytest.raises(ToolError, match="^'password' is not an ASVS ID"):
        server.get_asvs_requirement("password")


@pytest.mark.parametrize(("query", "expected"), [
    ("sql injection", "V1.2.4"),
    ("SQLi", "V1.2.4"),
    ("os command injection", "V1.2.5"),
    ("xml external entity", "V1.5.1"),
    ("SSRF", "V1.3.6"),
    ("password minimum length", "V6.2.1"),
    ("JWT algorithm none", "V9.1.2"),
    ("HSTS", "V3.4.1"),
    ("cookie secure attribute", "V3.3.1"),
    ("subresource integrity", "V3.6.1"),
    ("how should we store passwords?", "V11.4.2"),
    ("how to validate a JWT signature", "V9.1.1"),
    ("logging sensitive data", "V16.2.5"),
    ("V6.2.1", "V6.2.1"),
    ("CWE-89", "V1.2.4"),
])
def test_search_finds_the_right_requirement(query, expected):
    assert asvs_id(expected) in top(query), top(query, limit=5)


def test_search_filters():
    by_id = get_asvs().by_id
    l1 = top("tls", level=1, limit=5)
    assert l1 and all(by_id[i]["level"] == 1 for i in l1) and l1 != top("tls", limit=5)
    for chapter in ("Authentication", "6", "V6", "asvs-5.0.0:v6"):
        auth = top("password", chapter=chapter, limit=5)
        assert auth and all(i.startswith(asvs_id("V6.")) for i in auth), chapter
    assert top("V6.2.1", chapter="V7") == []  # the filters apply to an ID in the query as well
    with pytest.raises(ToolError, match="level must be 1, 2 or 3"):
        server.search_asvs_requirements("tls", level=4)
    with pytest.raises(ToolError, match="Unknown or ambiguous ASVS chapter"):
        server.search_asvs_requirements("tls", chapter="Nonexistent")


def test_checklists():
    l1 = server.generate_asvs_checklist(1)
    assert l1.startswith("# OWASP ASVS 5.0.0 checklist: Level 1") and l1.count("- [ ] **ASVS-5.0.0:V") == 70
    assert "CC BY-SA 4.0" in l1 and "## ASVS-5.0.0:V1 Encoding and Sanitization" in l1
    assert "### ASVS-5.0.0:V1.2 Injection Prevention" in l1
    assert server.generate_asvs_checklist(2).count("- [ ] **ASVS-5.0.0:V") == 70 + 183
    auth = server.generate_asvs_checklist(3, chapter="V6")
    assert "ASVS-5.0.0:V6 Authentication" in auth and "**ASVS-5.0.0:V7." not in auth and "(L3)" in auth
    assert auth == server.generate_asvs_checklist(3, chapter="asvs-5.0.0:v6")
    with pytest.raises(ToolError, match="level must be 1, 2 or 3"):
        server.generate_asvs_checklist(0)


def test_resources():
    overview = json.loads(next(iter(asyncio.run(server.mcp.read_resource("asvs://chapters")))).content)
    assert overview["total_requirements"] == 345 and len(overview["chapters"]) == 17
    assert sum(c["requirement_count"] for c in overview["chapters"]) == 345
    for uri in ("asvs://requirement/V3.4.1", "asvs://requirement/ASVS-5.0.0:V3.4.1"):
        rec = json.loads(next(iter(asyncio.run(server.mcp.read_resource(uri)))).content)
        assert rec["id"] == asvs_id("V3.4.1")
