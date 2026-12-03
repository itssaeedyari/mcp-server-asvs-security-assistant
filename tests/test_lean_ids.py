# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""The lean contract: every ID a tool returns is canonical, an ID in a search query is answered exactly, search
results stay small, and no ID of another version of a standard is answered."""

import asyncio
import json
import re

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from asvs_mcp import server
from asvs_mcp.asvs import Asvs, get_asvs
from asvs_mcp.scanners import lean

from .conftest import asvs_id, pci_id
from .test_lookup_tools import TOOLS

ID_NOTE = ("Returns exact canonical IDs from the local verified registry. NEVER modify, abbreviate, reformat, or infer "
           "IDs not present in the 'id' field. Always cite the exact 'id' string verbatim.")
CANONICAL = re.compile(r"ASVS-5\.0\.0:V\d{1,2}(\.\d{1,2}){0,2}|PCI-DSS-4\.0\.1:\d{1,2}(\.\d{1,2}){0,3}")
SHORT = re.compile(r"V\d{1,2}(\.\d{1,2}){0,2}|\d{1,2}(\.\d{1,2}){1,4}")  # an ASVS or PCI DSS ID without its prefix
ID_FIELDS = {"id", "chapter_id", "section_id", "asvs_id", "pci_dss_id", "asvs_requirement_id", "pci_dss_ids", "asvs",
             "missing", "pci"}
NOT_OUR_IDS = {"nist_800_63b", "asvs_version"}  # NIST section numbers and the version number look like short IDs
CODE = 'cur.execute("DELETE FROM t WHERE id=" + uid)\nrequests.get(u, verify=False)\npassword = "S3cr3t-Pa55word!"'


def matches(query: str, **kwargs) -> list[dict]:
    return json.loads(server.search_asvs_requirements(query, **kwargs))["matches"]


def strings(value, field=None):
    """(field, string) for every dict key and string in a result, each string under the field that holds it."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield None, k
            if k not in NOT_OUR_IDS:
                yield from strings(v, k)
    elif isinstance(value, list):
        for v in value:
            yield from strings(v, field)
    elif isinstance(value, str):
        yield field, value


# ---------------------------------------------------------------- exact-ID routing

@pytest.mark.parametrize("query", ["V6.2.1", "v6.2.1", "6.2.1", "ASVS-5.0.0:V6.2.1", "asvs-5.0.0:v6.2.1",
                                   " ASVS  V6.2.1 ", "what does V6.2.1 require of a login form?",
                                   "is asvs-5.0.0:v6.2.1 met?"])
def test_an_id_in_the_query_is_answered_exactly(query):
    (match,) = matches(query)
    assert match["id"] == "ASVS-5.0.0:V6.2.1" and match["score"] == 1.0 and "passwords" in match["title"]


def test_ids_come_back_in_query_order_without_repeats():
    found = matches("compare V6.2.1 with ASVS-5.0.0:V1.2.4, then V6.2.1 again", limit=5)
    assert [m["id"] for m in found] == [asvs_id("V6.2.1"), asvs_id("V1.2.4")]
    assert all(m["score"] == 1.0 for m in found)


def test_a_cwe_id_gives_the_requirements_owasp_mapped_to_it():
    assert [m["id"] for m in matches("CWE-89")] == [asvs_id("V1.2.4")]
    assert [m["id"] for m in matches("how do we fix cwe-918?")] == [asvs_id("V1.3.6"), asvs_id("V13.2.5")]  # ID order
    many = matches("CWE-116", limit=5)
    assert [m["id"] for m in many] == [r["id"] for r in get_asvs().by_cwe["CWE-116"]][:5]
    assert matches("CWE-99999") == []


def test_an_exact_id_never_reaches_the_ranker(monkeypatch):
    def no_ranking(self, query):
        raise AssertionError("BM25 was called for an exact ID")

    monkeypatch.setattr(Asvs, "rank", no_ranking)
    assert [m["id"] for m in matches("please explain V9.1.2 and cwe-89")] == [asvs_id("V9.1.2"), asvs_id("V1.2.4")]
    assert [m["id"] for m in matches("V6.2", limit=1)] == [asvs_id("V6.2.1")]


def test_section_and_chapter_ids_list_their_requirements():
    for query in ("V6.2", "6.2", "ASVS-5.0.0:V6.2", "what is in asvs-5.0.0:v6.2?"):
        found = matches(query)
        assert [m["id"] for m in found] == [asvs_id("V6.2.1"), asvs_id("V6.2.2"), asvs_id("V6.2.3")]
        assert all(m["score"] == 1.0 for m in found)
    assert [m["id"] for m in matches("V17", limit=5)] == [asvs_id(f"V17.{i}") for i in ("1.1", "1.2", "2.1", "2.2",
                                                                                         "2.3")]
    assert matches("V6.2", level=1, chapter="V6") and matches("V6.2", chapter="V7") == []
    assert matches("V99") == matches("V6.99") == matches("V6.2.99") == []


def test_a_version_number_in_a_sentence_is_not_a_section_id():
    assert matches("TLS v1.2")[0]["id"] == asvs_id("V12.1.1")  # not the first requirement of section V1.2


def test_a_software_version_in_a_sentence_is_not_a_requirement_id():
    # V3.2.1 is a requirement, but 'v3.2.1' in lower case inside a sentence is a version number: the query is
    # ranked by its words (XSS first) instead of answered with that one requirement
    assert matches("jQuery v3.2.1 XSS")[0]["id"] == asvs_id("V1.2.1") and len(matches("jQuery v3.2.1 XSS")) > 1
    assert [m["id"] for m in matches("what does V3.2.1 require?")] == [asvs_id("V3.2.1")]
    assert [m["id"] for m in matches("v3.2.1")] == [asvs_id("V3.2.1")]  # the whole query: any letter case
    assert [m["id"] for m in matches("see asvs-5.0.0:v3.2.1")] == [asvs_id("V3.2.1")]
    assert not any(m["id"].startswith(asvs_id("V2.")) for m in matches("OAuth v2 token"))


# ---------------------------------------------------------------- limit, min_score, size

def test_limit_is_clamped_to_one_to_fifty_and_total_counts_every_match():
    assert len(matches("V6.2")) == 3  # the default
    assert len(matches("V6.2", limit=0)) == len(matches("V6.2", limit=-4)) == 1
    assert len(matches("V6.2", limit=5)) == 5 and len(matches("V6.2", limit=99)) == 12  # the whole section
    everything = json.loads(get_asvs().search("data", limit=99, min_score=0.0))
    assert len(everything["matches"]) == 50 < everything["total"]  # never more than 50
    for query, options in (("V6.2", {}), ("V6.2", {"level": 1}), ("password", {}), ("password", {"chapter": "V6"})):
        result = json.loads(server.search_asvs_requirements(query, **options))
        everything = matches(query, limit=50, **options)
        assert result["total"] == len(everything) > len(result["matches"]) == 3, (query, options)
    assert json.loads(server.search_asvs_requirements("V6.2.1")) == {"matches": matches("V6.2.1"), "total": 1}


def test_min_score_bounds():
    search = get_asvs().search

    def scores(min_score):
        return [m["score"] for m in json.loads(search("tls certificate", limit=5, min_score=min_score))["matches"]]

    everything, default = scores(0.0), scores(0.45)
    assert len(everything) == 5 and everything == sorted(everything, reverse=True) and everything[0] == 1.0
    assert all(0.45 <= s <= 1.0 for s in default) and default == [s for s in everything if s >= 0.45]
    assert scores(1.0) == [1.0] and scores(1.01) == []
    assert json.loads(search("V6.2.1", min_score=1.0))["matches"][0]["score"] == 1.0  # an exact ID scores 1.0
    assert "min_score" not in server.search_asvs_requirements.__wrapped__.__code__.co_varnames  # not a tool parameter


@pytest.mark.parametrize("query", ["", "   ", "\n\t", "banana smoothie", "the of and"])
def test_no_query_or_no_match_is_an_empty_result(query):
    assert server.search_asvs_requirements(query) == '{"matches":[],"total":0}'


@pytest.mark.parametrize("query", ["how should we store passwords?", "HSTS", "V6.2", "cookie secure attribute",
                                   "JWT algorithm none", "CWE-116"])
def test_three_results_fit_the_token_budget(query):
    result = server.search_asvs_requirements(query)
    found, total = json.loads(result)["matches"], json.loads(result)["total"]
    assert len(result) < 450 and len(found) <= 3 and result == json.dumps(
        {"matches": found, "total": total}, separators=(",", ":"), ensure_ascii=False)
    assert all(list(m) == ["id", "title", "score"] and len(m["title"]) <= 80 for m in found)


def test_the_longest_three_results_still_fit():
    asvs = get_asvs()
    longest = sorted(len(json.loads(asvs.search(r["id"]))["matches"][0]["title"]) for r in asvs.records)[-3:]
    assert max(longest) <= 80
    envelope = len('{"matches":[],"total":3}')
    worst = max(len(asvs.search(r["id"])) for r in asvs.records) - envelope  # the largest single match
    assert 3 * worst + 2 + envelope < 450  # three of them in one result


# ---------------------------------------------------------------- canonical IDs in every output

def test_every_id_in_every_result_is_canonical(tmp_path):
    (tmp_path / "app.py").write_text(CODE)
    read = lambda uri: json.loads(next(iter(asyncio.run(server.mcp.read_resource(uri)))).content)
    results = {
        "requirement": server.get_asvs_requirement("V6.2.1"), "section": server.get_asvs_requirement("V6.2"),
        "chapter": server.get_asvs_requirement("V6"), "chapters": server.list_asvs_chapters(),
        "asvs_to_pci": server.get_pci_dss_mapping("V6"), "pci_to_asvs": server.get_pci_dss_mapping("8.3"),
        "asvs_to_hipaa": server.get_hipaa_mapping("V16"), "hipaa_to_asvs": server.get_hipaa_mapping("164.312"),
        "pci_gaps": server.get_compliance_gap_analysis("pci_dss", 1, ["V1"]),
        "hipaa_gaps": server.get_compliance_gap_analysis("hipaa", 2),
        "recommendations": server.recommend_asvs_controls(2, 0, "login form", ["pci_dss", "hipaa"]),
        "search": json.loads(server.search_asvs_requirements("password storage")),
        "resource_chapters": read("asvs://chapters"), "resource_requirement": read("asvs://requirement/V1.2.4"),
    }
    for detail in (False, True):
        results[f"scan_{detail}"] = json.loads(server.scan_code_for_security_issues(CODE, "python", detail))
        results[f"headers_{detail}"] = json.loads(server.audit_http_security_headers("Server: nginx/1.0", detail))
        results[f"directory_{detail}"] = json.loads(server.audit_directory(str(tmp_path), detail=detail))
    for name, result in results.items():
        found = list(strings(result))
        ids = [text for field, text in found if field in ID_FIELDS]
        assert ids and all(CANONICAL.fullmatch(text) for text in ids), name
        assert not [text for _, text in found if SHORT.fullmatch(text)], name


def test_checklist_ids_are_canonical():
    checklist = server.generate_asvs_checklist(2)
    bullets = re.findall(r"^- \[ \] \*\*(.+?)\*\* \((.+?)\)", checklist, re.MULTILINE)
    assert len(bullets) == 253
    for requirement, tags in bullets:
        assert CANONICAL.fullmatch(requirement) and requirement.startswith("ASVS")
        level, *pci = tags.split("; ")
        assert level in ("L1", "L2") and all(CANONICAL.fullmatch(p) for p in "; ".join(pci).split(", ") if p)
    headings = re.findall(r"^#{2,3} (\S+) ", checklist, re.MULTILINE)
    assert len(headings) > 80 and all(CANONICAL.fullmatch(h) for h in headings)


# ---------------------------------------------------------------- inputs: both forms, one version

def test_canonical_ids_are_accepted_wherever_a_short_one_is():
    assert server.get_hipaa_mapping("ASVS-5.0.0:V7.3.1") == server.get_hipaa_mapping("v7.3.1")
    assert server.get_pci_dss_mapping("PCI-DSS-4.0.1:8.3") == server.get_pci_dss_mapping("PCI DSS 8.3")
    done = [asvs_id("V12"), "ASVS-5.0.0:V16.3", "asvs-5.0.0:v6.2.1"]
    assert (server.get_compliance_gap_analysis("hipaa", 2, done)
            == server.get_compliance_gap_analysis("hipaa", 2, ["V12", "V16.3", "V6.2.1"]))
    assert matches("password", chapter="ASVS-5.0.0:V6") == matches("password", chapter="V6")


@pytest.mark.parametrize("call", [
    lambda: server.get_asvs_requirement("ASVS-4.0.3:V2.1.1"),
    lambda: server.search_asvs_requirements("what does ASVS-4.0.3:V2.1.1 say?"),
    lambda: server.search_asvs_requirements("asvs-4.0.3:v2.1.1"),
    lambda: server.get_hipaa_mapping("ASVS-4.0.3:V2.1.1"),
    lambda: server.get_compliance_gap_analysis("hipaa", 2, ["ASVS-4.0.3:V2"]),
])
def test_an_id_of_another_asvs_version_is_refused(call):
    with pytest.raises(ToolError, match=r"is an ASVS 4\.0\.3 ID\. This server holds ASVS 5\.0\.0"):
        call()


def test_an_id_of_another_pci_dss_version_is_refused():
    with pytest.raises(ToolError, match=r"'PCI-DSS-3\.2\.1:8\.3\.6' is a PCI DSS 3\.2\.1 ID\. This server maps PCI "
                                        r"DSS v4\.0\.1 only"):
        server.get_pci_dss_mapping("PCI-DSS-3.2.1:8.3.6")
    with pytest.raises(ToolError, match="Unknown or ambiguous ASVS chapter"):
        server.search_asvs_requirements("password", chapter="ASVS-4.0.3:V2")


# ---------------------------------------------------------------- lean findings and the detail flag

def test_lean_findings_hold_the_line_and_ids_only():
    result = server.scan_code_for_security_issues(CODE, "python")
    assert result == json.dumps(json.loads(result), separators=(",", ":"))
    assert json.loads(result) == {"findings": [  # most severe first, then by ID
        {"line": 1, "id": asvs_id("V1.2.4"), "pci": [pci_id("6.2.4")], "cwe": "CWE-89"},
        {"line": 2, "id": asvs_id("V12.3.2"), "pci": [pci_id("4.2.1")], "cwe": "CWE-295"},
        {"line": 3, "id": asvs_id("V13.3.1"), "pci": [pci_id("3.6.1"), pci_id("3.6.1.2"), pci_id("8.6.2")],
         "cwe": "CWE-798"}]}
    assert json.loads(server.scan_code_for_security_issues("x = 1", "python")) == {"findings": []}


def test_lean_findings_leave_out_what_is_missing_and_merge_repeats():
    a = {"severity": "high", "asvs_requirement_id": asvs_id("V17.1.1"), "cwe": "CWE-1", "issue_description": "one"}
    b = dict(a, issue_description="two", remediation_step="differs in text only")
    c = dict(a, line=7, pci_dss_ids=[pci_id("6.2.4")])
    assert lean([a, b, c]) == [{"id": asvs_id("V17.1.1"), "cwe": "CWE-1"},
                               {"line": 7, "id": asvs_id("V17.1.1"), "pci": [pci_id("6.2.4")], "cwe": "CWE-1"}]


def test_detail_returns_the_full_report():
    report = json.loads(server.scan_code_for_security_issues(CODE, "python", detail=True))
    assert report["summary"]["total"] == 3 and report["scanner"] == "code" and "note" in report
    first = report["findings"][0]
    assert first["asvs_requirement_id"] == asvs_id("V1.2.4") and first["pci_dss_ids"] == [pci_id("6.2.4")]
    assert {"severity", "asvs_level", "issue_description", "remediation_step", "evidence"} <= set(first)
    assert "S3cr3t-Pa55word!" not in json.dumps(report)


# ---------------------------------------------------------------- descriptions

def test_every_tool_description_ends_with_the_id_rule():
    tools = asyncio.run(server.mcp.list_tools())
    assert {t.name for t in tools} == TOOLS and all(t.description.endswith(ID_NOTE) for t in tools)
    assert all(t.description.count(ID_NOTE) == 1 for t in tools)
