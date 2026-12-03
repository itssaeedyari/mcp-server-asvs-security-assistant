# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""The community HIPAA Security Rule <-> ASVS mapping, the gap analysis over the PCI DSS and HIPAA mappings, and the
prioritized recommendations."""

import json
import re

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from asvs_mcp import server
from asvs_mcp.asvs import get_asvs
from asvs_mcp.hipaa import SAFEGUARD_TYPES, get_hipaa

from .conftest import asvs_id, asvs_ids, pci_id

# Security Rule sections that hold safeguards an application can implement; paragraphs as the regulation nests them.
HIPAA_FORMAT = re.compile(r"^164\.3(08|12)\([a-e]\)(\(\d\))?(\([ivx]+\))?(\([A-E]\))?$")


def test_hipaa_mapping_file_integrity():
    h, asvs_ids = get_hipaa(), set(get_asvs().by_id)
    assert len(h.safeguards) >= 20
    assert len({ref.lower() for ref in h.safeguards}) == len(h.safeguards)  # lookups ignore case
    for ref, safeguard in h.safeguards.items():
        assert HIPAA_FORMAT.match(ref), ref
        assert safeguard["name"] and safeguard["type"] in SAFEGUARD_TYPES, ref
        mapped = safeguard["asvs"]
        assert mapped and len(mapped) == len(set(mapped)) and set(mapped) <= asvs_ids, ref
    assert "not endorsed" in h.description and "Privacy" in h.description


def test_asvs_to_hipaa():
    res = server.get_hipaa_mapping("V7.3.1")
    assert res["asvs_id"] == asvs_id("V7.3.1") and res["hipaa_refs"] == ["164.312(a)(2)(iii)"]
    assert res["safeguards"]["164.312(a)(2)(iii)"]["type"] == "addressable"
    chapter = server.get_hipaa_mapping("V16")
    assert chapter["hipaa_refs"][0] == "164.308(a)(1)(ii)(D)" and "164.312(b)" in chapter["hipaa_refs"]  # CFR order
    assert chapter["by_asvs_requirement"][asvs_id("V16.3.1")] == ["164.308(a)(5)(ii)(C)", "164.312(b)"]
    assert server.get_hipaa_mapping("V17")["hipaa_refs"] == []
    assert "get_jurisdiction_compliance" in res["hint"]


@pytest.mark.parametrize("given", ["164.312(b)", "§ 164.312(b)", "45 CFR 164.312 (b)", "HIPAA 164.312(B)"])
def test_hipaa_to_asvs_accepts_citation_forms(given):
    res = server.get_hipaa_mapping(given)
    assert list(res["safeguards"]) == ["164.312(b)"] and res["safeguards"]["164.312(b)"]["name"] == "Audit controls"
    assert asvs_ids("V16.3.1", "V16.4.2") <= {r["id"] for r in res["asvs_requirements"]}
    assert asvs_ids("V16.3.1", "V16.4.2") <= set(res["safeguards"]["164.312(b)"]["asvs"])


def test_hipaa_sections_and_unmapped_citations():
    paragraph = server.get_hipaa_mapping("164.312(a)")
    assert list(paragraph["safeguards"]) == ["164.312(a)(1)", "164.312(a)(2)(i)", "164.312(a)(2)(iii)",
                                             "164.312(a)(2)(iv)"]
    assert len(server.get_hipaa_mapping("164.312")["safeguards"]) == 11
    for outside in ("164.310(a)(1)", "164.524", "164.312(a)(2)(ii)"):  # physical, Privacy Rule, no ASVS counterpart
        res = server.get_hipaa_mapping(outside)
        assert res["asvs_requirements"] == [] and "outside application security" in res["message"]
    with pytest.raises(ToolError, match="^'password' is not a HIPAA citation"):
        server.get_hipaa_mapping("password")
    with pytest.raises(ToolError, match="No ASVS 5.0.0 requirement"):
        server.get_hipaa_mapping("V99.1")


def test_requirement_records_show_hipaa_refs():
    assert server.get_asvs_requirement("V6.2.1")["hipaa_refs"] == ["164.308(a)(5)(ii)(D)"]
    assert "hipaa_refs" not in server.get_asvs_requirement("V17.1.1")


def test_findings_and_directory_reports_carry_hipaa_refs(tmp_path):
    report = json.loads(server.scan_code_for_security_issues("requests.get(u, verify=False)\neval(x)", "python",
                                                             detail=True))
    assert {f["asvs_requirement_id"]: f.get("hipaa_refs") for f in report["findings"]} == {
        asvs_id("V12.3.2"): ["164.312(e)(2)(i)"], asvs_id("V1.3.2"): None}
    (tmp_path / "app.py").write_text("requests.get(u, verify=False)\nhashlib.md5(data)\neval(x)\n")
    audit = json.loads(server.audit_directory(str(tmp_path), detail=True))
    by_safeguard = audit["summary"]["by_hipaa_safeguard"]
    assert by_safeguard["164.312(e)(2)(i)"] == 1
    assert list(by_safeguard) == sorted(by_safeguard, key=get_hipaa().order.get)  # regulation order
    tls = next(g for g in audit["gap_analysis"] if g["asvs_requirement_id"] == asvs_id("V12.3.2"))
    assert tls["hipaa_refs"] == ["164.312(e)(2)(i)"]


def test_gap_analysis_counts_what_is_missing():
    none = server.get_compliance_gap_analysis("hipaa", 2)
    summary = none["summary"]
    assert summary["implemented"] == 0 and summary["coverage_percent"] == 0
    assert summary["missing"] == summary["mapped_requirements"] == len(none["missing_requirements"])
    assert summary["controls"] == summary["controls_with_gaps"] == 19
    assert none["controls_mapped_only_above_level"] == ["164.308(a)(4)(ii)(C)"]  # its one requirement is level 3
    assert all(r["level"] <= 2 for r in none["missing_requirements"])

    # chapter, section and requirement, in the short and the canonical form
    some = server.get_compliance_gap_analysis("HIPAA", 2, ["asvs-5.0.0:v12", "v16.3", "6.2.1"])
    assert some["summary"]["implemented"] + some["summary"]["missing"] == summary["mapped_requirements"]
    assert 0 < some["summary"]["coverage_percent"] < 100
    gaps = {g["control"]: g for g in some["gaps"]}
    # V12 is done, V14.2.1 is not
    assert "164.312(e)(1)" in gaps and gaps["164.312(e)(1)"]["missing"] == [asvs_id("V14.2.1")]
    assert gaps["164.312(b)"]["name"] == "Audit controls" and asvs_id("V16.3.1") not in gaps["164.312(b)"]["missing"]

    every = server.get_compliance_gap_analysis("hipaa", 3, [f"V{n}" for n in range(1, 18)])
    assert every["summary"]["coverage_percent"] == 100 and every["gaps"] == every["missing_requirements"] == []
    assert "not a compliance score" in every["note"]


def test_gap_analysis_for_pci_dss():
    res = server.get_compliance_gap_analysis("PCI DSS", 1, ["V1"])
    assert res["framework"] == "pci_dss" and res["summary"]["implemented"] > 0
    gap = next(g for g in res["gaps"] if g["control"] == pci_id("6.2.4"))
    assert gap["missing"] and not any(x.startswith(asvs_id("V1.")) for x in gap["missing"])
    assert all(x.startswith(asvs_id("V")) for x in gap["missing"])
    assert pci_id("2.2.5") in res["controls_mapped_only_above_level"]  # only V12.3.1, a level 2 requirement
    assert [g["control"] for g in res["gaps"]][:2] == [pci_id("2.2.2"), pci_id("2.2.6")]  # PCI DSS order, not text


def test_gap_analysis_errors():
    with pytest.raises(ToolError, match="Unknown framework 'gdpr'. Use 'pci_dss' or 'hipaa'"):
        server.get_compliance_gap_analysis("gdpr")
    with pytest.raises(ToolError, match="level must be 1, 2 or 3"):
        server.get_compliance_gap_analysis("hipaa", 4)
    with pytest.raises(ToolError, match="No ASVS 5.0.0 requirement, section or chapter 'ASVS-5.0.0:V99'"):
        server.get_compliance_gap_analysis("hipaa", 2, ["V99"])


def test_recommendations_rank_by_level_then_frameworks_then_context():
    res = server.recommend_asvs_controls(2, 0, "file uploads", ["hipaa", "HIPAA"], limit=5)
    assert res["frameworks"] == ["hipaa"] and res["candidates"] == 253
    assert res["by_level"] == {"L1": 70, "L2": 183, "L3": 0}
    recs = res["recommendations"]
    assert [r["rank"] for r in recs] == [1, 2, 3, 4, 5] and all(r["level"] == 1 for r in recs)
    assert all(any(w.startswith("helps with HIPAA 164.") for w in r["why"]) for r in recs)
    assert {recs[0]["id"], recs[1]["id"]} == asvs_ids("V5.2.2", "V5.3.1")  # level 1, HIPAA-mapped, file uploads
    assert "matches the application context" in recs[0]["why"]

    upgrade = server.recommend_asvs_controls(3, 2, limit=100)
    assert upgrade["candidates"] == 92 and upgrade["count"] == 50  # level 3 only; at most 50 per call
    assert [r["id"] for r in upgrade["recommendations"][:2]] == [asvs_id("V1.2.10"), asvs_id("V1.3.12")]  # ID order
    both = server.recommend_asvs_controls(1, frameworks=["pci_dss", "hipaa"], limit=3)["recommendations"]
    assert all(len(r["why"]) == 3 for r in both)  # mapped to both frameworks first
    # a PCI DSS ID names its standard itself, so the reason does not repeat it
    assert all(r["why"][1].startswith("helps with PCI-DSS-4.0.1:") and "PCI DSS" not in r["why"][1] for r in both)


def test_recommendation_errors():
    for target, current in ((2, 2), (1, 2), (2, -1)):
        with pytest.raises(ToolError, match="current_level must be 0"):
            server.recommend_asvs_controls(target, current)
    with pytest.raises(ToolError, match="level must be 1, 2 or 3"):
        server.recommend_asvs_controls(0)
    with pytest.raises(ToolError, match="Unknown framework 'sox'"):
        server.recommend_asvs_controls(frameworks=["sox"])


def test_instructions_describe_the_mappings_and_the_privacy_server():
    instructions = server.mcp.instructions
    for text in ("CWE", "NIST SP 800-63B", "HIPAA Security Rule", "privacy compliance assistant",
                 "recommend_asvs_controls", "get_compliance_gap_analysis", "Mapped does not mean compliant"):
        assert text in instructions
