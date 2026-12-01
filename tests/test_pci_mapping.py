# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""The community PCI DSS <-> ASVS mapping: file integrity, both lookup directions, and PCI DSS IDs on requirements,
checklists, findings and directory reports."""

import asyncio
import json
import os
import re
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from asvs_mcp import server
from asvs_mcp.asvs import get_asvs
from asvs_mcp.pci_dss import NOTE_KINDS, get_mapping

PCI_FORMAT = re.compile(r"^(?:[1-9]|1[0-2])(?:\.\d{1,2}){1,3}$")


def test_mapping_file_integrity():
    m, asvs_ids = get_mapping(), set(get_asvs().by_id)
    assert len(m.asvs_by_pci) >= 60
    for pci_id, mapped in m.asvs_by_pci.items():
        assert PCI_FORMAT.match(pci_id), pci_id
        assert mapped and len(mapped) == len(set(mapped)) and set(mapped) <= asvs_ids, pci_id
    for pci_id, note in m.notes.items():
        assert PCI_FORMAT.match(pci_id) and note["kind"] in NOTE_KINDS and set(note["asvs"]) <= asvs_ids, pci_id
        assert 40 < len(note["text"]) < 500, pci_id  # short notes in our own words, never PCI SSC text


@pytest.mark.skipif(not os.environ.get("PCI_DSS_DATA_PATH"),
                    reason="set PCI_DSS_DATA_PATH to a locally built PCI DSS dataset to check the PCI DSS IDs exist")
def test_pci_ids_exist_in_local_pci_dataset():
    pci_ids = {r["id"] for r in json.loads(Path(os.environ["PCI_DSS_DATA_PATH"]).read_text())}
    m = get_mapping()
    assert set(m.asvs_by_pci) | set(m.notes) <= pci_ids


def test_asvs_to_pci():
    res = server.get_pci_dss_mapping("V1.2.4")
    assert res["asvs_id"] == "V1.2.4" and res["pci_dss_ids"] == ["6.2.4"]
    chapter = server.get_pci_dss_mapping("V12")
    assert "4.2.1" in chapter["pci_dss_ids"] and chapter["by_asvs_requirement"]["V12.3.2"] == ["4.2.1"]
    conflict = server.get_pci_dss_mapping("V6.2.5")
    assert conflict["pci_dss_ids"] == [] and conflict["notes"][0]["pci_dss_id"] == "8.3.6"
    assert "get_requirement_details" in conflict["hint"]


def test_pci_to_asvs():
    res = server.get_pci_dss_mapping("Req. 6.2.4")
    assert {"V1.2.4", "V1.2.5", "V1.5.2", "V9.1.1"} <= {r["id"] for r in res["asvs_requirements"]}
    section = server.get_pci_dss_mapping("8.3")
    assert {"8.3.4", "8.3.6"} <= set(section["mapped_pci_dss_controls"])
    assert {n["pci_dss_id"]: n["kind"] for n in section["notes"]} == {
        "8.3.4": "pci_stricter", "8.3.6": "conflict", "8.3.7": "pci_only", "8.3.9": "conflict"}
    assert "V6.2.10" in {r["id"] for r in section["asvs_requirements"]}  # named by the 8.3.9 conflict note
    assert "outside application security" in server.get_pci_dss_mapping("1.2.1")["message"]


def test_mapping_errors():
    with pytest.raises(ToolError, match="not a PCI DSS requirement ID"):
        server.get_pci_dss_mapping("13.1")
    with pytest.raises(ToolError, match="No ASVS 5.0.0 requirement"):
        server.get_pci_dss_mapping("V99.1")


def test_requirements_search_and_checklists_show_pci_ids():
    assert server.get_asvs_requirement("V1.2.4")["pci_dss_ids"] == ["6.2.4"]
    rotation = server.get_asvs_requirement("V6.2.10")
    assert "pci_dss_ids" not in rotation and rotation["pci_dss_notes"][0]["pci_dss_id"] == "8.3.9"
    hit = next(r for r in server.search_asvs_requirements("sql injection")["results"] if r["id"] == "V1.2.4")
    assert hit["pci_dss_ids"] == ["6.2.4"]
    assert "- [ ] **V1.2.4** (L1; PCI DSS 6.2.4)" in server.generate_asvs_checklist(1, chapter="V1")


def test_findings_and_directory_reports_carry_pci_ids(tmp_path):
    report = server.scan_code_for_security_issues('requests.get(u, verify=False)\neval(x)', "python")
    assert {f["asvs_requirement_id"]: f.get("pci_dss_ids") for f in report["findings"]} == {
        "V12.3.2": ["4.2.1"], "V1.3.2": ["6.2.4"]}
    (tmp_path / "app.py").write_text('requests.get(u, verify=False)\ncur.execute("DELETE FROM t WHERE id=" + i)\n')
    summary = server.audit_directory(str(tmp_path))["summary"]
    assert summary["by_pci_dss_requirement"] == {"4.2.1": 1, "6.2.4": 1}


def test_unified_prompt_drives_both_servers():
    msg = asyncio.run(server.mcp.get_prompt("unified_compliance_review_prompt",
                                            {"directory_path": "/workspace/shop", "asvs_level": "3"}))
    text = msg.messages[0].content.text
    for name in ("audit_directory", "get_pci_dss_mapping", "get_requirement_details", "generate_saq_checklist",
                 "asvs_requirement_ids", "pci_dss_ids", "level 3"):
        assert name in text
    assert text.rstrip().endswith("<scanned_artifact>/workspace/shop</scanned_artifact>")


def test_instructions_describe_the_companion_server():
    instructions = server.mcp.instructions
    assert "PCI DSS compliance assistant" in instructions and "asvs_requirement_ids" in instructions
