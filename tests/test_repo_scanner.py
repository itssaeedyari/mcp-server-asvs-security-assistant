# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Directory audit: routing, the lean result, the detailed grouping by ASVS requirement with chapter and level
totals, and filesystem guardrails."""

import json
import os
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from asvs_mcp import server

from .conftest import asvs_id, pci_id


def audit(path, detail: bool = True, **kwargs) -> dict:
    return json.loads(server.audit_directory(str(path), detail=detail, **kwargs))


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "db.py").write_text('cur.execute(f"SELECT * FROM t WHERE id = {x}")\nrequests.get(u, '
                                            'verify=False)\n')
    (tmp_path / "app" / "view.js").write_text("el.innerHTML = msg;\nel2.innerHTML = msg2;\n")
    (tmp_path / ".env").write_text('API_KEY="Zm9vYmFyMTIzNDU2Nzg5"\nAPP_DEBUG=true\n')
    (tmp_path / "nginx.conf").write_text("server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n}\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "lib.js").write_text("eval(x)\n")
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\x00\x00")
    return tmp_path


def test_audit_groups_findings(project):
    report = audit(project)
    assert report["files"]["scanned"] == 4 and report["files"]["skipped"] == {"unsupported_type": 1}
    summary = report["summary"]
    assert summary["by_requirement"][asvs_id("V3.2.2")] == 2 and asvs_id("V1.2.4") in summary["by_requirement"]
    assert asvs_id("V12") + " Secure Communication" in summary["by_chapter"]
    assert sum(summary["by_level"].values()) == summary["total"]
    xss = next(g for g in report["gap_analysis"] if g["asvs_requirement_id"] == asvs_id("V3.2.2"))
    assert xss["occurrence_count"] == 2 and xss["cwe"] == "CWE-79" and xss["asvs_level"] == 1
    assert xss["occurrences"][0]["file"] == "<scanned_artifact>app/view.js</scanned_artifact>"
    assert "Zm9vYmFyMTIzNDU2Nzg5" not in json.dumps(report)
    assert not any("node_modules" in o["file"] for g in report["gap_analysis"] for o in g["occurrences"])


def test_lean_audit_lists_ids_and_places(project):
    raw = server.audit_directory(str(project))
    report = json.loads(raw)
    assert set(report) == {"files", "findings"} and report["files"] == 4
    assert all(set(f) <= {"id", "pci", "cwe", "count", "at"} for f in report["findings"])
    xss = next(f for f in report["findings"] if f["id"] == asvs_id("V3.2.2"))
    assert xss == {"id": asvs_id("V3.2.2"), "pci": [pci_id("6.2.4")], "cwe": "CWE-79", "count": 2,
                   "at": [{"file": "<scanned_artifact>app/view.js</scanned_artifact>", "line": 1},
                          {"file": "<scanned_artifact>app/view.js</scanned_artifact>", "line": 2}]}
    assert sum(f["count"] for f in report["findings"]) == audit(project)["summary"]["total"]
    assert "Zm9vYmFyMTIzNDU2Nzg5" not in raw and "node_modules" not in raw and "innerHTML" not in raw


def test_lean_audit_caps_the_places_per_finding(tmp_path):
    (tmp_path / "a.py").write_text("eval(x)\n" * 25)
    (finding,) = json.loads(server.audit_directory(str(tmp_path)))["findings"]
    assert finding["count"] == 25 and len(finding["at"]) == 10


def test_max_files_truncates(project):
    report = audit(project, max_files=1)
    assert report["files"]["truncated"] and report["files"]["scanned"] == 1
    lean = audit(project, detail=False, max_files=1)
    assert lean["truncated"] is True and lean["files"] == 1


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_symlinks_are_never_followed(project, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    (outside / "secret.py").write_text("eval(x)\n")
    (project / "link.py").symlink_to(outside / "secret.py")
    (project / "linked_dir").symlink_to(outside, target_is_directory=True)
    report = audit(project)
    assert report["files"]["skipped"]["symlink_outside_root"] == 1
    assert asvs_id("V1.3.2") not in report["summary"]["by_requirement"]


@pytest.mark.parametrize("path", ["/", "/etc", "/proc/self", str(Path.home())])
def test_refuses_system_and_home_roots(path):
    with pytest.raises(ToolError, match="Refusing to scan|does not exist"):
        server.audit_directory(path)


def test_bad_arguments(project):
    with pytest.raises(ToolError, match="max_files"):
        server.audit_directory(str(project), max_files=0)
    with pytest.raises(ToolError, match="does not exist"):
        server.audit_directory(str(project / "missing"))
