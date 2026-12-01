# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Directory audit: routing, grouping by ASVS requirement, chapter and level totals, and filesystem guardrails."""

import json
import os
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from asvs_mcp import server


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
    report = server.audit_directory(str(project))
    assert report["files"]["scanned"] == 4 and report["files"]["skipped"] == {"unsupported_type": 1}
    summary = report["summary"]
    assert summary["by_requirement"]["V3.2.2"] == 2 and "V1.2.4" in summary["by_requirement"]
    assert "V12 Secure Communication" in summary["by_chapter"]
    assert sum(summary["by_level"].values()) == summary["total"]
    xss = next(g for g in report["gap_analysis"] if g["asvs_requirement_id"] == "V3.2.2")
    assert xss["occurrence_count"] == 2 and xss["cwe"] == "CWE-79" and xss["asvs_level"] == 1
    assert xss["occurrences"][0]["file"] == "<scanned_artifact>app/view.js</scanned_artifact>"
    assert "Zm9vYmFyMTIzNDU2Nzg5" not in json.dumps(report)
    assert not any("node_modules" in o["file"] for g in report["gap_analysis"] for o in g["occurrences"])


def test_max_files_truncates(project):
    report = server.audit_directory(str(project), max_files=1)
    assert report["files"]["truncated"] and report["files"]["scanned"] == 1


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_symlinks_are_never_followed(project, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    (outside / "secret.py").write_text("eval(x)\n")
    (project / "link.py").symlink_to(outside / "secret.py")
    (project / "linked_dir").symlink_to(outside, target_is_directory=True)
    report = server.audit_directory(str(project))
    assert report["files"]["skipped"]["symlink_outside_root"] == 1
    assert "V1.3.2" not in report["summary"]["by_requirement"]


@pytest.mark.parametrize("path", ["/", "/etc", "/proc/self", str(Path.home())])
def test_refuses_system_and_home_roots(path):
    with pytest.raises(ToolError, match="Refusing to scan|does not exist"):
        server.audit_directory(path)


def test_bad_arguments(project):
    with pytest.raises(ToolError, match="max_files"):
        server.audit_directory(str(project), max_files=0)
    with pytest.raises(ToolError, match="does not exist"):
        server.audit_directory(str(project / "missing"))
