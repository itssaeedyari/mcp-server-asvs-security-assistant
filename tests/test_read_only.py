# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""The server package never writes files, opens network connections or starts processes."""

import re
from pathlib import Path

import asvs_mcp

FORBIDDEN = re.compile(r"\bimport (subprocess|socket|requests|httpx)\b|from (subprocess|socket|urllib|requests|httpx)"
                       r"|\bimport urllib|os\.system|os\.popen|\.write_(text|bytes)\(|open\([^)]*['\"][wax+]")


def test_server_package_is_read_only():
    src = Path(asvs_mcp.__file__).parent
    hits = [f"{p.name}: {m.group(0)}" for p in src.rglob("*.py") for m in FORBIDDEN.finditer(p.read_text())]
    assert hits == []
