# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""End-to-end: start the real asvs-mcp server over stdio and drive it with the MCP client SDK."""

import asyncio
import json
import os
import shutil
import sys

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from .test_lookup_tools import TOOLS


def run(scenario):
    """Start a fresh server process, initialize a session, run the scenario, shut down."""
    exe = shutil.which("asvs-mcp")
    command, args = (exe, []) if exe else (sys.executable, ["-m", "asvs_mcp.server"])
    params = StdioServerParameters(command=command, args=args, env=dict(os.environ))

    async def main():
        async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            return await scenario(session)

    return asyncio.run(asyncio.wait_for(main(), timeout=60))


def payload(result) -> dict:
    assert not result.is_error, result.content[0].text
    return json.loads(result.content[0].text)


def test_lists_tools_and_resources():
    async def scenario(s):
        return (await s.list_tools(), await s.list_resources(), await s.list_resource_templates(),
                await s.list_prompts())

    tools, resources, templates, prompts = run(scenario)
    assert {t.name for t in tools.tools} == TOOLS
    assert all(t.description and t.input_schema["type"] == "object" for t in tools.tools)
    assert all(t.annotations.read_only_hint for t in tools.tools)
    assert [str(r.uri) for r in resources.resources] == ["asvs://chapters"]
    assert [t.uri_template for t in templates.resource_templates] == ["asvs://requirement/{id}"]
    assert {p.name for p in prompts.prompts} == {"asvs_code_review_prompt", "unified_compliance_review_prompt"}


def test_search_and_lookup():
    async def scenario(s):
        return (payload(await s.call_tool("search_asvs_requirements", {"query": "parameterized queries"})),
                payload(await s.call_tool("get_asvs_requirement", {"requirement_id": "V1.2.4"})))

    search, record = run(scenario)
    assert search["matches"][0]["id"] == "ASVS-5.0.0:V1.2.4" == record["id"] and record["level"] == 1


def test_search_and_scan_results_are_sent_once_as_compact_json():
    async def scenario(s):
        return (await s.call_tool("search_asvs_requirements", {"query": "how should we store passwords?"}),
                await s.call_tool("scan_code_for_security_issues", {"code_snippet": "eval(x)", "language": "python"}),
                await s.list_tools(), await s.call_tool("generate_asvs_checklist", {"level": 1, "chapter": "V6"}))

    search, scan, tools, checklist = run(scenario)
    assert len(checklist.content) == 1 and checklist.structured_content is None  # Markdown, sent once too
    for result in (search, scan):
        (block,) = result.content
        assert block.text == json.dumps(json.loads(block.text), separators=(",", ":"), ensure_ascii=False)
        assert result.structured_content is None
    assert len(payload(search)["matches"]) == 3 and len(search.content[0].text) < 450
    lean = {t.name: t.output_schema for t in tools.tools if "detail" in t.input_schema["properties"]
            or t.name == "search_asvs_requirements"}
    assert len(lean) == 4 and not any(lean.values())  # no schema promises a second, structured copy


def test_scan_masks_secrets_over_protocol():
    async def scenario(s):
        res = await s.call_tool("scan_code_for_security_issues",
                                {"code_snippet": 'requests.get(u, verify=False)\nDB_PASSWORD = "S3cr3t-Pa55word!"',
                                 "language": "python"})
        return res.content[0].text, payload(res)

    raw, report = run(scenario)
    assert {f["id"] for f in report["findings"]} == {"ASVS-5.0.0:V12.3.2", "ASVS-5.0.0:V13.3.1"}
    assert "S3cr3t-Pa55word!" not in raw


def test_errors_are_reported_and_session_survives():
    async def scenario(s):
        unknown = await s.call_tool("get_asvs_requirement", {"requirement_id": "V99.9"})
        too_big = await s.call_tool("search_asvs_requirements", {"query": "x" * 1000})
        after = await s.call_tool("get_asvs_requirement", {"requirement_id": "V6.2.1"})
        return unknown, too_big, after

    unknown, too_big, after = run(scenario)
    assert unknown.is_error and "V99.9" in unknown.content[0].text
    assert too_big.is_error and "limit" in too_big.content[0].text
    assert payload(after)["id"] == "ASVS-5.0.0:V6.2.1"
