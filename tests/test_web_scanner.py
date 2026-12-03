# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""HTTP header and nginx audits: weak and strong configurations, cookies, and safe handling of cookie values."""

import json

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from asvs_mcp import server

from .conftest import asvs_id, asvs_ids

WEAK_HEADERS = """HTTP/2 200
content-type: text/html; charset=utf-8
server: nginx/1.25.3
x-powered-by: Express
strict-transport-security: max-age=86400
content-security-policy: default-src 'self'; script-src 'self' 'unsafe-inline' https:
access-control-allow-origin: *
set-cookie: sessionid=Zm9vYmFyc2VjcmV0; Path=/

body-like: lines after the blank line are the body"""

STRONG_HEADERS = """HTTP/2 200
content-type: application/json
strict-transport-security: max-age=63072000; includeSubDomains; preload
content-security-policy: default-src 'none'; script-src 'self' 'nonce-r4nd0m'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; report-to csp
x-content-type-options: nosniff
referrer-policy: strict-origin-when-cross-origin
set-cookie: __Host-session=xyz; Path=/; Secure; HttpOnly; SameSite=Lax"""


def audit(text: str, detail: bool = True) -> dict:
    return json.loads(server.audit_http_security_headers(text, detail))


def found(report: dict) -> set[tuple[str, str]]:
    return {(f["asvs_requirement_id"], f["issue_description"]) for f in report["findings"]}


def test_weak_headers():
    report = audit(WEAK_HEADERS)
    asvs = {f["asvs_requirement_id"] for f in report["findings"]}
    assert report["input_type"] == "http_headers"
    assert asvs_ids("V3.3.1", "V3.3.2", "V3.3.4", "V3.4.1", "V3.4.2", "V3.4.3", "V3.4.4", "V3.4.5", "V3.4.6", "V3.4.7",
                    "V3.4.8", "V13.4.6") <= asvs
    assert "body-like" not in report["headers_found"]
    assert "Zm9vYmFyc2VjcmV0" not in json.dumps(report)  # cookie values are never echoed


def test_lean_result_has_the_same_requirements_and_no_input_text():
    lean = server.audit_http_security_headers(WEAK_HEADERS)
    findings = json.loads(lean)["findings"]
    assert {f["id"] for f in findings} == {f["asvs_requirement_id"] for f in audit(WEAK_HEADERS)["findings"]}
    assert all(set(f) <= {"line", "id", "pci", "cwe"} for f in findings)
    assert any("line" not in f for f in findings)  # a missing header has no line
    assert "nginx/1.25.3" not in lean and "scanned_artifact" not in lean and "Zm9vYmFyc2VjcmV0" not in lean


def test_strong_headers_pass():
    assert audit(STRONG_HEADERS)["findings"] == []
    assert server.audit_http_security_headers(STRONG_HEADERS) == '{"findings":[]}'


def test_report_only_csp_and_missing_frame_ancestors():
    report = audit("Content-Security-Policy-Report-Only: default-src 'self'")
    assert (asvs_id("V3.4.3"),
            "Only a report-only Content-Security-Policy is set, so nothing is blocked.") in found(report)
    assert asvs_id("V3.4.6") in {f["asvs_requirement_id"] for f in report["findings"]}


def test_cors_null_origin_is_high():
    f = next(f for f in audit("Access-Control-Allow-Origin: null")["findings"]
             if f["asvs_requirement_id"] == asvs_id("V3.4.2"))
    assert f["severity"] == "high"


def test_nginx_weak():
    nginx = """server {
    listen 80;
    listen 443 ssl;
    ssl_certificate /etc/ssl/site.crt;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA:!aNULL';
    server_tokens on;
    autoindex on;
    add_header X-Frame-Options DENY always;
    add_header Access-Control-Allow-Origin $http_origin;
}"""
    report = audit(nginx)
    asvs = [f["asvs_requirement_id"] for f in report["findings"]]
    assert report["input_type"] == "nginx"
    assert asvs_ids("V12.1.1", "V12.1.2", "V12.2.1", "V13.4.3", "V13.4.6", "V3.4.1", "V3.4.3", "V3.4.6") <= set(asvs)
    assert next(f for f in report["findings"]
                if f["asvs_requirement_id"] == asvs_id("V3.4.2"))["severity"] == "high"


def test_nginx_strong_passes():
    nginx = """server_tokens off;
server {
    listen 80;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384';
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; report-to csp" always;
    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy strict-origin-when-cross-origin always;
}"""
    assert audit(nginx)["findings"] == []


def test_input_without_headers_is_a_clear_error():
    with pytest.raises(ToolError, match="No HTTP response headers or nginx directives"):
        server.audit_http_security_headers("just some text without any headers")
