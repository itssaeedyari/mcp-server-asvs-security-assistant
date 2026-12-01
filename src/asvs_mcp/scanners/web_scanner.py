# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""HTTP response headers and nginx configuration checked against OWASP ASVS 5.0.0: browser security headers (V3.4),
cookies (V3.3), TLS (V12.1, V12.2) and information leakage (V13.4)."""

import re

from ..security import check_input
from . import build_report, finding

HEADER_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9-]*)\s*:\s*(.*?)\s*$")
STATUS_LINE = re.compile(r"^\s*HTTP/\d")
NGINX_SNIFF = re.compile(r"\badd_header\s|\blisten\s+[^;\n]+;|\bserver_name\s|\bssl_protocols\s|\bserver\s*\{")
ADD_HEADER = re.compile(r"""\badd_header\s+([A-Za-z0-9-]+)\s+(?:"([^"]*)"|'([^']*)'|([^;\s]+))(?:\s+always)?\s*;""")
ONE_YEAR = 31_536_000
WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
WEAK_CIPHER_PARTS = ("RC4", "DES", "MD5", "NULL", "EXPORT", "EXP-", "ADH", "AECDH", "LOW")
BROAD_SOURCES = {"*", "http:", "https:", "data:", "blob:"}
SESSION_COOKIE = re.compile(r"(?i)sess|sid|auth|token|jwt|remember|login")
VERSION_HEADERS = ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")
CSP_FIX = ("Send an enforced Content-Security-Policy with object-src 'none', base-uri 'none', frame-ancestors and a "
           "script-src based on nonces or hashes (or a short allowlist of origins).")

Headers = dict[str, list[tuple[str, int]]]  # lowercased name -> [(value, line)]


def _parse_headers(text: str) -> Headers:
    """Raw response headers: the status line is optional, parsing stops at the blank line before a body."""
    headers, started = {}, False
    for no, line in enumerate(text.splitlines(), 1):
        if STATUS_LINE.match(line):
            started = True
        elif not line.strip():
            if started:
                break
        elif m := HEADER_LINE.match(line):
            started = True
            headers.setdefault(m.group(1).lower(), []).append((m.group(2), no))
    return headers


def _nginx(text: str) -> tuple[Headers, list[dict], bool]:
    """Headers set by add_header, nginx-specific findings, and whether TLS is configured.

    shortcut: every add_header in the file counts as one set, but nginx drops inherited add_header directives in any
    block that defines its own. Model server/location scopes if that causes misses.
    """
    out, headers = [], {}
    lines = [re.sub(r"#.*", "", line) for line in text.splitlines()]
    body = "\n".join(lines)
    for no, line in enumerate(lines, 1):
        for m in ADD_HEADER.finditer(line):
            value = next(g for g in m.groups()[1:] if g is not None)
            headers.setdefault(m.group(1).lower(), []).append((value, no))
        if m := re.search(r"\bssl_protocols\s+([^;]+);", line):
            weak = sorted(set(m.group(1).split()) & WEAK_PROTOCOLS)
            if weak:
                out.append(finding("high", "V12.1.1", "CWE-326", f"Outdated TLS/SSL protocols enabled: {', '.join(weak)}.",
                                   "Enable only TLS 1.2 and TLS 1.3: 'ssl_protocols TLSv1.2 TLSv1.3;'.", line=no,
                                   evidence=line))
        if m := re.search(r"\bssl_ciphers\s+['\"]?([^;'\"]+)", line):
            weak = [c for c in m.group(1).split(":")
                    if c and c[0] not in "!-" and (c.upper() == "ALL" or any(w in c.upper() for w in WEAK_CIPHER_PARTS))]
            if weak:
                out.append(finding("high", "V12.1.2", "CWE-327", "Weak cipher suites allowed (RC4, DES/3DES, MD5, NULL, "
                                   "EXPORT or anonymous suites).", "Allow only AEAD suites with forward secrecy (ECDHE "
                                   "with AES-GCM or ChaCha20-Poly1305).", line=no, evidence=line))
        if re.search(r"\bautoindex\s+on\s*;", line):
            out.append(finding("medium", "V13.4.3", "CWE-548", "Directory listing (autoindex) is enabled.",
                               "Set 'autoindex off;' unless listing this directory is intended.", line=no, evidence=line))
        if re.search(r"\bserver_tokens\s+on\s*;", line):
            out.append(finding("low", "V13.4.6", "CWE-200", "server_tokens on reveals the nginx version.",
                               "Set 'server_tokens off;' in the http block.", line=no, evidence=line))
    if not re.search(r"\bserver_tokens\s+(?:on|off)\s*;", body):
        out.append(finding("low", "V13.4.6", "CWE-200", "server_tokens is not set, so nginx reveals its version.",
                           "Set 'server_tokens off;' in the http block."))
    tls = bool(re.search(r"\blisten\s+[^;]*\b(?:ssl|443)\b|\bssl_certificate\b", body))
    if re.search(r"\blisten\s+(?:[\d.:\[\]]*:)?80\b(?![^;]*\bssl\b)", body) and not re.search(
            r"return\s+30[178]\s+https://|rewrite\s+\S+\s+https://", body):
        out.append(finding("medium", "V12.2.1", "CWE-319", "Plain HTTP listener without a redirect to HTTPS.",
                           "Redirect port 80 to HTTPS (return 301 https://$host$request_uri;) and serve the site only "
                           "over TLS."))
    return headers, out, tls


def _directives(policy: str) -> dict[str, list[str]]:
    out = {}
    for part in policy.lower().split(";"):
        tokens = part.split()
        if tokens:
            out.setdefault(tokens[0], tokens[1:])
    return out


def _csp(headers: Headers) -> list[dict]:
    enforced = headers.get("content-security-policy", [])
    if not enforced:
        report_only = bool(headers.get("content-security-policy-report-only"))
        return [finding("medium", "V3.4.3", "CWE-693",
                        "Only a report-only Content-Security-Policy is set, so nothing is blocked." if report_only else
                        "No Content-Security-Policy is set.", CSP_FIX),
                finding("medium", "V3.4.6", "CWE-1021", "No CSP frame-ancestors directive, so any site can frame the "
                        "page (clickjacking).", "Add frame-ancestors 'none' (or 'self' / specific origins) to the CSP. "
                        "X-Frame-Options alone is obsolete.")]
    out, d = [], {}
    # shortcut: with several CSP headers only the first occurrence of each directive is checked; browsers enforce
    # all of them, so this can report a gap another header closes. Evaluate their intersection if that matters.
    for value, _ in enforced:
        for k, v in _directives(value).items():
            d.setdefault(k, v)
    value, line = enforced[0]
    at = {"line": line, "evidence": f"Content-Security-Policy: {value}"}
    script = d.get("script-src", d.get("default-src"))
    if script is None:
        out.append(finding("medium", "V3.4.3", "CWE-693", "CSP has neither script-src nor default-src, so scripts are "
                           "not restricted.", CSP_FIX, **at))
    else:
        nonce_or_hash = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in script)
        if "'unsafe-inline'" in script and not nonce_or_hash:
            out.append(finding("medium", "V3.4.3", "CWE-79", "CSP script-src allows 'unsafe-inline'.",
                               "Remove 'unsafe-inline' and authorize inline scripts with nonces or hashes.", **at))
        if "'unsafe-eval'" in script:
            out.append(finding("medium", "V3.4.3", "CWE-95", "CSP script-src allows 'unsafe-eval'.",
                               "Remove 'unsafe-eval' and refactor code that relies on eval or new Function.", **at))
        if broad := sorted(BROAD_SOURCES & set(script)):
            out.append(finding("medium", "V3.4.3", "CWE-693", f"CSP script-src allows broad sources: {' '.join(broad)}.",
                               "List specific origins, or use nonces or hashes, instead of wildcards or whole schemes.",
                               **at))
    if d.get("object-src", d.get("default-src")) != ["'none'"]:
        out.append(finding("low", "V3.4.3", "CWE-693", "CSP does not set object-src 'none'.",
                           "Add object-src 'none' to block plugins.", **at))
    if d.get("base-uri") not in (["'none'"], ["'self'"]):
        out.append(finding("low", "V3.4.3", "CWE-693", "CSP does not restrict base-uri.",
                           "Add base-uri 'none' (or 'self') so injected <base> tags cannot redirect relative URLs.",
                           **at))
    if "frame-ancestors" not in d or "*" in d["frame-ancestors"]:
        out.append(finding("medium", "V3.4.6", "CWE-1021", "CSP frame-ancestors is missing or allows any origin, so "
                           "other sites can frame the page (clickjacking).",
                           "Add frame-ancestors 'none' (or 'self' / specific origins). X-Frame-Options alone is "
                           "obsolete.", **at))
    if "report-uri" not in d and "report-to" not in d:
        out.append(finding("low", "V3.4.7", "CWE-778", "CSP has no report-uri or report-to, so violations go unseen.",
                           "Add report-to (or report-uri) pointing at an endpoint you monitor.", **at))
    return out


def _cookie(value: str, line: int) -> list[dict]:
    name = value.split("=", 1)[0].strip()
    attrs = {a.split("=", 1)[0].strip().lower() for a in value.split(";")[1:]}
    at = {"line": line, "evidence": "Set-Cookie: " + re.sub(r"^([^=;]*)=[^;]*", r"\1=****", value)}  # never the value
    out = []
    if "secure" not in attrs:
        out.append(finding("medium", "V3.3.1", "CWE-614", "Cookie without the Secure attribute.",
                           "Add Secure so the cookie is only sent over HTTPS.", **at))
    if not name.startswith(("__Host-", "__Secure-")):
        out.append(finding("low", "V3.3.1", "CWE-614", "Cookie name has neither the __Host- nor the __Secure- prefix.",
                           "Rename it with the __Host- prefix (Secure, Path=/, no Domain), or __Secure- if it must be "
                           "shared with subdomains.", **at))
    if "httponly" not in attrs and SESSION_COOKIE.search(name):
        out.append(finding("medium", "V3.3.4", "CWE-1004", "Session or authentication cookie without HttpOnly.",
                           "Add HttpOnly so scripts cannot read the cookie.", **at))
    if "samesite" not in attrs:
        out.append(finding("low", "V3.3.2", "CWE-1275", "Cookie without a SameSite attribute.",
                           "Set SameSite=Lax (or Strict) unless the cookie must be sent on cross-site requests.", **at))
    return out


def _header_findings(headers: Headers, *, tls: bool, html: bool) -> list[dict]:
    def first(name: str) -> tuple[str | None, int | None]:
        return headers[name][0] if name in headers else (None, None)

    out = _csp(headers)
    hsts, line = first("strict-transport-security")
    if tls and hsts is None:
        out.append(finding("medium", "V3.4.1", "CWE-319", "Strict-Transport-Security (HSTS) is not set, so browsers "
                           "may still connect over plain HTTP.", "Send 'Strict-Transport-Security: max-age=31536000; "
                           "includeSubDomains' on every HTTPS response."))
    elif hsts is not None:
        at = {"line": line, "evidence": f"Strict-Transport-Security: {hsts}"}
        m = re.search(r"(?i)max-age\s*=\s*\"?(\d+)", hsts)
        if not m or int(m.group(1)) < ONE_YEAR:
            out.append(finding("medium", "V3.4.1", "CWE-319", "HSTS max-age is shorter than one year.",
                               "Use max-age=31536000 (one year) or more.", **at))
        if "includesubdomains" not in hsts.lower():
            out.append(finding("low", "V3.4.1", "CWE-319", "HSTS does not cover subdomains (includeSubDomains), "
                               "which ASVS level 2 and 3 require.", "Add includeSubDomains once every subdomain "
                               "serves HTTPS.", **at))
    nosniff, line = first("x-content-type-options")
    if (nosniff or "").strip().lower() != "nosniff":
        out.append(finding("low", "V3.4.4", "CWE-693", "X-Content-Type-Options: nosniff is not set.",
                           "Send 'X-Content-Type-Options: nosniff' on every response.", line=line))
    referrer, line = first("referrer-policy")
    if referrer is None or referrer.split(",")[-1].strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
        out.append(finding("low", "V3.4.5", "CWE-200", "Referrer-Policy is missing or sends full URLs to other sites.",
                           "Send 'Referrer-Policy: strict-origin-when-cross-origin' (or no-referrer).", line=line))
    coop, line = first("cross-origin-opener-policy")
    if html and (coop or "").strip().lower() not in ("same-origin", "same-origin-allow-popups"):
        out.append(finding("low", "V3.4.8", "CWE-1022", "HTML response without Cross-Origin-Opener-Policy.",
                           "Send 'Cross-Origin-Opener-Policy: same-origin' (or same-origin-allow-popups).", line=line))
    origin, line = first("access-control-allow-origin")
    if origin is not None:
        at = {"line": line, "evidence": f"Access-Control-Allow-Origin: {origin}"}
        if origin.strip().lower() == "null" or "$http_origin" in origin.lower():
            out.append(finding("high", "V3.4.2", "CWE-942", "CORS allows the 'null' origin or reflects any request "
                               "Origin.", "Echo the Origin only when it is on a fixed allowlist (an nginx map works "
                               "well for this).", **at))
        elif origin.strip() == "*":
            out.append(finding("medium", "V3.4.2", "CWE-942", "CORS allows requests from any origin.",
                               "Allow only specific origins; keep '*' for public, non-sensitive resources.", **at))
    for value, line in headers.get("set-cookie", []):
        out += _cookie(value, line)
    server, line = first("server")
    if server and re.search(r"\d", server):
        out.append(finding("low", "V13.4.6", "CWE-200", "Server header reveals the software version.",
                           "Remove version details from the Server header.", line=line, evidence=f"Server: {server}"))
    for name in VERSION_HEADERS:
        value, line = first(name)
        if value is not None:
            out.append(finding("low", "V13.4.6", "CWE-200", "Response header reveals backend technology or version.",
                               "Remove headers such as X-Powered-By and X-AspNet-Version.", line=line,
                               evidence=f"{name}: {value}"))
    return out


def audit(text: str) -> dict:
    check_input(text, "headers_or_nginx_config")
    if NGINX_SNIFF.search(text):
        headers, findings, tls = _nginx(text)
        findings += _header_findings(headers, tls=tls, html=False)
        return build_report("web", findings, input_type="nginx", headers_found=sorted(headers))
    headers = _parse_headers(text)
    if not headers:
        raise ValueError("No HTTP response headers or nginx directives found. Paste raw headers (e.g. from curl -sI "
                         "https://example.com) or an nginx config.")
    html = "text/html" in (headers.get("content-type", [("", 0)])[0][0]).lower()
    findings = _header_findings(headers, tls=True, html=html)
    return build_report("web", findings, input_type="http_headers", headers_found=sorted(headers))
