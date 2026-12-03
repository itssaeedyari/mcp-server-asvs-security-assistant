# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Code scanner: each rule fires on a vulnerable line, stays quiet on the safe form, and never echoes secrets, in
the lean result or the detailed one. All secrets and card numbers here are fake."""

import json
import re
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from asvs_mcp import server
from asvs_mcp.asvs import get_asvs
from asvs_mcp.security import MAX_INPUT_CHARS, luhn_valid

from .conftest import ASVS, asvs_id

REQUIRED_KEYS = {"severity", "asvs_requirement_id", "asvs_level", "cwe", "issue_description", "remediation_step"}


def scan(code: str, language: str = "generic", detail: bool = True) -> dict:
    return json.loads(server.scan_code_for_security_issues(code, language, detail))


def ids(code: str, language: str = "generic") -> list[str]:
    """The requirement IDs found, checked to be the same in the lean result and the detailed report."""
    report = scan(code, language)
    assert all(REQUIRED_KEYS <= f.keys() for f in report["findings"])
    found = [f["asvs_requirement_id"] for f in report["findings"]]
    assert {f["id"] for f in scan(code, language, detail=False)["findings"]} == set(found)
    return found


@pytest.mark.parametrize(("language", "line", "expected"), [
    # injection
    ("python", 'cur.execute(f"SELECT * FROM users WHERE id = {uid}")', "V1.2.4"),
    ("javascript", 'db.query("DELETE FROM t WHERE id=" + req.params.id)', "V1.2.4"),
    ("python", 'os.system("ping " + host)', "V1.2.5"),
    ("python", "subprocess.run(cmd, shell=True)", "V1.2.5"),
    ("javascript", "exec(`convert ${file} out.png`)", "V1.2.5"),
    ("php", 'system("ls " . $_GET["dir"]);', "V1.2.5"),
    ("java", "Runtime.getRuntime().exec(cmd + arg);", "V1.2.5"),
    ("go", 'exec.Command("sh", "-c", userCmd)', "V1.2.5"),
    ("ruby", 'system("tar xf #{params[:file]}")', "V1.2.5"),
    ("python", "result = eval(expression)", "V1.3.2"),
    ("javascript", "const fn = new Function(body)", "V1.3.2"),
    ("java", "parser.parseExpression(input).getValue()", "V1.3.2"),
    ("python", 'return render_template_string(f"Hello {name}")', "V1.3.7"),
    ("javascript", "el.innerHTML = comment.body", "V3.2.2"),
    ("typescript", "<div dangerouslySetInnerHTML={{ __html: post.html }} />", "V3.2.2"),
    ("python", 'return open(request.args["file"]).read()', "V5.3.2"),
    ("php", 'include($_GET["page"]);', "V5.3.2"),
    # deserialization and XML
    ("python", "obj = pickle.loads(blob)", "V1.5.2"),
    ("python", "cfg = yaml.load(stream)", "V1.5.2"),
    ("java", "ObjectInputStream in = new ObjectInputStream(socket.getInputStream());", "V1.5.2"),
    ("php", '$u = unserialize($_COOKIE["u"]);', "V1.5.2"),
    ("csharp", "var f = new BinaryFormatter();", "V1.5.2"),
    ("python", "parser = etree.XMLParser(resolve_entities=True)", "V1.5.1"),
    ("java", 'dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);', "V1.5.1"),
    # TLS and tokens
    ("python", "requests.get(url, verify=False)", "V12.3.2"),
    ("python", "ctx.verify_mode = ssl.CERT_NONE", "V12.3.2"),
    ("python", "ciphertext = public_key.encrypt(data, padding.PKCS1v15())", "V11.3.1"),
    ("javascript", "https.request({ host, rejectUnauthorized: false })", "V12.3.2"),
    ("go", "cfg := &tls.Config{InsecureSkipVerify: true}", "V12.3.2"),
    ("php", "curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);", "V12.3.2"),
    ("python", 'jwt.decode(tok, options={"verify_signature": False})', "V9.1.1"),
    ("javascript", "const claims = jwt.decode(token)", "V9.1.1"),
    ("python", 'jwt.decode(tok, key, algorithms=["none"])', "V9.1.2"),
    # randomness and cryptography
    ("python", "reset_token = random.randint(100000, 999999)", "V11.5.1"),
    ("javascript", "const sessionId = Math.random().toString(36)", "V11.5.1"),
    ("python", "digest = hashlib.md5(data).hexdigest()", "V11.4.1"),
    ("python", "stored = hashlib.sha256(password.encode()).hexdigest()", "V11.4.2"),
    ("python", "cipher = AES.new(key, AES.MODE_ECB)", "V11.3.1"),
    ("java", 'Cipher c = Cipher.getInstance("AES");', "V11.3.1"),
    ("java", 'Cipher.getInstance("DESede/CBC/PKCS5Padding")', "V11.3.2"),
    ("python", 'ctx.set_ciphers("RC4-SHA")', "V12.1.2"),
    # cookies, CORS, debug, logging
    ("python", 'resp.set_cookie("session", sid)', "V3.3.1"),
    ("python", "SESSION_COOKIE_SECURE = False", "V3.3.1"),
    ("python", "SESSION_COOKIE_HTTPONLY = False", "V3.3.4"),
    ("python", "CORS(app)", "V3.4.2"),
    ("javascript", "app.use(cors({ origin: true, credentials: true }))", "V3.4.2"),
    ("python", "app.run(host='0.0.0.0', debug=True)", "V13.4.2"),
    ("python", "DEBUG = True", "V13.4.2"),
    ("python", 'logger.info("login for %s with %s", user, password)', "V16.2.5"),
    ("javascript", "console.log(`token=${accessToken}`)", "V16.2.5"),
])
def test_rule_fires(language, line, expected):
    assert asvs_id(expected) in ids(line, language)


@pytest.mark.parametrize(("language", "line"), [
    ("python", 'cur.execute("SELECT * FROM users WHERE id = %s", (uid,))'),
    ("python", 'subprocess.run(["convert", path, "out.png"])'),
    ("python", 'os.system("make clean")'),
    ("python", "model.eval()"),
    ("python", "value = ast.literal_eval(text)"),
    ("javascript", "const m = /a(b)/.exec(input)"),
    ("javascript", 'el.innerHTML = "";'),
    ("javascript", "if (el.innerHTML == prev) return"),
    ("javascript", "el.innerHTML = DOMPurify.sanitize(html)"),
    ("python", 'return render_template("index.html", name=name)'),
    ("python", 'return send_from_directory(UPLOADS, request.args["file"])'),
    ("python", "cfg = yaml.load(stream, Loader=yaml.SafeLoader)"),
    ("python", "state = torch.load(path, weights_only=True)"),
    ("python", "requests.get(url, verify='/etc/ssl/internal-ca.pem')"),
    ("python", 'jwt.decode(tok, key, algorithms=["RS256"])'),
    ("python", "delay = random.uniform(0.1, 0.5)"),
    ("python", "token = secrets.token_urlsafe(32)"),
    ("python", "etag = hashlib.md5(body, usedforsecurity=False).hexdigest()"),
    ("python", 'hashed = hashlib.pbkdf2_hmac("sha256", password, salt, 600_000)'),
    ("java", 'Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")'),
    ("python", 'resp.set_cookie("session", sid, secure=True, httponly=True, samesite="Lax")'),
    ("python", 'logger.info("password reset requested for %s", user)'),
    ("python", 'logger.info("token %s", mask(token))'),
    ("python", "DEBUG = os.environ.get('DEBUG') == '1'"),
    ("python", "# eval(user_input) was removed in 2.0"),
    ("python", "jar.set_cookie(cookie)"),
    ("python", "ssl_cert_reqs: int = ssl.CERT_NONE,"),
    ("python", "signature = key.sign(msg, padding.PKCS1v15(), hashes.SHA256())"),
    ("python", 'OIDS = {PRIVATE_KEY_USAGE_PERIOD: "privateKeyUsagePeriod"}'),
])
def test_safe_code_is_quiet(language, line):
    assert ids(line, language) == []


def test_multiline_cookie_call_sees_its_flags():
    code = 'response.set_cookie(\n    "session",\n    sid,\n    secure=True,\n    httponly=True,\n)'
    assert ids(code, "python") == []


def test_findings_carry_level_and_cwe_from_the_standard():
    f = scan('cur.execute("DELETE FROM t WHERE id=" + uid)', "python")["findings"][0]
    assert (f["asvs_requirement_id"], f["asvs_level"], f["cwe"]) == (asvs_id("V1.2.4"), 1, "CWE-89")
    assert "%s" in f["remediation_step"] and f["evidence"].startswith("<scanned_artifact>")


def test_secrets_are_flagged_and_redacted():
    code = '''DB_PASSWORD = "S3cr3t-Pa55word!"
AES_KEY = "0123456789abcdef0123456789abcdef"
aws_key = "AKIAIOSFODNN7EXAMPLE"
url = "postgres://app:hunter2hunter2@db:5432/pay"
-----BEGIN RSA PRIVATE KEY-----
admin_password = "admin"'''
    report = scan(code)
    found = {(f["asvs_requirement_id"], f["severity"]) for f in report["findings"]}
    assert {(asvs_id("V13.3.1"), "high"), (asvs_id("V13.3.1"), "critical"), (asvs_id("V13.2.3"), "high")} <= found
    out = json.dumps(report) + server.scan_code_for_security_issues(code)
    for secret in ("S3cr3t-Pa55word!", "0123456789abcdef0123456789abcdef", "AKIAIOSFODNN7EXAMPLE", "hunter2hunter2"):
        assert secret not in out


def test_placeholders_and_environment_are_not_secrets():
    code = 'password = os.environ["DB_PASSWORD"]\napi_key = "${API_KEY}"\ntoken = "<your-token>"'
    assert ids(code, "python") == []


def test_card_numbers_never_leave_the_server():
    pan = next("453201511283036" + d for d in "0123456789" if luhn_valid("453201511283036" + d))
    code = f'logger.info("card {pan} token=%s", token)'
    detailed = server.scan_code_for_security_issues(code, "python", detail=True)
    assert pan not in detailed and f"{pan[:6]}******{pan[-4:]}" in detailed
    assert pan[:6] not in server.scan_code_for_security_issues(code, "python")  # lean: no part of the input at all


def test_language_aliases_and_unknown_languages():
    assert scan("x = 1", "py")["language"] == "python"
    assert asvs_id("V1.3.2") in ids("eval(x)", "elixir")  # unknown language: every rule applies


def test_input_limits():
    with pytest.raises(ToolError, match="empty"):
        server.scan_code_for_security_issues("   ")
    with pytest.raises(ToolError, match="limit"):
        server.scan_code_for_security_issues("x" * (MAX_INPUT_CHARS + 1))


def test_every_rule_uses_a_real_asvs_id_and_cwe():
    src = "".join(p.read_text() for p in (Path(server.__file__).parent / "scanners").glob("*.py"))
    asvs_ids = set(re.findall(r'"(V\d+\.\d+\.\d+)"', src))
    assert asvs_ids and {ASVS + i for i in asvs_ids} <= set(get_asvs().by_id)
    assert all(re.fullmatch(r"CWE-\d+", c) for c in re.findall(r'"(CWE-[^"]*)"', src))
