# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Static checks on source code mapped to OWASP ASVS 5.0.0: injection, unsafe deserialization, XXE, TLS and JWT
verification, randomness, cryptography, secrets, cookies, CORS, debug settings and sensitive data in logs.

Line-based heuristics: fast and language-agnostic, but blind to data flow. Findings need human review.
"""

import itertools
import re
from typing import NamedTuple

from ..security import KNOWN_SECRETS, check_input
from . import build_report, finding

LANGUAGES = {"python", "javascript", "typescript", "java", "php", "go", "ruby", "csharp", "generic"}
ALIASES = {"py": "python", "js": "javascript", "node": "javascript", "nodejs": "javascript", "jsx": "javascript",
           "ts": "typescript", "tsx": "typescript", "kotlin": "java", "kt": "java", "golang": "go", "rb": "ruby",
           "c#": "csharp", "cs": "csharp", "dotnet": "csharp", ".net": "csharp"}
PY, JS, JAVA, PHP, GO, RUBY, CS = (frozenset({"python"}), frozenset({"javascript", "typescript"}), frozenset({"java"}),
                                   frozenset({"php"}), frozenset({"go"}), frozenset({"ruby"}), frozenset({"csharp"}))
COMMENT = re.compile(r"^\s*(?:#|//|/\*|\*(?:\s|$)|<!--)")
LIT = r"""(?:"[^"\\{}]*"|'[^'\\{}]*')"""          # a plain string literal, no interpolation
LIT_JS = rf"(?:{LIT}|`[^`$\\]*`)"


class Rule(NamedTuple):
    pattern: re.Pattern
    severity: str
    asvs: str
    cwe: str
    description: str
    remediation: str
    languages: frozenset | None = None  # None: every language
    unless: re.Pattern | None = None     # skip the line if this matches
    context: re.Pattern | None = None    # only fire if this also matches


def _rx(pattern: str) -> re.Pattern:
    return re.compile(pattern)


CMD = ("OS command built from a string or run through a shell (command injection risk).",
       ("Run the program directly with a list of arguments and no shell (e.g. subprocess.run([...]) in Python, "
       "execFile or spawn without shell in Node.js, ProcessBuilder with separate arguments in Java), and validate "
       "any user input against an allowlist."))
EVAL = ("Dynamic code execution (eval, exec, new Function or an expression language) on a non-literal value.",
        ("Avoid evaluating code built at runtime. Use a parser for the data format (e.g. json.loads, "
        "ast.literal_eval) or a dispatch table of allowed operations."))
DESER = ("Deserialization that can instantiate arbitrary types (unsafe on untrusted data).",
         ("Use a data-only format such as JSON, or a safe loader (yaml.safe_load, torch.load(..., weights_only=True)), "
         "and restrict allowed types when a typed serializer is unavoidable."))
XSS = ("Untrusted value written into the page as HTML (DOM XSS risk).",
       ("Use textContent or framework data binding for text, or sanitize HTML with a vetted library such as "
       "DOMPurify before inserting it."))
TLS = ("TLS certificate or hostname verification is disabled.",
       ("Keep certificate and hostname verification on. For internal or self-signed certificates, trust that "
       "specific CA (e.g. verify='/path/ca.pem', a custom trust store) instead of disabling checks."))
CORS_ANY = ("CORS allows requests from any origin.",
            ("Allow only the specific origins that need access, from a fixed allowlist. Use '*' only for public, "
            "non-sensitive resources."))
SAFE_HTML = _rx(r"(?i)\b(?:dompurify|sanitize\w*|purify|escape\w*|encode\w*|textContent)\b")
USER_INPUT = (r"(?:\brequest\.(?:args|form|values|GET|POST|FILES|query_params|data|json)|\breq\.(?:query|params|body)"
              r"|\$_(?:GET|POST|REQUEST|COOKIE|FILES)|\bgetParameter\s*\(|\bparams\[|\bc\.(?:Query|Param|PostForm)\s*\()")
FILE_OPS = (r"(?:(?<![.\w])open|send_file|sendFile|res\.download|readFile(?:Sync)?|createReadStream|fopen"
            r"|file_get_contents|readfile|include(?:_once)?|require(?:_once)?|new\s+File(?:InputStream|Reader)?"
            r"|Paths\.get|os\.Open(?:File)?|os\.ReadFile|ioutil\.ReadFile|File\.(?:Open\w*|ReadAll\w*))")
SECURITY_NAME = _rx(r"(?i)token|secret|passw|pwd|otp|nonce|salt|session|\bsid\b|csrf|api_?key|\bkey\b|\biv\b|\bpin\b|reset"
                    r"|verif|auth")

RULES = [
    # ---- injection (V1.2, V1.3)
    Rule(_rx(rf"\bos\.(?:system|popen)\s*\((?!\s*{LIT}\s*\))"), "high", "V1.2.5", "CWE-78", *CMD, PY),
    Rule(_rx(r"\bsubprocess\.\w+\s*\(.*\bshell\s*=\s*True"), "high", "V1.2.5", "CWE-78", *CMD, PY),
    Rule(_rx(rf"(?:\bchild_process\.|(?<![.\w$]))exec(?:Sync)?\s*\((?!\s*{LIT_JS}\s*[,)])"
             r"|\bspawn(?:Sync)?\s*\(.*\bshell\s*:\s*true"), "high", "V1.2.5", "CWE-78", *CMD, JS),
    Rule(_rx(r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\([^)]*\$"), "high", "V1.2.5", "CWE-78", *CMD,
         PHP),
    Rule(_rx(r'\bRuntime\.getRuntime\(\)\.exec\s*\((?!\s*"[^"]*"\s*\))'), "high", "V1.2.5", "CWE-78", *CMD, JAVA),
    Rule(_rx(r'\b(?:exec\.Command|ProcessBuilder|Process\.Start)\s*\(\s*(?:new\s+String\[\]\s*\{\s*)?'
             r'"(?:(?:/bin/)?(?:ba|z)?sh|cmd(?:\.exe)?)"\s*,\s*"(?:-c|/c)\b'), "high", "V1.2.5", "CWE-78", *CMD),
    Rule(_rx(r'\b(?:system|exec|spawn)\s*\(?\s*"[^"]*#\{|`[^`]*#\{|%x[({\[]'), "high", "V1.2.5", "CWE-78", *CMD, RUBY),
    Rule(_rx(rf"(?<![.\w])(?:eval|exec)\s*\((?!\s*{LIT}\s*[,)])"), "high", "V1.3.2", "CWE-95", *EVAL, PY),
    Rule(_rx(rf"(?<![.\w$])eval\s*\((?!\s*{LIT_JS}\s*\))|\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*[\"'`]"),
         "high", "V1.3.2", "CWE-95", *EVAL, JS),
    Rule(_rx(r"(?<![\w>:$])eval\s*\(|\bassert\s*\(\s*\$|\bcreate_function\s*\("), "high", "V1.3.2", "CWE-95", *EVAL,
         PHP),
    Rule(_rx(r"(?<![.\w])eval\s*\(?(?!\s*[\"'])[\w@]"), "high", "V1.3.2", "CWE-95", *EVAL, RUBY),
    Rule(_rx(r'\bparseExpression\s*\((?!\s*"[^"]*"\s*\))|\bScriptEngine\w*\b.*\.eval\s*\('), "high", "V1.3.2", "CWE-95",
         *EVAL, JAVA),
    Rule(_rx(rf"\brender_template_string\s*\((?!\s*{LIT}\s*[,)])|\bjinja2\.Template\s*\((?!\s*{LIT}\s*\))"),
         "high", "V1.3.7", "CWE-1336", "Server-side template built from a non-literal string (template injection risk).",
         "Render fixed template files and pass user data only as template variables (render_template('x.html', "
         "name=name)).", PY),
    Rule(_rx(rf"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)(?!\s*{LIT_JS}\s*;?\s*$)|\bdocument\.write(?:ln)?\s*\((?!\s*{LIT_JS}\s*\))"
             rf"|\.insertAdjacentHTML\s*\(\s*{LIT_JS}\s*,(?!\s*{LIT_JS}\s*\))|\bdangerouslySetInnerHTML\b|\bv-html\s*="
             rf"|\.html\s*\((?!\s*{LIT_JS}\s*\)|\s*\))"), "medium", "V3.2.2", "CWE-79", *XSS, JS, SAFE_HTML),
    Rule(_rx(rf"{FILE_OPS}\s*\(.*{USER_INPUT}"), "high", "V5.3.2", "CWE-22",
         "File path built from request input (path traversal / file inclusion risk).",
         "Map user input to an internal identifier, or reduce it to a bare file name (e.g. secure_filename) and check "
         "the resolved path stays inside the intended directory.",
         unless=_rx(r"(?i)\b(?:secure_filename|basename|realpath|send_from_directory)\b")),
    # ---- deserialization and XML (V1.5)
    Rule(_rx(r"\b(?:c?[Pp]ickle|_pickle|dill|shelve|jsonpickle)\.(?:loads?|Unpickler|decode|open)\s*\(|\bmarshal\.loads?\s*\("
             r"|\byaml\.(?:unsafe_load|full_load)\s*\(|\byaml\.load\s*\((?!.*Loader\s*=\s*(?:yaml\.)?C?SafeLoader)"
             r"|\btorch\.load\s*\((?!.*weights_only\s*=\s*True)"), "high", "V1.5.2", "CWE-502", *DESER, PY),
    Rule(_rx(r"\bnew\s+(?:ObjectInputStream|XMLDecoder)\s*\(|\b(?:enable|activate)DefaultTyping\s*\(|\bnew\s+XStream\s*\(\s*\)"),
         "high", "V1.5.2", "CWE-502", *DESER, JAVA),
    Rule(_rx(r"\bunserialize\s*\((?!.*allowed_classes)"), "high", "V1.5.2", "CWE-502", *DESER, PHP),
    Rule(_rx(r"\bMarshal\.load\s*\(|\b(?:YAML|Psych)\.unsafe_load\s*\("), "high", "V1.5.2", "CWE-502", *DESER, RUBY),
    Rule(_rx(r"\b(?:BinaryFormatter|NetDataContractSerializer|LosFormatter|SoapFormatter)\b"
             r"|\bTypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)"), "high", "V1.5.2", "CWE-502",
         *DESER, CS),
    Rule(_rx(r"""\brequire\s*\(\s*["'](?:node-serialize|serialize-to-js|funcster)["']\s*\)"""), "high", "V1.5.2",
         "CWE-502", *DESER, JS),
    Rule(_rx(r'\bresolve_entities\s*=\s*True|\bno_network\s*=\s*False|feature_external_[gp]es\s*,\s*(?:True|1)\b'
             r'|external-(?:general|parameter)-entities"\s*,\s*true|disallow-doctype-decl"\s*,\s*false'
             r'|setExpandEntityReferences\s*\(\s*true|(?:IS_SUPPORTING_EXTERNAL_ENTITIES|SUPPORT_DTD)\s*,\s*(?:true|Boolean\.TRUE)'
             r'|\bLIBXML_(?:NOENT|DTDLOAD)\b|libxml_disable_entity_loader\s*\(\s*false|DtdProcessing\s*=\s*DtdProcessing\.Parse'
             r'|XmlResolver\s*=\s*new\s+XmlUrlResolver|ProhibitDtd\s*=\s*false|\bnoent\s*:\s*true'),
         "high", "V1.5.1", "CWE-611", "XML parser configured to resolve external entities or DTDs (XXE risk).",
         "Disable DTDs and external entity resolution (or use defusedxml in Python), and keep the parser's secure "
         "defaults."),
    # ---- TLS and tokens (V12.3, V9.1)
    # CERT_NONE only as a client's verify mode: a server's cert_reqs default of CERT_NONE just skips client certs.
    Rule(_rx(r"\bverify\s*=\s*False\b|\b_create_unverified_context\b|\bVERIFY_NONE\b"
             r"|\b(?:verify_mode|cert_reqs)\s*=\s*[\"']?(?:ssl\.)?CERT_NONE"
             r"|\bcheck_hostname\s*=\s*False|\brejectUnauthorized\s*:\s*false"
             r"|NODE_TLS_REJECT_UNAUTHORIZED[\"']?\s*[=:,]\s*[\"']?0|\bInsecureSkipVerify\s*:\s*true"
             r"|\bNoopHostnameVerifier\b|ALLOW_ALL_HOSTNAME_VERIFIER|\bTrustAll\w*|TrustSelfSignedStrategy"
             r"|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)\b|[\"']verify_peer(?:_name)?[\"']\s*=>\s*false"
             r"|ServerCertificate(?:Custom)?ValidationCallback\s*\+?=.*=>\s*true"
             r"|DangerousAcceptAnyServerCertificateValidator|\bcurl\b.*\s(?:-k|--insecure)\b"),
         "high", "V12.3.2", "CWE-295", *TLS, unless=_rx(r"(?i)jwt")),
    Rule(_rx(r"""["']verify_signature["']\s*:\s*False|\bjwt\.decode\s*\(.*\bverify\s*=\s*False|\.parseClaimsJwt\s*\("""
             r"|\.parseUnsecuredClaims\s*\(|\.ParseUnverified\s*\("), "high", "V9.1.1", "CWE-347",
         "JWT accepted without verifying its signature.",
         "Always verify the signature with the issuer's key and an explicit algorithm allowlist before trusting any "
         "claim."),
    Rule(_rx(r"""(?i)\balg(?:orithms?)?["']?\s*[=:]\s*\[?\s*["']none["']"""), "high", "V9.1.2", "CWE-347",
         "JWT 'none' algorithm allowed, so unsigned tokens are accepted.",
         "Allow only the specific signing algorithms you use (e.g. ['RS256']); never 'none'."),
    Rule(_rx(r"\bjwt\.decode\s*\("), "medium", "V9.1.1", "CWE-347",
         "jsonwebtoken's jwt.decode() reads a token without verifying its signature.",
         "Use jwt.verify(token, key, { algorithms: [...] }) before trusting any claim.", JS),
    # ---- randomness (V11.5)
    Rule(_rx(r"\brandom\.(?:random|randint|randrange|choice|choices|getrandbits|sample|uniform|shuffle)\s*\("
             r"|\bMath\.random\s*\(|\bnew\s+Random\s*\(|\b(?:mt_)?rand\s*\(|\blcg_value\s*\(|\buniqid\s*\("
             r"|\brand\.(?:Intn|Int31n?|Int63n?|Uint32|Uint64|Float64|Perm)\s*\(|\bRandom\.rand\b"),
         "medium", "V11.5.1", "CWE-338", "Non-cryptographic random number generator used for a security value.",
         "Use a CSPRNG: secrets.token_urlsafe() in Python, crypto.randomBytes()/crypto.randomUUID() in Node.js, "
         "SecureRandom in Java, random_bytes() in PHP, crypto/rand in Go.", context=SECURITY_NAME),
    # ---- cookies, CORS, debug (V3.3, V3.4, V13.4)
    Rule(_rx(r"\b(?:SESSION|CSRF)_COOKIE_SECURE\s*=\s*False|(?i:\bcookie.*\bsecure\s*[:=]\s*false\b)"),
         "medium", "V3.3.1", "CWE-614", "Cookie configured without the Secure attribute.",
         "Set Secure on every cookie (and prefer the __Host- name prefix) so it is only sent over HTTPS."),
    Rule(_rx(r"\b(?:SESSION|CSRF)_COOKIE_HTTPONLY\s*=\s*False|(?i:\bhttp_?only\s*[:=]\s*false\b)"),
         "medium", "V3.3.4", "CWE-1004", "Cookie configured without the HttpOnly attribute.",
         "Set HttpOnly on session and other cookies that scripts do not need to read."),
    Rule(_rx(r"""Access-Control-Allow-Origin["']?\s*[,:=]\s*["']\*|(?i:\bCORS_(?:ORIGIN_)?ALLOW_ALL(?:_ORIGINS)?\s*=\s*True)"""
             r"""|\bCORS\s*\(\s*app\s*\)|\borigins?\s*[:=]\s*["']\*["']|allowedOrigins?\s*\(\s*"\*"|AllowAnyOrigin\s*\("""
             r"""|@CrossOrigin\s*(?:\(\s*\))?\s*$"""), "medium", "V3.4.2", "CWE-942", *CORS_ANY),
    Rule(_rx(r"""Access-Control-Allow-Origin["']?\s*[,:=]\s*(?:req|request)\.(?:headers?|get_header|getHeader|META)"""
             r"""|Access-Control-Allow-Origin.*HTTP_ORIGIN|\borigin\s*:\s*true\b|Access-Control-Allow-Origin["']?\s*[,:=]\s*["']null"""),
         "high", "V3.4.2", "CWE-942", "CORS reflects the request's Origin (or allows 'null') instead of checking an "
         "allowlist.", "Compare the Origin header against a fixed allowlist and echo it only when it matches."),
    Rule(_rx(r"""\bapp\.run\s*\(.*\bdebug\s*=\s*True|^\s*DEBUG\s*=\s*True\b|\bapp\.debug\s*=\s*True\b"""
             r"""|\bapp\.config\[["']DEBUG["']\]\s*=\s*True|(?i:^\s*(?:FLASK_DEBUG|DJANGO_DEBUG|APP_DEBUG)\s*[=:]\s*["']?(?:1|true|on)\b)"""
             r"""|(?i:\bdisplay_errors["']?\s*[=,]\s*["']?(?:1|on|true)\b)|server\.error\.include-stacktrace\s*[=:]\s*always"""
             r"""|<customErrors\s+mode\s*=\s*"Off\""""), "medium", "V13.4.2", "CWE-489",
         "Debug mode or detailed error output is enabled.",
         "Turn debug mode and stack traces off in production (load the setting from the environment) and return "
         "generic error messages."),
]

# ---- cryptography (V11.3, V11.4, V12.1): needs context, so handled in _crypto()
TRANSPORT = _rx(r"(?i)\b(?:ssl|tls|https|cipher_?suites?|ssl_?ciphers|set_ciphers)\b")
PASSWORD = _rx(r"(?i)passw|pwd|passphrase")
KDF = _rx(r"(?i)bcrypt|scrypt|argon2|pbkdf2|hmac")
FAST_HASH = _rx(r"(?i)(?<![a-z0-9])(?:md5|sha-?(?:1|224|256|384|512)|sha3_\d+)(?![a-z0-9])")
WEAK_HASH = _rx(r"(?i)(?<![a-z0-9])(?:md5|sha-?1)(?![a-z0-9])")
WEAK_CIPHERS = [
    ("Triple DES", _rx(r"(?i)(?<![a-z0-9])(3des|tripledes|triple_des|des-?ede3?|desede)(?![a-z0-9])")),
    ("DES", _rx(r"(?<![A-Za-z0-9])DES(?![A-Za-z0-9])|(?i:(?<![a-z0-9])des(-cbc|-ecb|\.new)\b|['\"]des['\"])")),
    ("RC4", _rx(r"(?i)(?<![a-z0-9])(rc4|arcfour|arc4)(?![a-z0-9])")),
]
# Java's "RSA/ECB/..." is not ECB in practice (one block); "AES/ECB/..." and a bare "AES" (defaults to ECB) are.
ECB = _rx(r"(?i)(?<![a-z0-9])(?<!rsa/)(?:mode_ecb|ecb)(?![a-z0-9])|Cipher\.getInstance\(\s*\"(?:AES|DES|DESede)\"\s*\)")
# Only RSA encryption: PKCS#1 v1.5 signatures (e.g. JWT RS256) are not what V11.3.1 rules out.
RSA_PKCS1 = _rx(r"PKCS1Padding|RSA_PKCS1_PADDING|(?i:crypt).*PKCS1v15|PKCS1v15.*(?i:crypt)")

# ---- secrets (V13.3, V13.2)
SECRET_ASSIGN = re.compile(
    r"(?i)(?P<name>[a-z0-9_.\-]*(?:password|passwd|pwd|passphrase|secret|api[_-]?key|apikey|access[_-]?key"
    r"|private[_-]?key|token|encryption[_-]?key|enc[_-]?key|aes[_-]?key|signing[_-]?key|master[_-]?key)[a-z0-9_]*)"
    r"[\"']?\s*(?::=|=>|[:=])\s*(?P<q>[\"'`])(?P<value>[^\"'`\s]{4,})(?P=q)")
KEY_NAME = _rx(r"(?i)private[_-]?key|encryption[_-]?key|enc[_-]?key|aes[_-]?key|signing[_-]?key|master[_-]?key"
               r"|secret[_-]?key")
PLACEHOLDER = _rx(r"(?i)^(\$\{.*\}|\{\{.*\}\}|<.*>|%\(.*\)s?|x{3,}|\*{3,}|\.{3,}|your[_-].*|.*example.*|"
                  r"dummy|placeholder|redacted|replace[_-]?me|todo|none|null|true|false|undefined)$")
DEFAULT_PASSWORDS = frozenset({"admin", "password", "root", "changeme", "123456", "12345678", "default", "secret",
                               "test", "letmein", "passw0rd", "admin123", "toor"})
CONN_STRING = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s:/@'\"]+:(?P<value>[^\s@/'\"]{3,})@", re.IGNORECASE)

# ---- SQL built from strings (V1.2.4)
SQL_STATEMENT = _rx(r"(?i)\b(select\b.*\bfrom|insert\s+into|update\b.*\bset|delete\s+from)\b")
SQL_BUILT_FROM_STRINGS = [
    _rx(r"""(?i)\bf["'].*\{[^}]+\}"""),                       # Python f-string
    _rx(r"""["'`]\s*\+\s*[\w$(]|[\w)\]]\s*\+\s*["'`]"""),     # "..." + var
    _rx(r"""["']\s*\.\s*\$|\$\w+\s*\.\s*["']"""),             # PHP "..." . $var
    _rx(r"\.format\s*\("),                                   # "...{}".format(var)
    _rx(r"""["']\s*%\s*[\w(]"""),                             # "... %s" % var
    _rx(r"`[^`]*\$\{"),                                       # JS template literal
    _rx(r'\$"[^"]*\{'),                                       # C# interpolated string
    _rx(r"(?i)\b(string\.format|sprintf|fmt\.sprintf)\s*\("),
]
SQL_FIX = {
    "python": "Use parameter binding, e.g. cursor.execute('SELECT ... WHERE id = %s', (user_id,)) or an ORM.",
    "java": "Use PreparedStatement with ? placeholders (or JPA named parameters).",
    "javascript": "Use parameterized queries, e.g. db.query('SELECT ... WHERE id = $1', [id]).",
    "typescript": "Use parameterized queries, e.g. db.query('SELECT ... WHERE id = $1', [id]).",
    "php": "Use PDO prepared statements with bound parameters.",
    "csharp": "Use SqlCommand parameters (cmd.Parameters.AddWithValue) or an ORM.",
    "go": "Pass values as arguments to db.Query/Exec with ? or $1 placeholders.",
    "ruby": "Use bound parameters, e.g. where('id = ?', id), never string interpolation.",
}

# ---- cookies set without flags (V3.3.1, V3.3.4)
COOKIE_CALL = _rx(r"\.set_cookie\s*\(|\bres(?:ponse)?\.cookie\s*\(|\bsetcookie\s*\(|\bcookies\.set\s*\(|\.Cookies\.Append\s*\(")

# ---- sensitive data written to logs (V16.2.5)
LOG_SINK = _rx(r"(?i)\b(log(ger|ging)?|print(f|ln)?|puts|echo|syslog)\b|console\.\w+\(|\.(info|debug|warn|warning|error"
               r"|exception|critical|trace)\(")
SENSITIVE_SINGLE = {"password", "passwd", "pwd", "secret", "token", "apikey", "authorization", "ssn", "cvv", "otp"}
SENSITIVE_PAIRS = {("api", "key"), ("access", "token"), ("refresh", "token"), ("session", "id"), ("card", "number"),
                   ("private", "key"), ("client", "secret")}
MASKED = _rx(r"(?i)(?<!un)mask|redact|hash|\*\*\*|last_?(4|four)|truncat")
IDENT = _rx(r"[A-Za-z_][A-Za-z0-9_]*")
IDENT_PART = _rx(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
STRING = _rx(r"""(["'`])(?:\\.|(?!\1).)*\1""")


def _language(language: str) -> str:
    lang = re.sub(r"[^a-z0-9+#._-]", "", (language or "generic").lower())[:20] or "generic"
    return ALIASES.get(lang, lang)


def _applies(rule: Rule, lang: str) -> bool:
    return rule.languages is None or lang not in LANGUAGES or lang == "generic" or lang in rule.languages


def _sensitive_names(line: str) -> bool:
    """Sensitive identifiers in the code part of the line: string literals are dropped, interpolations kept."""
    code = STRING.sub(lambda m: " ".join(re.findall(r"\{([^{}]*)\}", m.group(0))), line)
    for ident in IDENT.findall(code):
        parts = [p.lower() for p in IDENT_PART.findall(ident)]
        if any(p in SENSITIVE_SINGLE for p in parts) or any(pair in SENSITIVE_PAIRS for pair in itertools.pairwise(parts)):
            return True
    return False


def _call_text(lines: list[str], no: int, start: int) -> str:
    """The call starting at lines[no][start], up to its closing parenthesis (at most 6 lines)."""
    text, depth = "", 0
    for line in lines[no:no + 6]:
        for ch in line[start:]:
            text += ch
            depth += ch == "("
            depth -= ch == ")"
            if depth == 0 and "(" in text:
                return text
        start, text = 0, text + " "
    return text


def _crypto(line: str, no: int) -> list[dict]:
    out = []
    transport = bool(TRANSPORT.search(line))
    if FAST_HASH.search(line) and PASSWORD.search(line) and not KDF.search(line):
        out.append(finding("high", "V11.4.2", "CWE-916", "Password hashed with a fast, general-purpose hash.",
                           "Store passwords with a password hashing function: Argon2id, scrypt, bcrypt or PBKDF2 "
                           "with a high work factor.", line=no, evidence=line))
    elif WEAK_HASH.search(line) and not re.search(r"usedforsecurity\s*=\s*False", line):
        out.append(finding("high", "V12.1.2", "CWE-327", "Weak hash (MD5/SHA-1) in a TLS cipher configuration.",
                           "Allow only TLS 1.2+ AEAD cipher suites (ECDHE with AES-GCM or ChaCha20-Poly1305).",
                           line=no, evidence=line) if transport else
                   finding("medium", "V11.4.1", "CWE-328", "Weak hash function (MD5 or SHA-1).",
                           "Use SHA-256 or stronger for security purposes (HMAC-SHA-256 for integrity with a key). "
                           "If this is a non-security checksum, mark it as such (e.g. usedforsecurity=False).",
                           line=no, evidence=line))
    for name, pattern in WEAK_CIPHERS:
        if pattern.search(line):
            out.append(finding("high", "V12.1.2", "CWE-327", f"Weak cipher in a TLS configuration: {name}.",
                               "Allow only TLS 1.2+ AEAD cipher suites (ECDHE with AES-GCM or ChaCha20-Poly1305).",
                               line=no, evidence=line) if transport else
                       finding("high", "V11.3.2", "CWE-327", f"Weak or deprecated cipher: {name}.",
                               "Use AES-GCM or ChaCha20-Poly1305 (authenticated encryption) from a vetted library.",
                               line=no, evidence=line))
    if ECB.search(line):
        out.append(finding("high", "V11.3.1", "CWE-327", "Block cipher in ECB mode (or a Java default that means ECB).",
                           "Use an authenticated mode such as AES/GCM/NoPadding with a unique nonce per message.",
                           line=no, evidence=line))
    if RSA_PKCS1.search(line):
        out.append(finding("medium", "V11.3.1", "CWE-780", "RSA with PKCS#1 v1.5 padding.",
                           "Use OAEP padding for RSA encryption (and PSS for signatures).", line=no, evidence=line))
    return out


def scan_secrets(lines: list[str]) -> tuple[list[dict], set[str]]:
    """Findings plus the secret values seen, so callers can redact them from every finding's evidence."""
    out, values = [], set()
    for no, line in enumerate(lines, 1):
        for m in SECRET_ASSIGN.finditer(line):
            name, value = m.group("name"), m.group("value")
            # Letters-only values under key/token names are identifiers ("privateKeyUsagePeriod"), not secrets.
            if PLACEHOLDER.match(value) or (value.isalpha() and not PASSWORD.search(name)):
                continue
            values.add(value)
            evidence = line.replace(value, "****")
            if value.lower() in DEFAULT_PASSWORDS:
                out.append(finding("high", "V13.2.3", "CWE-1392", "Default or well-known password hardcoded.",
                                   "Replace default credentials with unique ones, loaded from a secrets manager or "
                                   "the environment at runtime.", line=no, evidence=evidence))
            elif KEY_NAME.search(name):
                out.append(finding("critical", "V13.3.1", "CWE-321", "Cryptographic key hardcoded in source.",
                                   "Move the key to a key vault or KMS, rotate it, and restrict who can read it.",
                                   line=no, evidence=evidence))
            else:
                out.append(finding("high", "V13.3.1", "CWE-798", "Hardcoded credential or secret.",
                                   "Load it from a secrets manager or environment variable, rotate the exposed value, "
                                   "and remove it from version history.", line=no, evidence=evidence))
        for label, pattern, severity in KNOWN_SECRETS:
            for m in pattern.finditer(line):
                values.add(m.group(0))
                out.append(finding(severity, "V13.3.1", "CWE-321" if severity == "critical" else "CWE-798",
                                   f"{label} found in source.",
                                   "Revoke and rotate it, then load it from a secrets manager at runtime.",
                                   line=no, evidence=line.replace(m.group(0), m.group(0)[:4] + "****")))
        for m in CONN_STRING.finditer(line):
            if not PLACEHOLDER.match(m.group("value")):
                values.add(m.group("value"))
                out.append(finding("high", "V13.3.1", "CWE-798", "Password embedded in a connection string.",
                                   "Supply credentials from a secrets manager or environment variable.",
                                   line=no, evidence=line.replace(m.group("value"), "****")))
    return out, values


def redact_secrets(findings: list[dict], values: set[str]) -> list[dict]:
    for f in findings:
        for v in values:
            if "evidence" in f:
                f["evidence"] = f["evidence"].replace(v, "****")
    return findings


def scan(code: str, language: str = "generic") -> dict:
    lines = check_input(code, "code_snippet").splitlines()
    lang = _language(language)
    findings, secret_values = scan_secrets(lines)  # comments too: secrets are often left in them
    for no, line in enumerate(lines, 1):
        if COMMENT.match(line):
            continue
        for rule in RULES:
            if (_applies(rule, lang) and rule.pattern.search(line) and not (rule.unless and rule.unless.search(line))
                    and not (rule.context and not rule.context.search(line))):
                findings.append(finding(rule.severity, rule.asvs, rule.cwe, rule.description, rule.remediation,
                                        line=no, evidence=line))
        findings += _crypto(line, no)
        if SQL_STATEMENT.search(line) and any(p.search(line) for p in SQL_BUILT_FROM_STRINGS):
            findings.append(finding("high", "V1.2.4", "CWE-89", "SQL statement built with string concatenation or "
                                    "formatting (SQL injection risk).",
                                    SQL_FIX.get(lang, "Use parameterized queries or prepared statements; never build "
                                                "SQL from user input."), line=no, evidence=line))
        for m in COOKIE_CALL.finditer(line):
            call = _call_text(lines, no - 1, m.start())
            if "," not in call:  # one argument: a cookie jar (jar.set_cookie(cookie)), not a response cookie
                continue
            if not re.search(r"(?i)\bsecure\b|,\s*true\s*,\s*true\s*\)", call):
                findings.append(finding("medium", "V3.3.1", "CWE-614", "Cookie set without the Secure attribute.",
                                        "Pass secure=True (and the __Host- name prefix where possible) so the cookie "
                                        "is only sent over HTTPS.", line=no, evidence=line))
            if not re.search(r"(?i)\bhttp_?only\b|,\s*true\s*\)\s*;?\s*$", call):
                findings.append(finding("low", "V3.3.4", "CWE-1004", "Cookie set without the HttpOnly attribute.",
                                        "Pass httponly=True unless client-side scripts must read this cookie.",
                                        line=no, evidence=line))
        if LOG_SINK.search(line) and not MASKED.search(line) and _sensitive_names(line):
            findings.append(finding("medium", "V16.2.5", "CWE-532", "Secret or sensitive value appears to be written to "
                                    "a log or console.", "Log only what an investigation needs: drop the value, or "
                                    "log a masked or hashed form.", line=no, evidence=line))
    return build_report("code", redact_secrets(findings, secret_values), language=lang, lines_scanned=len(lines))
