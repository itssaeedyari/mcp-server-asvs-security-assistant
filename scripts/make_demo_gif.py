#!/usr/bin/env python3
# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Render docs/demo.gif, the quick tour at the top of the README (connect, ask, scan, audit).

Usage, from the repository root:  uv run python scripts/make_demo_gif.py [out.gif] [frames_dir]
Needs Pillow (dev extra) and the DejaVu Sans Mono font. Rerun it whenever scanner output, tool counts or setup
commands shown in the tour change.

Tool results in scenes 2-4 come from real calls to the server at render time. Only IDs, levels, CWEs, counts and
our own finding text are shown, never requirement text from the standard (see CONTRIBUTING's content rules).
Pass frames_dir to also save the last frame of each scene as PNG for a visual check.
"""

import asyncio
import re
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw, ImageFont

from asvs_mcp import server
from asvs_mcp.asvs import VERSION, get_asvs

OUT = Path(sys.argv[1] if len(sys.argv) > 1 else "docs/demo.gif")
FRAMES_DIR = Path(sys.argv[2]) if len(sys.argv) > 2 else None

W, H, PAD, TOP, LH, SIZE, BORDER = 960, 560, 22, 96, 22, 15, 2
FONT_DIR = "/usr/share/fonts/truetype/dejavu/"
if not Path(FONT_DIR + "DejaVuSansMono.ttf").is_file():
    sys.exit(f"DejaVu Sans Mono not found in {FONT_DIR}. Install it (e.g. fonts-dejavu) or edit FONT_DIR.")
FONT = ImageFont.truetype(FONT_DIR + "DejaVuSansMono.ttf", SIZE)
BOLD = ImageFont.truetype(FONT_DIR + "DejaVuSansMono-Bold.ttf", SIZE)
BIG = ImageFont.truetype(FONT_DIR + "DejaVuSansMono-Bold.ttf", 22)
CW = FONT.getlength("M")
COLS = int((W - 2 * PAD) / CW)
ROWS = (H - TOP - 12) // LH

C = {"bg": "#0d1117", "bar": "#161b22", "line": "#30363d", "border": "#484f58", "fg": "#c9d1d9", "dim": "#8b949e",
     "white": "#f0f6fc", "green": "#3fb950", "yellow": "#d29922", "orange": "#f0883e", "red": "#f85149",
     "blue": "#58a6ff", "purple": "#bc8cff", "cyan": "#39c5cf"}
SEV = {"critical": "red", "high": "orange", "medium": "yellow", "low": "dim"}

frames: list[Image.Image] = []
durations: list[int] = []
keyframes: list[int] = []
state = {"step": "", "title": "", "lines": [], "cursor": False}


def render() -> Image.Image:
    im = Image.new("RGB", (W, H), C["bg"])
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 36], fill=C["bar"])
    for i, col in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
        d.ellipse([16 + i * 20, 12, 28 + i * 20, 24], fill=col)
    title = "asvs-mcp · quick tour"
    d.text(((W - FONT.getlength(title)) / 2, 9), title, font=FONT, fill=C["dim"])
    if state["step"]:
        pill_w = BOLD.getlength(state["step"]) + 20
        d.rounded_rectangle([PAD, 50, PAD + pill_w, 78], radius=8, fill=C["blue"])
        d.text((PAD + 10, 54), state["step"], font=BOLD, fill=C["bg"])
        d.text((PAD + pill_w + 14, 54), state["title"], font=BOLD, fill=C["white"])
        d.line([PAD, 86, W - PAD, 86], fill=C["line"])
    for row, segments in enumerate(state["lines"][-ROWS:]):
        x, y = PAD, TOP + row * LH
        for text, color, bold in segments:
            d.text((x, y), text, font=BOLD if bold else FONT, fill=C[color])
            x += len(text) * CW
        if state["cursor"] and row == len(state["lines"][-ROWS:]) - 1:
            d.rectangle([x + 1, y + 2, x + CW - 1, y + LH - 4], fill=C["fg"])
    # Frame around the content area so the dark image has an edge on dark pages: top edge under the title bar.
    for box in ([0, 36, W - 1, 36 + BORDER - 1], [0, 36, BORDER - 1, H - 1], [W - BORDER, 36, W - 1, H - 1],
                [0, H - BORDER, W - 1, H - 1]):
        d.rectangle(box, fill=C["border"])
    return im


def frame(ms: int, key: bool = False) -> None:
    frames.append(render())
    durations.append(ms)
    if key:
        keyframes.append(len(frames) - 1)


def seg(text: str, color: str = "fg", bold: bool = False) -> tuple:
    return (text, color, bold)


def out(*segments, ms: int = 110) -> None:
    line = [s if isinstance(s, tuple) else seg(s) for s in segments]
    assert sum(len(s[0]) for s in line) <= COLS, f"line too long: {''.join(s[0] for s in line)}"
    state["lines"].append(line)
    frame(ms)


def typed(prefix: list[tuple], text: str, color: str = "white", step: int = 3, after: int = 350) -> None:
    assert sum(len(s[0]) for s in prefix) + len(text) <= COLS, f"line too long: {text}"
    state["lines"].append(list(prefix))
    state["cursor"] = True
    for i in range(step, len(text) + step, step):
        state["lines"][-1] = [*prefix, seg(text[:i], color)]
        frame(40)
    state["cursor"] = False
    frame(after)


def cmd(text: str) -> None:
    typed([seg("$ ", "green", True)], text)


def you(text: str) -> None:
    typed([seg("You  ", "purple", True)], text, step=4, after=450)


def tool(name: str, args: str = "", note: str = "") -> None:
    out(seg("  ● ", "blue"), seg(name, "blue", True), seg(args, "dim"), seg(note, "dim"), ms=260)


def scene(step: str, title: str) -> None:
    state.update(step=step, title=title, lines=[], cursor=False)
    frame(500)


def hold(ms: int = 2000) -> None:
    frame(ms, key=True)


def finding_row(f: dict) -> None:
    width = 62
    desc = f["issue_description"]
    desc = desc if len(desc) <= width else desc[: width - 1] + "…"
    out(seg("      " + f["severity"].ljust(9), SEV[f["severity"]], True),
        seg(f["asvs_requirement_id"].ljust(9), "purple", True), seg(f"L{f['asvs_level']}".ljust(4), "dim"),
        seg(f["cwe"].ljust(10), "cyan"), seg(desc), ms=130)


def chapter_id(name: str) -> str:
    return name.split()[0]  # "V3 Web Frontend Security" -> "V3": IDs only, no text from the standard


# ------------------------------------------------------------------ live data (real tool calls)
asvs = get_asvs()
QUESTION = "How do we prevent SQL injection?"
search = server.search_asvs_requirements(QUESTION, limit=3)
assert search["results"][0]["id"] == "V1.2.4", search
checklist = server.generate_asvs_checklist(1)
l1_total = int(re.search(r"\*\*(\d+) requirements\*\*", checklist).group(1))
l1_chapters = sum(ln.startswith("## V") for ln in checklist.splitlines())
mapping = server.get_pci_dss_mapping("8.3.6")
CODE = '''import hashlib, jwt, pickle, random, requests, subprocess
def handle(req):
    user = pickle.loads(req.body)
    subprocess.run("convert " + req.args["file"], shell=True)
    token = str(random.random())
    pw_hash = hashlib.md5(req.form["password"].encode()).hexdigest()
    claims = jwt.decode(req.headers["Authorization"], options={"verify_signature": False})
    requests.get(req.args["url"], verify=False)
    cur.execute(f"SELECT * FROM users WHERE id = {req.args['id']}")'''
code = server.scan_code_for_security_issues(CODE, "python")
HEADERS = ("HTTP/1.1 200 OK\nServer: nginx/1.18.0\nX-Powered-By: Express\nSet-Cookie: session=abc123; Path=/\n"
           "Access-Control-Allow-Origin: *\nContent-Type: text/html")
headers = server.audit_http_security_headers(HEADERS)
FILES = {  # small synthetic project
    "app/views.py": 'import pickle, yaml\ndef load(req):\n    return pickle.loads(req.body)\n'
                    'cfg = yaml.load(open("c.yml"))\nDEBUG = True\n',
    "app/auth.js": 'const jwt = require("jsonwebtoken");\nconst c = jwt.decode(token);\n'
                   'el.innerHTML = req.query.name;\nres.cookie("session", id);\n',
    "nginx.conf": "server {\n  listen 80;\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n  autoindex on;\n}\n",
}
with tempfile.TemporaryDirectory() as tmp:
    app = Path(tmp) / "my-app"
    for rel, text in FILES.items():
        (app / rel).parent.mkdir(parents=True, exist_ok=True)
        (app / rel).write_text(text)
    repo = server.audit_directory(str(app))

# ------------------------------------------------------------------ scenes
scene("1/4", "Install and connect: the standard is bundled")
out(seg(f"# You need uv. OWASP ASVS {VERSION} ships with the server, so there is nothing to download or build.", "dim"),
    ms=900)
out(seg("# Claude Code:", "dim"), ms=300)
cmd("claude mcp add asvs -- uvx mcp-server-asvs-security-assistant")
out("")
out(seg("# Claude Desktop, Cursor, VS Code: add it to the MCP config (ready-made files in examples/)", "dim"), ms=500)
for line in ('{', '  "mcpServers": {', '    "asvs": {', '      "command": "uvx",',
             '      "args": ["mcp-server-asvs-security-assistant"]', '    }', '  }', '}'):
    out(seg(line, "cyan"), ms=70)
out("")
out(seg(f"asvs-mcp: loaded {len(asvs.records)} OWASP ASVS {VERSION} requirements (bundled); search: BM25", "dim"),
    ms=300)
out(seg("✓ ", "green", True),
    seg(f"{len(asyncio.run(server.mcp.list_tools()))} tools · 2 resources · 2 prompts", "white", True),
    "  over stdio, read-only, offline", ms=1100)
hold(2600)

scene("2/4", "Ask about the standard in plain language")
you(QUESTION)
tool("search_asvs_requirements", "", "   BM25")
for r in search["results"]:
    pci = f"PCI DSS {', '.join(r['pci_dss_ids'])}" if r.get("pci_dss_ids") else ""
    out(seg("      " + r["id"].ljust(9), "purple", True), seg(f"L{r['level']}   ", "fg"),
        seg(f"score {r['score']:<8.2f}", "dim"), seg(pci, "cyan"), ms=140)
out(seg(f"      (requirement text comes from the bundled OWASP ASVS {VERSION}, CC BY-SA 4.0)", "dim"), ms=1300)
out("")
you("What does level 1 require?")
tool("generate_asvs_checklist", "(level=1)")
out(seg(f"      {l1_total} requirements in {l1_chapters} chapters", "white", True),
    seg(" · grouped by section, with PCI DSS IDs, ready to tick off", "fg"), ms=1300)
out("")
you("Which ASVS requirements help with PCI DSS 8.3.6?")
tool("get_pci_dss_mapping", '("8.3.6")')
out(seg("      " + " · ".join(mapping["mapped_pci_dss_controls"]["8.3.6"]), "purple", True), ms=300)
for note in mapping.get("notes", []):
    out(seg(f"      {note['kind']}: ", "yellow", True), seg(", ".join(note["asvs"]), "purple", True),
        seg("  the note says how to meet both standards", "dim"), ms=300)
hold(2800)

scene("3/4", "Scan code and HTTP headers")
you("Review this request handler for security issues")
out(seg("      " + "severity".ljust(9) + "ASVS".ljust(9) + "L".ljust(4) + "CWE".ljust(10) + "finding", "dim"), ms=200)
tool("scan_code_for_security_issues", "  python")
for f in code["findings"]:
    finding_row(f)
pci_ids = sorted({p for f in code["findings"] for p in f.get("pci_dss_ids", [])}, key=lambda i: [int(x) for x in i.split(".")])
out(seg("      these findings also carry PCI DSS IDs: ", "dim"), seg(" · ".join(pci_ids), "cyan"), ms=200)
frame(1900)
out("")
you("Check these response headers")
tool("audit_http_security_headers")
sev = headers["summary"]["by_severity"]
out(seg(f"      {headers['summary']['total']} findings:  ", "fg"), seg(f"{sev['medium']} medium", "yellow", True), "  ",
    seg(f"{sev['low']} low", "dim", True), seg("   HSTS, CSP, frame-ancestors, cookies, CORS, versions", "dim"))
for f in headers["findings"][:3]:
    finding_row(f)
hold(2800)

scene("4/4", "Audit a whole project, together with PCI DSS")
you("Check ./my-app against OWASP ASVS")
tool("audit_directory", '("./my-app")')
s = repo["summary"]
sev = s["by_severity"]
out(seg(f"      {repo['files']['scanned']} files scanned · {s['total']} findings:  ", "fg"),
    seg(f"{sev['high']} high", "orange", True), "  ", seg(f"{sev['medium']} medium", "yellow", True), "  ",
    seg(f"{sev['low']} low", "dim", True), ms=200)
out(seg("      by level:    ", "dim"), seg(" · ".join(f"{k} {v}" for k, v in s["by_level"].items()), "fg"), ms=200)
out(seg("      by chapter:  ", "dim"), seg(" · ".join(f"{chapter_id(k)} {v}" for k, v in s["by_chapter"].items()), "fg"),
    ms=200)
out(seg("      by PCI DSS:  ", "dim"), seg(" · ".join(f"{k} {v}" for k, v in s["by_pci_dss_requirement"].items()), "cyan"),
    ms=200)
out(seg("      grouped by ASVS requirement, with file paths and line numbers", "dim"), ms=1500)
out("")
out(seg("# With the PCI DSS compliance assistant connected as well:", "dim"), ms=400)
you("Run a combined OWASP ASVS and PCI DSS review of ./my-app")
tool("unified_compliance_review_prompt", '("./my-app")')
out(seg("      runs both servers' audit_directory, merges findings on the same line", "fg"), ms=200)
out(seg("      one table: ", "fg"), seg("PCI DSS", "cyan", True), " · ", seg("ASVS", "purple", True), " · ",
    seg("CWE", "cyan"), seg("   plus card data checks that only the PCI DSS server runs", "dim"))
hold(3400)

# end card
state.update(step="", title="", lines=[], cursor=False)
card = render()
d = ImageDraw.Draw(card)
rows = [("mcp-server-asvs-security-assistant", BIG, "white"),
        ("", FONT, "fg"),
        (f"Read-only · offline · OWASP ASVS {VERSION} bundled, nothing to build", FONT, "fg"),
        ("Findings name the ASVS requirement, level, CWE and related PCI DSS IDs", FONT, "fg"),
        ("Pairs with the PCI DSS compliance assistant: one review, both IDs", FONT, "fg"),
        ("", FONT, "fg"),
        ("Independent community tool. Not affiliated with the OWASP Foundation.", FONT, "dim"),
        ("Supports security work; not an ASVS verification or certification.", FONT, "dim"),
        ("", FONT, "fg"),
        ("github.com/itssaeedyari/mcp-server-asvs-security-assistant", BOLD, "blue")]
y = 140
for text, font, color in rows:
    d.text(((W - font.getlength(text)) / 2, y), text, font=font, fill=C[color])
    y += 40 if font is BIG else 30
frames.append(card)
durations.append(4500)
keyframes.append(len(frames) - 1)

# ------------------------------------------------------------------ encode with one shared palette
sample = Image.new("RGB", (W, H * len(keyframes)))
for i, k in enumerate(keyframes):
    sample.paste(frames[k], (0, i * H))
# MAXCOVERAGE keeps accent colors that cover few pixels (the purple "You", yellow notes); median cut drops them.
palette = sample.quantize(colors=255, method=Image.Quantize.MAXCOVERAGE, dither=Image.Dither.NONE)
encoded = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
worst = max(max(ch.getextrema()[1] for ch in ImageChops.difference(encoded[k].convert("RGB"), frames[k]).split())
            for k in keyframes)
print(f"worst palette error on key frames: {worst}/255 per channel")
OUT.parent.mkdir(parents=True, exist_ok=True)
encoded[0].save(OUT, save_all=True, append_images=encoded[1:], duration=durations, loop=0, disposal=1)
if FRAMES_DIR:
    FRAMES_DIR.mkdir(parents=True, exist_ok=True)
    for i, k in enumerate(keyframes, 1):
        frames[k].save(FRAMES_DIR / f"scene{i}.png")
print(f"{OUT}: {len(frames)} frames, {sum(durations) / 1000:.1f}s, {OUT.stat().st_size / 1024:.0f} KB, "
      f"{COLS} cols x {ROWS} rows")
