# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""The bundled OWASP ASVS 5.0.0 requirements (CC BY-SA 4.0): load, look up and search them.

Every ID is canonical from load on: 'ASVS-5.0.0:V6.2.1', so an ID always names its standard and version.

Search answers an explicit requirement or CWE ID straight from memory. Anything else is BM25 (rank_bm25) over
requirement text, section and chapter names and the mapped CWE, with common security acronyms expanded into the words
the standard uses.
"""

import csv
import io
import json
import re
from functools import lru_cache
from importlib.resources import files

import numpy as np
from rank_bm25 import BM25Okapi

from .pci_dss import get_mapping

VERSION = "5.0.0"
CSV_FILE = f"OWASP_Application_Security_Verification_Standard_{VERSION}_en.csv"
LEVELS = (1, 2, 3)
PREFIX = f"ASVS-{VERSION}:"
ASVS_ID = re.compile(rf"(?i)^\s*(?:asvs(?:-{re.escape(VERSION)}:)?\s*)?v?(\d{{1,2}}(?:\.\d{{1,2}}){{0,2}})\s*$")
OTHER_VERSION = re.compile(r"(?i)\basvs-(\d+(?:\.\d+)*):")
# IDs written inside a search query: a requirement, section or chapter ID or a CWE. Without its prefix an ID needs
# the capital V the standard prints, so a software version such as 'jQuery v3.2.1' stays a keyword search.
ID_IN_QUERY = re.compile(r"\b(?i:asvs)-[\d.]+:[vV]\d{1,2}(?:\.\d{1,2}){0,2}\b|\bV\d{1,2}(?:\.\d{1,2}){0,2}\b"
                         r"|\b(?i:cwe)-\d+\b")
TOKEN = re.compile(r"[a-z0-9]+(?:[.\-][a-z0-9]+)*")
STOPWORDS = frozenset({"a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does", "for", "from", "how",
                       "i", "in", "is", "it", "my", "of", "on", "or", "should", "that", "the", "this", "to", "we",
                       "what", "when", "which", "with", "all", "any", "verify"})
# Acronyms people type, expanded to words ASVS uses. Expansion terms count half so they cannot outweigh the query.
ACRONYMS = {
    "xss": "output encoding html javascript content-security-policy", "sqli": "sql injection parameterized queries",
    "ssti": "template injection", "rce": "code execution eval", "csp": "content-security-policy",
    "sri": "subresource integrity", "mfa": "multi-factor authentication", "2fa": "multi-factor authentication",
    "otp": "one-time password", "dos": "denial of service", "ssl": "tls", "pii": "sensitive data privacy",
    "pan": "credit card number", "rbac": "authorization permissions", "jwt": "self-contained token",
}
EXPANSION_WEIGHT = 0.5
SUMMARY_CHARS = 200
TITLE_CHARS = 80
SEARCH_LIMIT = 50  # short matches are cheap, and a question about a whole topic needs every one of them
MIN_SCORE = 0.45  # of the best match's score
MARKDOWN_ESCAPE = re.compile(r"\\([_*])")  # the official CSV keeps a few Markdown escapes, e.g. '\__Host-'
# OWASP's own mapping files (CC BY-SA 4.0, unmodified), keyed by the 5.0 pre-release ("bleeding edge") IDs.
BE_ID_MAP_FILE = "mapping_v5.0.be_to_v5.0.0.yml"
CWE_FILE = "v5.0.be_cwe_mapping.json"
NIST_FILE = "nist.md"
BE_ID_LINE = re.compile(r"(?m)^v5\.0\.be-([\d.]+): v5\.0\.0-([\d.]+)$")
NIST_ROW = re.compile(r"(?m)^\| \*\*([\d.]+)\*\* \| ([^|]*\S) \|")  # rows with an empty second cell have no mapping


def stem(t: str) -> str:
    """Light suffix stripping so 'stored', 'store' and 'storing' match: -ing/-ed, plurals, then a final -e."""
    if len(t) <= 3 or not t.isalpha():
        return t  # short words, IDs and hyphenated terms ('content-security-policy') stay as they are
    for suffix in ("ing", "ed"):
        if t.endswith(suffix) and len(t) - len(suffix) >= 4:
            t = t[:-len(suffix)]
            if t[-1] == t[-2] and t[-1] not in "lsz":  # logged -> log, embedded -> embed
                t = t[:-1]
            break
    else:
        if t.endswith("es") and t[-3] in "sxz":  # processes -> process
            t = t[:-2]
        elif t.endswith("s") and not t.endswith("ss"):
            t = t[:-1]
    return t[:-1] if len(t) > 4 and t.endswith("e") else t


def tokens(text: str) -> list[str]:
    return [stem(t) for t in TOKEN.findall((text or "").lower()) if t not in STOPWORDS]


def normalize_id(text: str) -> str:
    """'1.2.4', 'v1.2.4', 'ASVS V1.2.4' or 'asvs-5.0.0:v1.2.4' -> 'ASVS-5.0.0:V1.2.4'; also sections ('V1.2') and
    chapters ('V1'). An ID that names another ASVS version is refused: the numbering differs between versions."""
    other = OTHER_VERSION.search(text or "")
    if other and other.group(1) != VERSION:
        raise ValueError(f"'{text}' is an ASVS {other.group(1)} ID. This server holds ASVS {VERSION}, whose IDs differ.")
    m = ASVS_ID.match(text or "")
    if not m:
        raise ValueError(f"'{text}' is not an ASVS ID (expected e.g. 'V1.2.4', 'V1.2' or 'V1').")
    return f"{PREFIX}V{m.group(1)}"


def id_key(asvs_id: str) -> tuple[int, ...]:
    return tuple(int(p) for p in asvs_id.rpartition("V")[2].split("."))


def check_level(level: int) -> int:
    if level not in LEVELS:
        raise ValueError("level must be 1, 2 or 3 (the ASVS verification level).")
    return level


def shorten(text: str, limit: int = SUMMARY_CHARS) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def compact(payload) -> str:
    """JSON without spaces, as the search and scan tools send it: whitespace costs tokens."""
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def official_mappings() -> tuple[dict[str, str], dict[str, list[str]]]:
    """CWE and NIST SP 800-63B (revision 3) sections per ASVS 5.0.0 ID, from OWASP's own files.

    OWASP took both out of the standard before 5.0.0 and kept exports keyed by the pre-release IDs; its ID mapping
    file carries them over to 5.0.0 IDs. Requirements written after the exports have no mapping, and exports for
    requirements that 5.0.0 dropped are ignored."""
    data = files("asvs_mcp") / "data"
    final = {be: f"{PREFIX}V{rid}" for be, rid in BE_ID_LINE.findall((data / BE_ID_MAP_FILE).read_text(encoding="utf-8"))}
    cwe = {}
    for be_id, number in json.loads((data / CWE_FILE).read_text(encoding="utf-8")).items():
        if rid := final.get(be_id.removeprefix("v5.0.be-")):
            cwe[rid] = f"CWE-{number}"
    nist = {final[be]: re.split(r"\s*[,/]\s*", sections)
            for be, sections in NIST_ROW.findall((data / NIST_FILE).read_text(encoding="utf-8")) if be in final}
    return cwe, nist


class Asvs:
    def __init__(self, rows: list[dict], cwe: dict[str, str], nist: dict[str, list[str]]):
        self.records = sorted(({"id": PREFIX + r["req_id"], "chapter_id": PREFIX + r["chapter_id"],
                                "chapter": r["chapter_name"], "section_id": PREFIX + r["section_id"],
                                "section": r["section_name"],
                                "requirement": MARKDOWN_ESCAPE.sub(r"\1", r["req_description"]),
                                "level": int(r["L"])} for r in rows), key=lambda r: id_key(r["id"]))
        for r in self.records:
            if r["id"] in cwe:
                r["cwe"] = cwe[r["id"]]
            if r["id"] in nist:
                r["nist_800_63b"] = nist[r["id"]]
        self.by_id = {r["id"]: r for r in self.records}
        self.chapters = {r["chapter_id"]: r["chapter"] for r in self.records}
        self.sections = {r["section_id"]: r["section"] for r in self.records}
        self.by_cwe: dict[str, list[dict]] = {}
        for r in self.records:
            if "cwe" in r:
                self.by_cwe.setdefault(r["cwe"], []).append(r)
        # The ID is indexed without its prefix: a token every requirement shares would tell them apart by nothing.
        self.bm25 = BM25Okapi([tokens(f"{r['id'].removeprefix(PREFIX)} {r['section']} {r['section']} {r['chapter']} "
                                      f"{r['requirement']} {r.get('cwe', '')}") for r in self.records])

    def descendants(self, prefix: str) -> list[dict]:
        return [r for r in self.records if r["id"].startswith(prefix + ".")]

    def summary(self, r: dict) -> dict:
        s = {"id": r["id"], "section": r["section"], "level": r["level"], "requirement": shorten(r["requirement"])}
        if pci := get_mapping().pci_ids(r["id"]):
            s["pci_dss_ids"] = pci
        return s

    def resolve_chapter(self, text: str) -> str:
        """A chapter ID ('V6', '6', 'ASVS-5.0.0:V6') or name ('Authentication'; a unique part of a name also works)
        -> 'ASVS-5.0.0:V6'."""
        m = ASVS_ID.match(text or "")
        if m and f"{PREFIX}V{m.group(1)}" in self.chapters:
            return f"{PREFIX}V{m.group(1)}"
        low = (text or "").strip().lower()
        hits = [c for c, n in self.chapters.items() if n.lower() == low] or \
               [c for c, n in self.chapters.items() if low and low in n.lower()]
        if len(hits) == 1:
            return hits[0]
        names = "; ".join(f"{c.removeprefix(PREFIX)} {n}" for c, n in self.chapters.items())
        raise ValueError(f"Unknown or ambiguous ASVS chapter '{text}'. Use one of: {names}.")

    def rank(self, query: str) -> list[tuple[dict, float]]:
        query = (query or "").strip()
        if not query:
            return [(r, 0.0) for r in self.records]
        scores = self.bm25.get_scores(tokens(query))
        extra = " ".join(ACRONYMS[t] for t in TOKEN.findall(query.lower()) if t in ACRONYMS)
        if extra:
            scores = scores + EXPANSION_WEIGHT * self.bm25.get_scores(tokens(extra))
        return [(self.records[i], float(scores[i])) for i in np.argsort(-scores, kind="stable") if scores[i] > 0]

    def exact(self, query: str) -> list[dict]:
        """The requirements a query names by ID, in the order it names them: requirement IDs, CWE IDs for the
        requirements OWASP mapped to that weakness, and section or chapter IDs for the requirements under them."""
        whole = ASVS_ID.match(query)
        hits = []
        for token in [query] if whole else ID_IN_QUERY.findall(query):
            if token.upper().startswith("CWE-"):
                hits += self.by_cwe.get(token.upper(), [])
            elif (rid := normalize_id(token)) in self.by_id:
                hits.append(self.by_id[rid])
            elif whole or token[0] in "aA":  # in a sentence only with its prefix: 'TLS v1.2' is not section V1.2
                hits += [r for r in self.records if rid in (r["section_id"], r["chapter_id"])]
        return list({r["id"]: r for r in hits}.values())

    @lru_cache(maxsize=512)  # noqa: B019 - one Asvs lives for the whole process, so nothing leaks
    def search(self, query: str, level: int | None = None, chapter: str | None = None, limit: int = 3,
               min_score: float = MIN_SCORE) -> str:
        """Compact JSON: {"matches":[{"id","title","score"}],"total":n}, best first, at most 50. total counts every
        match, so a caller sees when limit cut the list. An ID in the query answers from memory with score 1.0.
        Otherwise BM25 scores are divided by the best one and matches under min_score are dropped. level keeps
        requirements that apply at that level (L2 includes L1)."""
        level = check_level(level) if level is not None else None
        chapter_id = self.resolve_chapter(chapter) if chapter else None
        query, limit = " ".join((query or "").split()), min(max(1, limit), SEARCH_LIMIT)
        ranked = [(r, 1.0) for r in self.exact(query)] or self.rank(query)
        top = ranked[0][1] if query and ranked else 0.0
        matches, total = [], 0
        for r, score in ranked if top else []:
            if score / top < min_score:
                break  # ranked best first: nothing after this one qualifies either
            if (level is None or r["level"] <= level) and (chapter_id is None or r["chapter_id"] == chapter_id):
                total += 1
                if len(matches) < limit:
                    title = r["requirement"].removeprefix("Verify that").lstrip(", ")  # every requirement opens so
                    matches.append({"id": r["id"], "title": shorten(title, TITLE_CHARS),
                                    "score": round(score / top, 3)})
        return compact({"matches": matches, "total": total})


@lru_cache(maxsize=1)
def get_asvs() -> Asvs:
    text = (files("asvs_mcp") / "data" / CSV_FILE).read_text(encoding="utf-8-sig")
    return Asvs(list(csv.DictReader(io.StringIO(text))), *official_mappings())
