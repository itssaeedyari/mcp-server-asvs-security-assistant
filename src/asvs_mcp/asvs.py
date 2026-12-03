# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""The bundled OWASP ASVS 5.0.0 requirements (CC BY-SA 4.0): load, look up and search them.

Search is BM25 (rank_bm25) over requirement text, section and chapter names and the mapped CWE, with common security
acronyms expanded into the words the standard uses.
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
ASVS_ID = re.compile(r"(?i)^\s*(?:asvs\s*)?v?(\d{1,2}(?:\.\d{1,2}){0,2})\s*$")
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
ID_BOOST = 1000.0
SUMMARY_CHARS = 200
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
    """'1.2.4', 'v1.2.4' or 'ASVS V1.2.4' -> 'V1.2.4'; also sections ('V1.2') and chapters ('V1')."""
    m = ASVS_ID.match(text or "")
    if not m:
        raise ValueError(f"'{text}' is not an ASVS ID (expected e.g. 'V1.2.4', 'V1.2' or 'V1').")
    return "V" + m.group(1)


def id_key(asvs_id: str) -> tuple[int, ...]:
    return tuple(int(p) for p in asvs_id[1:].split("."))


def check_level(level: int) -> int:
    if level not in LEVELS:
        raise ValueError("level must be 1, 2 or 3 (the ASVS verification level).")
    return level


def shorten(text: str, limit: int = SUMMARY_CHARS) -> str:
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def official_mappings() -> tuple[dict[str, str], dict[str, list[str]]]:
    """CWE and NIST SP 800-63B (revision 3) sections per ASVS 5.0.0 ID, from OWASP's own files.

    OWASP took both out of the standard before 5.0.0 and kept exports keyed by the pre-release IDs; its ID mapping
    file carries them over to 5.0.0 IDs. Requirements written after the exports have no mapping, and exports for
    requirements that 5.0.0 dropped are ignored."""
    data = files("asvs_mcp") / "data"
    final = {be: "V" + rid for be, rid in BE_ID_LINE.findall((data / BE_ID_MAP_FILE).read_text(encoding="utf-8"))}
    cwe = {}
    for be_id, number in json.loads((data / CWE_FILE).read_text(encoding="utf-8")).items():
        if rid := final.get(be_id.removeprefix("v5.0.be-")):
            cwe[rid] = f"CWE-{number}"
    nist = {final[be]: re.split(r"\s*[,/]\s*", sections)
            for be, sections in NIST_ROW.findall((data / NIST_FILE).read_text(encoding="utf-8")) if be in final}
    return cwe, nist


class Asvs:
    def __init__(self, rows: list[dict], cwe: dict[str, str], nist: dict[str, list[str]]):
        self.records = sorted(({"id": r["req_id"], "chapter_id": r["chapter_id"], "chapter": r["chapter_name"],
                                "section_id": r["section_id"], "section": r["section_name"],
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
        self.bm25 = BM25Okapi([tokens(f"{r['id']} {r['section']} {r['section']} {r['chapter']} {r['requirement']} "
                                      f"{r.get('cwe', '')}") for r in self.records])

    def descendants(self, prefix: str) -> list[dict]:
        return [r for r in self.records if r["id"].startswith(prefix + ".")]

    def summary(self, r: dict) -> dict:
        s = {"id": r["id"], "section": r["section"], "level": r["level"], "requirement": shorten(r["requirement"])}
        if pci := get_mapping().pci_ids(r["id"]):
            s["pci_dss_ids"] = pci
        return s

    def resolve_chapter(self, text: str) -> str:
        """A chapter ID ('V6', '6') or name ('Authentication'; a unique part of a name also works) -> 'V6'."""
        m = ASVS_ID.match(text or "")
        if m and "V" + m.group(1) in self.chapters:
            return "V" + m.group(1)
        low = (text or "").strip().lower()
        hits = [c for c, n in self.chapters.items() if n.lower() == low] or \
               [c for c, n in self.chapters.items() if low and low in n.lower()]
        if len(hits) == 1:
            return hits[0]
        names = "; ".join(f"{c} {n}" for c, n in self.chapters.items())
        raise ValueError(f"Unknown or ambiguous ASVS chapter '{text}'. Use one of: {names}.")

    def rank(self, query: str) -> list[tuple[dict, float]]:
        query = (query or "").strip()
        if not query:
            return [(r, 0.0) for r in self.records]
        scores = self.bm25.get_scores(tokens(query))
        extra = " ".join(ACRONYMS[t] for t in TOKEN.findall(query.lower()) if t in ACRONYMS)
        if extra:
            scores = scores + EXPANSION_WEIGHT * self.bm25.get_scores(tokens(extra))
        if m := ASVS_ID.match(query):  # an ID query puts that requirement (then its children) first
            rid = "V" + m.group(1)
            for i, r in enumerate(self.records):
                if r["id"] == rid:
                    scores[i] += ID_BOOST
                elif r["id"].startswith(rid + "."):
                    scores[i] += ID_BOOST / 2
        return [(self.records[i], float(scores[i])) for i in np.argsort(-scores, kind="stable") if scores[i] > 0]

    def search(self, query: str, *, level: int | None = None, chapter: str | None = None,
               limit: int = 10) -> list[dict]:
        """Ranked summaries. level keeps requirements that apply at that level (L2 includes L1)."""
        level = check_level(level) if level is not None else None
        chapter_id = self.resolve_chapter(chapter) if chapter else None
        results = []
        for r, score in self.rank(query):
            if (level is None or r["level"] <= level) and (chapter_id is None or r["chapter_id"] == chapter_id):
                results.append(dict(self.summary(r), score=round(score, 4)))
                if len(results) >= max(1, min(limit, 50)):
                    break
        return results


@lru_cache(maxsize=1)
def get_asvs() -> Asvs:
    text = (files("asvs_mcp") / "data" / CSV_FILE).read_text(encoding="utf-8-sig")
    return Asvs(list(csv.DictReader(io.StringIO(text))), *official_mappings())
