# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Read-only audit of a local project folder: routes files to the code and web scanners and groups the findings by
severity and ASVS requirement, with totals per chapter and level."""

import os
import re
from collections import Counter
from pathlib import Path

from ..asvs import get_asvs, id_key
from ..hipaa import get_hipaa
from ..pci_dss import pci_key
from ..security import MAX_INPUT_CHARS, wrap_untrusted
from . import NOTE, SEVERITY_ORDER, code_scanner, web_scanner

MAX_FILE_BYTES = MAX_INPUT_CHARS  # 500 KB, the same cap as the single-file tools
MAX_FILES_LIMIT = 1000
OCCURRENCES_PER_GROUP = 10  # keeps the report small enough for an LLM context
IGNORED_DIRS = frozenset({".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
                          ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".terraform", ".idea", "vendor"})
# Exact paths that are never a project; whole trees that are never files on disk.
BLOCKED_EXACT = frozenset({"/", "/etc", "/usr", "/var", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/root", "/home",
                           "/opt", "/srv", "/mnt", "/media"})
BLOCKED_TREES = ("/proc", "/sys", "/dev", "/run")
CODE_EXT = {".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
            ".ts": "typescript", ".tsx": "typescript", ".vue": "javascript", ".html": "javascript",
            ".htm": "javascript", ".go": "go", ".java": "java", ".kt": "java", ".php": "php", ".rb": "ruby",
            ".cs": "csharp", ".json": "generic", ".yaml": "generic", ".yml": "generic", ".toml": "generic",
            ".properties": "generic", ".ini": "generic", ".xml": "generic", ".config": "generic", ".tf": "generic",
            ".sh": "generic"}
NGINX_SNIFF = re.compile(r"\bserver\s*\{[^}]*\blisten\b", re.DOTALL)


def _resolve_root(directory_path: str) -> Path:
    try:
        root = Path(directory_path).expanduser().resolve(strict=True)
    except (OSError, RuntimeError) as e:
        raise ValueError("directory_path does not exist or cannot be resolved.") from e
    if not root.is_dir():
        raise ValueError("directory_path is not a directory.")
    posix = root.as_posix().rstrip("/") or "/"
    windows_system = os.name == "nt" and root.parts[1:2] and root.parts[1].lower() in ("windows", "program files")
    if (root == Path(root.anchor) or posix in BLOCKED_EXACT or root == Path.home()
            or any(posix == t or posix.startswith(t + "/") for t in BLOCKED_TREES) or windows_system):
        raise ValueError(f"Refusing to scan '{root}': it is a system or home root, not a project folder.")
    return root


def _route(name: str, text: str) -> tuple[str, str] | None:
    """(scanner, language) for a file, or None if no scanner handles it."""
    low, suffix = name.lower(), Path(name.lower()).suffix
    if low == "nginx.conf" or suffix == ".nginx" or (suffix == ".conf" and NGINX_SNIFF.search(text)):
        return "web", ""
    if low.startswith(("dockerfile", ".env")) or low.endswith(".dockerfile"):
        return "code", "generic"
    if suffix in CODE_EXT:
        return "code", CODE_EXT[suffix]
    return None


def _is_candidate(name: str) -> bool:
    low, suffix = name.lower(), Path(name.lower()).suffix
    return bool(low.startswith(("dockerfile", ".env")) or low == "nginx.conf" or low.endswith(".dockerfile")
                or suffix in CODE_EXT or suffix in (".nginx", ".conf"))


def _read(path: Path) -> tuple[str | None, str | None]:
    """(text, skip reason). O_NOFOLLOW: a file swapped for a symlink after the walk is still not followed."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None, "unreadable"
    with os.fdopen(fd, "rb") as f:
        if os.fstat(f.fileno()).st_size > MAX_FILE_BYTES:
            return None, "too_large"
        data = f.read(MAX_FILE_BYTES + 1)
    if b"\x00" in data[:8192]:
        return None, "binary"
    text = data.decode("utf-8", errors="replace")
    return (text, None) if text.strip() else (None, "empty")


def audit(directory_path: str, max_files: int = 100) -> dict:
    if not 1 <= max_files <= MAX_FILES_LIMIT:
        raise ValueError(f"max_files must be between 1 and {MAX_FILES_LIMIT}.")
    root = _resolve_root(directory_path)
    scanned, skipped, errors, findings, truncated = [], Counter(), [], [], False
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        # Prune in place: ignored names and symlinked directories (never entered).
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS and not (here / d).is_symlink())
        for name in sorted(filenames):
            path = here / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                skipped["symlink_outside_root" if not path.resolve().is_relative_to(root) else "symlink"] += 1
                continue
            if not _is_candidate(name):
                skipped["unsupported_type"] += 1
                continue
            if len(scanned) >= max_files:
                truncated = True
                skipped["max_files_reached"] += 1
                continue
            text, reason = _read(path)
            if reason:
                skipped[reason] += 1
                continue
            route = _route(name, text)
            if route is None:
                skipped["unsupported_type"] += 1
                continue
            scanned.append(rel)
            kind, lang = route
            try:
                report = web_scanner.audit(text) if kind == "web" else code_scanner.scan(text, lang)
                findings += [dict(f, file=rel) for f in report["findings"]]
            except ValueError as e:
                errors.append({"file": wrap_untrusted(rel), "error": str(e)})
    return _report(root, scanned, skipped, errors, findings, truncated)


def lean(report: dict) -> dict:
    """The report cut down to IDs and places: one entry per requirement and CWE, most severe first."""
    groups = {}
    for g in report["gap_analysis"]:
        entry = groups.setdefault((g["asvs_requirement_id"], g["cwe"]),
                                  {"id": g["asvs_requirement_id"], "pci": g.get("pci_dss_ids"), "cwe": g["cwe"],
                                   "count": 0, "at": []})
        entry["count"] += g["occurrence_count"]
        for o in g["occurrences"]:
            place = {k: o[k] for k in ("file", "line") if k in o}
            if place not in entry["at"] and len(entry["at"]) < OCCURRENCES_PER_GROUP:
                entry["at"].append(place)
    out = {"files": report["files"]["scanned"],
           "findings": [{k: v for k, v in g.items() if v is not None} for g in groups.values()]}
    return out | {"truncated": True} if report["files"]["truncated"] else out


def _report(root, scanned, skipped, errors, findings, truncated) -> dict:
    asvs, groups = get_asvs(), {}
    for f in findings:
        key = (f["severity"], f["asvs_requirement_id"], f["issue_description"])
        g = groups.setdefault(key, {k: f[k] for k in ("severity", "asvs_requirement_id", "asvs_level", "cwe",
                                                      "pci_dss_ids", "hipaa_refs", "issue_description",
                                                      "remediation_step") if k in f}
                              | {"occurrence_count": 0, "occurrences": []})
        g["occurrence_count"] += 1
        if len(g["occurrences"]) < OCCURRENCES_PER_GROUP:
            g["occurrences"].append({"file": wrap_untrusted(f["file"]),
                                     **{k: f[k] for k in ("line", "location", "evidence") if k in f}})
    ordered = sorted(groups.values(), key=lambda g: (SEVERITY_ORDER[g["severity"]], id_key(g["asvs_requirement_id"]),
                                                     g["issue_description"]))
    chapters = Counter(asvs.by_id[f["asvs_requirement_id"]]["chapter_id"] for f in findings)
    pci = Counter(p for f in findings for p in f.get("pci_dss_ids", []))
    hipaa = Counter(h for f in findings for h in f.get("hipaa_refs", []))
    return {
        "scanner": "repository",
        "root": str(root),
        "files": {"scanned": len(scanned), "skipped": dict(sorted(skipped.items())), "truncated": truncated,
                  "with_findings": len({f["file"] for f in findings})},
        "summary": {"total": len(findings),
                    "by_severity": {s: sum(f["severity"] == s for f in findings) for s in SEVERITY_ORDER},
                    "by_level": {f"L{n}": sum(f["asvs_level"] == n for f in findings) for n in (1, 2, 3)},
                    "by_chapter": {f"{c} {asvs.chapters[c]}": n for c, n in sorted(chapters.items(),
                                                                                key=lambda kv: id_key(kv[0]))},
                    "by_requirement": dict(sorted(Counter(f["asvs_requirement_id"] for f in findings).items(),
                                                  key=lambda kv: id_key(kv[0]))),
                    "by_pci_dss_requirement": dict(sorted(pci.items(), key=lambda kv: pci_key(kv[0]))),
                    "by_hipaa_safeguard": dict(sorted(hipaa.items(), key=lambda kv: get_hipaa().order[kv[0]]))},
        "gap_analysis": ordered,
        "errors": errors,
        "note": NOTE + f" Up to {OCCURRENCES_PER_GROUP} occurrences are listed per finding group.",
    }
