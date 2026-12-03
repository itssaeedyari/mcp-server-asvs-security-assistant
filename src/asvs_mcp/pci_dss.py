# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Community mapping between PCI DSS v4.0.1 requirement IDs and OWASP ASVS 5.0.0 requirements.

Both sides are canonical from load on ('PCI-DSS-4.0.1:6.2.4', 'ASVS-5.0.0:V1.2.4'). Requirement IDs only: no PCI SSC
text is bundled. The PCI DSS compliance assistant (a separate MCP server) holds the
requirement text, built locally from the user's own copy of the standard.
"""

import json
import re
from collections import defaultdict
from functools import lru_cache
from importlib.resources import files

MAPPING_FILE = "pci_dss_mapping.json"
VERSION = "4.0.1"
PREFIX = f"PCI-DSS-{VERSION}:"
PCI_ID = re.compile(rf"(?i)^\s*(?:pci(?:[\s-]*dss)?(?:-{re.escape(VERSION)}:)?\s*)?(?:req(?:uirement)?\.?\s*)?"
                    r"(\d{1,2}(?:\.\d{1,2}){0,3})\s*$")
OTHER_VERSION = re.compile(r"(?i)\bpci-dss-(\d+(?:\.\d+)*):")
NOTE_KINDS = ("conflict", "pci_stricter", "pci_only")


def normalize_pci_id(text: str) -> str:
    """'6.2.4', 'Req. 6.2.4', 'PCI DSS 8.3' or 'pci-dss-4.0.1:6.2.4' -> 'PCI-DSS-4.0.1:6.2.4'; requirement numbers
    1-12. An ID that names another PCI DSS version is refused."""
    other = OTHER_VERSION.search(text or "")
    if other and other.group(1) != VERSION:
        raise ValueError(f"'{text}' is a PCI DSS {other.group(1)} ID. This server maps PCI DSS v{VERSION} only.")
    m = PCI_ID.match(text or "")
    if not m or not 1 <= int(m.group(1).split(".")[0]) <= 12:
        raise ValueError(f"'{text}' is not a PCI DSS requirement ID (expected e.g. '6.2.4', '8.3' or '8').")
    return PREFIX + m.group(1)


def pci_key(pci_id: str) -> tuple[int, ...]:
    return tuple(int(p) for p in pci_id.rpartition(":")[2].split("."))


class PciMapping:
    def __init__(self, data: dict, asvs_prefix: str):
        self.description = data["description"]
        self.asvs_by_pci = {PREFIX + p: [asvs_prefix + a for a in ids] for p, ids in data["mappings"].items()}
        self.notes = {PREFIX + p: {**n, "asvs": [asvs_prefix + a for a in n["asvs"]]}
                      for p, n in data["notes"].items()}
        pci_by_asvs, notes_by_asvs = defaultdict(set), defaultdict(list)
        for pci_id, asvs_ids in self.asvs_by_pci.items():
            for asvs_id in asvs_ids:
                pci_by_asvs[asvs_id].add(pci_id)
        for pci_id, note in sorted(self.notes.items(), key=lambda kv: pci_key(kv[0])):
            for asvs_id in note["asvs"]:
                notes_by_asvs[asvs_id].append(self.note(pci_id))
        self.pci_by_asvs = {k: sorted(v, key=pci_key) for k, v in pci_by_asvs.items()}
        self.notes_by_asvs = dict(notes_by_asvs)

    def note(self, pci_id: str) -> dict:
        n = self.notes[pci_id]
        return {"pci_dss_id": pci_id, "kind": n["kind"], "asvs": n["asvs"], "note": n["text"]}

    def pci_ids(self, asvs_id: str) -> list[str]:
        return self.pci_by_asvs.get(asvs_id, [])

    def pci_notes(self, asvs_id: str) -> list[dict]:
        return self.notes_by_asvs.get(asvs_id, [])

    def for_pci(self, pci_id: str) -> tuple[dict[str, list[str]], list[dict]]:
        """Mapped controls at or under a PCI DSS ID ('8.3' covers 8.3.1, 8.3.6, ...), and their notes."""
        def under(p: str) -> bool:
            return p == pci_id or p.startswith(pci_id + ".")
        controls = {p: v for p, v in sorted(self.asvs_by_pci.items(), key=lambda kv: pci_key(kv[0])) if under(p)}
        notes = [self.note(p) for p in sorted(self.notes, key=pci_key) if under(p)]
        return controls, notes


@lru_cache(maxsize=1)
def get_mapping() -> PciMapping:
    from . import asvs  # not at the top: asvs imports this module

    return PciMapping(json.loads((files("asvs_mcp") / "data" / MAPPING_FILE).read_text(encoding="utf-8")),
                      asvs.PREFIX)
