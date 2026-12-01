# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Community mapping between PCI DSS v4.0.1 requirement IDs and OWASP ASVS 5.0.0 requirements.

Requirement IDs only: no PCI SSC text is bundled. The PCI DSS compliance assistant (a separate MCP server) holds the
requirement text, built locally from the user's own copy of the standard.
"""

import json
import re
from collections import defaultdict
from functools import lru_cache
from importlib.resources import files

MAPPING_FILE = "pci_dss_mapping.json"
PCI_ID = re.compile(r"(?i)^\s*(?:pci(?:[\s-]*dss)?\s*)?(?:req(?:uirement)?\.?\s*)?(\d{1,2}(?:\.\d{1,2}){0,3})\s*$")
NOTE_KINDS = ("conflict", "pci_stricter", "pci_only")


def normalize_pci_id(text: str) -> str:
    """'6.2.4', 'Req. 6.2.4' or 'PCI DSS 8.3' -> the ID; requirement numbers 1-12."""
    m = PCI_ID.match(text or "")
    if not m or not 1 <= int(m.group(1).split(".")[0]) <= 12:
        raise ValueError(f"'{text}' is not a PCI DSS requirement ID (expected e.g. '6.2.4', '8.3' or '8').")
    return m.group(1)


def pci_key(pci_id: str) -> tuple[int, ...]:
    return tuple(int(p) for p in pci_id.split("."))


class PciMapping:
    def __init__(self, data: dict):
        self.description = data["description"]
        self.asvs_by_pci: dict[str, list[str]] = data["mappings"]
        self.notes: dict[str, dict] = data["notes"]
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
    return PciMapping(json.loads((files("asvs_mcp") / "data" / MAPPING_FILE).read_text(encoding="utf-8")))
