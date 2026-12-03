# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Community mapping between HIPAA Security Rule safeguards (45 CFR Part 164, Subpart C) and OWASP ASVS 5.0.0.

Security Rule only: the Privacy and Breach Notification Rules are obligations, not application controls, and belong to
the privacy compliance assistant (a separate MCP server).
"""

import json
import re
from collections import defaultdict
from functools import lru_cache
from importlib.resources import files

from .asvs import PREFIX

MAPPING_FILE = "hipaa_mapping.json"
SAFEGUARD_TYPES = ("standard", "required", "addressable")
HIPAA_REF = re.compile(r"(?i)^\s*(?:hipaa\s*)?(?:45\s*c\.?f\.?r\.?\s*)?(?:§+\s*)?"
                       r"(164\.\d{3}(?:\s*\([a-z0-9]{1,4}\))*)\s*$")


def normalize_hipaa_ref(text: str) -> str:
    """'§ 164.312(a)(2)(iv)', '45 CFR 164.312 (b)' or 'HIPAA 164.312' -> the citation without prefix or spaces."""
    m = HIPAA_REF.match(text or "")
    if not m:
        raise ValueError(f"'{text}' is not a HIPAA citation (expected e.g. '164.312(a)(2)(iv)', '164.312(b)' or "
                         "'164.312').")
    return re.sub(r"\s+", "", m.group(1))


class HipaaMapping:
    def __init__(self, data: dict):
        self.description = data["description"]
        # citation -> name, type, asvs (canonical IDs); in regulation order
        self.safeguards = {ref: {**s, "asvs": [PREFIX + a for a in s["asvs"]]} for ref, s in data["safeguards"].items()}
        self.order = {ref: i for i, ref in enumerate(self.safeguards)}
        refs_by_asvs = defaultdict(list)
        for ref, safeguard in self.safeguards.items():
            for asvs_id in safeguard["asvs"]:
                refs_by_asvs[asvs_id].append(ref)
        self.refs_by_asvs = dict(refs_by_asvs)

    def refs(self, asvs_id: str) -> list[str]:
        return self.refs_by_asvs.get(asvs_id, [])

    def under(self, ref: str) -> dict[str, dict]:
        """Mapped safeguards at or under a citation: '164.312' and '164.312(a)' both cover '164.312(a)(2)(iv)'.
        Letter case is ignored: no citation differs from another only by case."""
        low = ref.lower()
        return {r: s for r, s in self.safeguards.items() if r.lower() == low or r.lower().startswith(low + "(")}


@lru_cache(maxsize=1)
def get_hipaa() -> HipaaMapping:
    return HipaaMapping(json.loads((files("asvs_mcp") / "data" / MAPPING_FILE).read_text(encoding="utf-8")))
