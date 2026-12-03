# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Shared finding format for the static scanners. Masking and input checks live in asvs_mcp.security."""

from ..asvs import get_asvs, id_key
from ..hipaa import get_hipaa
from ..pci_dss import get_mapping
from ..security import UNTRUSTED_NOTE, sanitize, wrap_untrusted

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
NOTE = ("Heuristic static checks mapped to OWASP ASVS 5.0.0. Findings need human review; they are not an ASVS "
        "verification and cannot show that a requirement is met. " + UNTRUSTED_NOTE)


def finding(severity: str, asvs_id: str, cwe: str, description: str, remediation: str, *, line: int | None = None,
            evidence: str | None = None, location: str | None = None) -> dict:
    """description and remediation are fixed templates; anything taken from the input goes in evidence/location,
    which are wrapped as untrusted data. The ASVS level comes from the bundled standard, the PCI DSS IDs and HIPAA
    Security Rule citations from the community mappings."""
    f = {"severity": severity, "asvs_requirement_id": asvs_id, "asvs_level": get_asvs().by_id[asvs_id]["level"],
         "cwe": cwe, "issue_description": description, "remediation_step": remediation}
    if pci := get_mapping().pci_ids(asvs_id):
        f["pci_dss_ids"] = pci
    if hipaa := get_hipaa().refs(asvs_id):
        f["hipaa_refs"] = hipaa
    if line is not None:
        f["line"] = line
    if location:
        f["location"] = wrap_untrusted(location)
    if evidence is not None:
        f["evidence"] = wrap_untrusted(evidence.strip()[:200])
    return f


def sort_key(f: dict) -> tuple:
    return SEVERITY_ORDER[f["severity"]], id_key(f["asvs_requirement_id"]), f.get("line") or 0


def build_report(scanner: str, findings: list[dict], **extra) -> dict:
    unique = {(f["asvs_requirement_id"], f["issue_description"], f.get("line"), f.get("location"), f.get("evidence")): f
              for f in findings}
    ordered = sorted(unique.values(), key=sort_key)
    by_severity = {s: sum(f["severity"] == s for f in ordered) for s in SEVERITY_ORDER}
    return sanitize({"scanner": scanner, **extra, "summary": {"total": len(ordered), "by_severity": by_severity},
                     "findings": ordered, "note": NOTE})
