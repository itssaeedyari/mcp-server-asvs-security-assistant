# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""The suite makes far more than 100 tool calls a minute, so the rate limit is off unless a test turns it on. Set
before the server is imported; the protocol tests pass the environment on to the server process they start."""

import os

os.environ["ASVS_MCP_RATE_LIMIT"] = "0"

ASVS, PCI = "ASVS-5.0.0:", "PCI-DSS-4.0.1:"  # written out here, so a wrong prefix in the server fails the tests


def asvs_id(short: str) -> str:
    return ASVS + short


def pci_id(short: str) -> str:
    return PCI + short


def asvs_ids(*short: str) -> set[str]:
    return {ASVS + s for s in short}
