# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""The suite makes far more than 100 tool calls a minute, so the rate limit is off unless a test turns it on. Set
before the server is imported; the protocol tests pass the environment on to the server process they start."""

import os

os.environ["ASVS_MCP_RATE_LIMIT"] = "0"
