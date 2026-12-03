# Copyright 2026 Saeed Yari
# SPDX-License-Identifier: Apache-2.0
"""Latency, size and ID check of the search and scan tools, on the result text a client receives.

Usage, from the repository root:  uv run python benchmark_mcp.py
Prints one JSON object keyed by tool name. Exits 1 when search misses a target: 15 ms at the 95th percentile,
120 estimated tokens for the largest result (characters / 3.8), and every 'id' in canonical form. Repeated calls are
answered from the search cache; cold_max_ms is the slowest first call, before anything is cached."""

import json
import os
import re
import statistics
import sys
import time
from collections.abc import Callable

os.environ["ASVS_MCP_RATE_LIMIT"] = "0"  # the per-minute limit would stop the run; set before the server reads it

from asvs_mcp import server

CANONICAL_ID_PATTERNS = [r"^PCI-DSS-4\.0\.1:(A\d+|\d+)(\.\d+)*$", r"^ASVS-5\.0\.0:V\d+(\.\d+)*$",
                         r"^PRIVACY:[A-Z]{2}(-[A-Z0-9]+)?(:[A-Z0-9_]+)?$"]
QUERIES = ["V6.2.1", "CWE-89", "sql injection", "how should we store passwords?", "JWT algorithm none",
           "cookie secure attribute", "HSTS", "SSRF", "password minimum length", "subresource integrity"]
CODE = ('import hashlib\npassword = "S3cr3t-Pa55word!"\nh = hashlib.md5(data).hexdigest()\n'
        'cur.execute("SELECT * FROM users WHERE id = " + user_id)\nrequests.get(url, verify=False)\n')


def estimate_tokens(text: str) -> int:
    return max(1, round(len(text) / 3.8))


def is_valid_canonical_id(id_str: str) -> bool:
    return any(re.match(pattern, id_str) for pattern in CANONICAL_ID_PATTERNS)


def run_benchmark(tool_fn: Callable, queries: list[dict], iterations: int = 20, max_token_budget: int = 120,
                  max_p95_ms: float = 15.0) -> dict:
    latencies_ms, token_counts, char_counts, invalid_ids, cold_ms = [], [], [], [], []

    for q in queries:  # first call of each query: nothing cached yet
        start = time.perf_counter()
        tool_fn(**q)
        cold_ms.append((time.perf_counter() - start) * 1000)

    for _ in range(iterations):
        for q in queries:
            start = time.perf_counter()
            raw_result = tool_fn(**q)
            latencies_ms.append((time.perf_counter() - start) * 1000)

            if isinstance(raw_result, dict | list):
                serialized, parsed = json.dumps(raw_result, separators=(",", ":")), raw_result
            else:
                serialized = str(raw_result)
                try:
                    parsed = json.loads(serialized)
                except json.JSONDecodeError:
                    parsed = {}
            char_counts.append(len(serialized))
            token_counts.append(estimate_tokens(serialized))

            items = parsed if isinstance(parsed, list) else []
            if isinstance(parsed, dict):
                items = parsed.get("matches") or parsed.get("findings") or parsed.get("results") or []
            invalid_ids += [str(item["id"]) for item in items
                            if isinstance(item, dict) and "id" in item and not is_valid_canonical_id(str(item["id"]))]

    latencies_ms.sort()
    p95_ms = latencies_ms[min(len(latencies_ms) - 1, int(len(latencies_ms) * 0.95))]
    max_tokens = max(token_counts)
    return {
        "total_runs": len(latencies_ms),
        "latency_p50_ms": round(statistics.median(latencies_ms), 3),
        "latency_p95_ms": round(p95_ms, 3),
        "cold_max_ms": round(max(cold_ms), 3),
        "avg_chars": round(statistics.mean(char_counts), 1),
        "avg_est_tokens": round(statistics.mean(token_counts), 1),
        "max_est_tokens": max_tokens,
        "id_integrity_passed": not invalid_ids,
        "invalid_ids_sample": sorted(set(invalid_ids))[:5],
        "sla_passed": p95_ms <= max_p95_ms and max_tokens <= max_token_budget and not invalid_ids,
    }


def main() -> int:
    server.get_asvs()  # load the standard and build the index first, as the server does at startup
    report = {
        "search_asvs_requirements": run_benchmark(server.search_asvs_requirements, [{"query": q} for q in QUERIES]),
        "scan_code_for_security_issues": run_benchmark(server.scan_code_for_security_issues,
                                                       [{"code_snippet": CODE, "language": "python"}]),
    }
    print(json.dumps(report, indent=2))
    return 0 if report["search_asvs_requirements"]["sla_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
