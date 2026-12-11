#!/usr/bin/env python3
"""CLI tool: discover and display the selected indexer with fee cap check.

Usage::

    python3 scripts/indexer_select.py
    python3 scripts/indexer_select.py --chain-id 11155111 --max-fee-bps 100

Environment variables (overridden by CLI args if provided):
    AMN_REGISTRY_URL       Registry URL (default: https://registry.ainerwise.com)
    AMN_INDEXER_URL        Pin a specific indexer
    AMN_MAX_FEE_BPS        Fee ceiling in bps (default: 100 = 1%)
    AMN_EVM_CHAIN_ID       Target chain (default: 31337)
    AMN_INDEXER_TIMEOUT    HTTP timeout seconds (default: 10)
    AMN_ALLOW_UNKNOWN_FEE  Allow unknown fee (default: false)

Exit codes:
    0 = PASS
    1 = FAIL
"""

import argparse
import os
import sys

# Ensure the repo root is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentmesh.indexer import IndexerDiscovery  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Discover and select an indexer")
    parser.add_argument("--chain-id", type=int, default=None, help="Target chain ID")
    parser.add_argument("--max-fee-bps", type=int, default=None, help="Max fee in bps")
    parser.add_argument("--registry-url", type=str, default=None, help="Registry URL")
    parser.add_argument("--indexer-url", type=str, default=None, help="Pin indexer URL")
    parser.add_argument("--timeout", type=int, default=None, help="HTTP timeout (sec)")
    parser.add_argument("--allow-unknown-fee", action="store_true", default=None)
    args = parser.parse_args()

    # Build discovery from env, then overlay CLI args
    discovery = IndexerDiscovery.from_env()

    if args.chain_id is not None:
        discovery.chain_id = args.chain_id
    if args.max_fee_bps is not None:
        discovery.max_fee_bps = args.max_fee_bps
    if args.registry_url is not None:
        discovery.registry_url = args.registry_url.rstrip("/")
    if args.indexer_url is not None:
        discovery.pinned_url = args.indexer_url.rstrip("/")
    if args.timeout is not None:
        discovery.timeout = args.timeout
    if args.allow_unknown_fee is True:
        discovery.allow_unknown_fee = True

    print(f"registry         = {discovery.registry_url}")
    print(f"chain_id         = {discovery.chain_id}")
    print(f"max_fee_bps      = {discovery.max_fee_bps}")

    if discovery.pinned_url:
        print(f"pinned_url       = {discovery.pinned_url}")

    try:
        selected = discovery.discover()
    except Exception as exc:
        print(f"\n{exc}")
        print("\nFAIL")
        return 1

    print(f"selected_indexer = {selected.indexer.url}")
    print(f"fee_bps          = {selected.indexer.fee_bps}")
    print(f"latency_ms       = {selected.measured_latency_ms}")
    print(f"reason           = {selected.reason}")

    if selected.indexer.chains:
        chain_ids = [c.chain_id for c in selected.indexer.chains]
        print(f"supported_chains = {chain_ids}")

    print("\nPASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
