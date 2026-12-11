"""Indexer discovery, selection, and fee cap enforcement.

Subpackage providing automatic indexer discovery from a registry,
manual pinning via environment variables, and fee-rate ceiling protection.

Example::

    from agentmesh.indexer import IndexerDiscovery

    discovery = IndexerDiscovery.from_env()
    selected = discovery.discover()
    print(selected.indexer.url, selected.indexer.fee_bps)
"""

from .client import IndexerClient
from .discovery import IndexerDiscovery
from .exceptions import (
    ChainNotSupportedError,
    FeeTooHighError,
    FeeUnknownError,
    IndexerDiscoveryError,
)
from .types import ChainSupport, HealthInfo, IndexerInfo, SelectedIndexer

__all__ = [
    "ChainSupport",
    "ChainNotSupportedError",
    "FeeTooHighError",
    "FeeUnknownError",
    "HealthInfo",
    "IndexerClient",
    "IndexerDiscovery",
    "IndexerDiscoveryError",
    "IndexerInfo",
    "SelectedIndexer",
]
