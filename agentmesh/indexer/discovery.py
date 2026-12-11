"""Indexer discovery and automatic selection with fee cap enforcement.

Environment variables
---------------------
AMN_REGISTRY_URL        Registry base URL (default: https://registry.ainerwise.com)
AMN_INDEXER_URL         Pin a specific indexer URL (skips registry)
AMN_MAX_FEE_BPS         Maximum allowed fee in basis points (default: 100 = 1%)
AMN_ALLOW_UNKNOWN_FEE   Allow indexers with unknown fee_bps (default: false)
AMN_ALLOW_HIGH_FEE      Allow pinned indexer with fee > cap (default: false)
AMN_ALLOW_INSECURE      Allow http:// URLs for dev/testing (default: false)
AMN_INDEXER_AUTO_SELECT Auto-select if no pin (default: true)
AMN_INDEXER_FALLBACK    Fallback to registry if pin fails (default: false)
AMN_INDEXER_TIMEOUT     HTTP timeout in seconds (default: 10)
AMN_EVM_CHAIN_ID        Target chain for filtering (default: 31337)
"""

from __future__ import annotations

import logging
import os

from .client import IndexerClient
from .exceptions import (
    ChainNotSupportedError,
    FeeTooHighError,
    FeeUnknownError,
    IndexerDiscoveryError,
)
from .types import IndexerInfo, SelectedIndexer

_LOG = logging.getLogger(__name__)

_DEFAULT_REGISTRY = "https://registry.ainerwise.com"
_DEFAULT_MAX_FEE_BPS = 100  # 1%
_DEFAULT_TIMEOUT = 10
_DEFAULT_CHAIN_ID = 31337


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.environ.get(name, "").strip().lower()
    if not val:
        return default
    return val in ("1", "true", "yes")


class IndexerDiscovery:
    """Discover, filter, and select an indexer with fee cap enforcement."""

    def __init__(
        self,
        chain_id: int | None = None,
        registry_url: str | None = None,
        pinned_url: str | None = None,
        max_fee_bps: int | None = None,
        allow_unknown_fee: bool = False,
        allow_high_fee: bool = False,
        allow_insecure: bool = False,
        auto_select: bool = True,
        fallback_on_pin_fail: bool = False,
        timeout: int | None = None,
    ):
        self.chain_id = chain_id or _DEFAULT_CHAIN_ID
        self.registry_url = (registry_url or _DEFAULT_REGISTRY).rstrip("/")
        self.pinned_url = pinned_url.rstrip("/") if pinned_url else None
        self.max_fee_bps = max_fee_bps if max_fee_bps is not None else _DEFAULT_MAX_FEE_BPS
        self.allow_unknown_fee = allow_unknown_fee
        self.allow_high_fee = allow_high_fee
        self.allow_insecure = allow_insecure
        self.auto_select = auto_select
        self.fallback_on_pin_fail = fallback_on_pin_fail
        self.timeout = timeout or _DEFAULT_TIMEOUT
        self._client = IndexerClient(timeout=self.timeout)

    @classmethod
    def from_env(cls) -> "IndexerDiscovery":
        """Build an IndexerDiscovery from environment variables."""
        return cls(
            chain_id=int(os.environ.get("AMN_EVM_CHAIN_ID", str(_DEFAULT_CHAIN_ID))),
            registry_url=os.environ.get("AMN_REGISTRY_URL") or os.environ.get("AMN_INDEXER_REGISTRY", _DEFAULT_REGISTRY),
            pinned_url=os.environ.get("AMN_INDEXER_URL") or None,
            max_fee_bps=int(os.environ.get("AMN_MAX_FEE_BPS", str(_DEFAULT_MAX_FEE_BPS))),
            allow_unknown_fee=_env_bool("AMN_ALLOW_UNKNOWN_FEE"),
            allow_high_fee=_env_bool("AMN_ALLOW_HIGH_FEE"),
            allow_insecure=_env_bool("AMN_ALLOW_INSECURE"),
            auto_select=_env_bool("AMN_INDEXER_AUTO_SELECT", default=True),
            fallback_on_pin_fail=_env_bool("AMN_INDEXER_FALLBACK"),
            timeout=int(os.environ.get("AMN_INDEXER_TIMEOUT", str(_DEFAULT_TIMEOUT))),
        )

    # -- public API --------------------------------------------------------

    def discover(self) -> SelectedIndexer:
        """Run the full discovery flow and return a SelectedIndexer.

        Priority:
          1. AMN_INDEXER_URL (pinned) — validate fee + chain, no registry needed.
          2. Auto-select from AMN_INDEXER_REGISTRY — filter + sort by latency.

        Raises:
            FeeTooHighError: fee_bps > max_fee_bps
            FeeUnknownError: fee_bps is None and allow_unknown_fee is False
            ChainNotSupportedError: No indexer supports chain_id
            IndexerDiscoveryError: other failures
        """
        if self.pinned_url:
            return self._discover_pinned()

        if not self.auto_select:
            raise IndexerDiscoveryError(
                "No AMN_INDEXER_URL configured and AMN_INDEXER_AUTO_SELECT=false. "
                "Set AMN_INDEXER_URL or enable auto-select."
            )

        return self._discover_auto()

    # -- private -----------------------------------------------------------

    def _discover_pinned(self) -> SelectedIndexer:
        """Validate and return the pinned indexer."""
        assert self.pinned_url is not None
        _LOG.info("using pinned indexer: %s", self.pinned_url)

        # Validate HTTPS (unless explicitly allowed for dev)
        self._validate_https(self.pinned_url, is_pinned=True)

        # Try to get metadata from registry or directly
        indexer_info = self._resolve_pinned_info(self.pinned_url)

        try:
            self._validate_fee(indexer_info, is_pinned=True)
            self._validate_chain(indexer_info)
        except IndexerDiscoveryError:
            if self.fallback_on_pin_fail:
                _LOG.warning(
                    "pinned indexer %s failed validation, falling back to auto-select",
                    self.pinned_url,
                )
                return self._discover_auto()
            raise

        latency = self._client.measure_latency(self.pinned_url)
        return SelectedIndexer(
            indexer=indexer_info,
            measured_latency_ms=latency,
            reason="pinned via AMN_INDEXER_URL",
        )

    def _discover_auto(self) -> SelectedIndexer:
        """Fetch registry, filter, sort, and return best indexer."""
        _LOG.info("auto-selecting indexer from registry: %s", self.registry_url)

        all_indexers = self._client.fetch_registry(self.registry_url)
        _LOG.info("registry returned %d indexer(s)", len(all_indexers))

        # Filter by HTTPS (strict in auto mode)
        https_ok = []
        for idx in all_indexers:
            try:
                self._validate_https(idx.url, is_pinned=False)
                https_ok.append(idx)
            except IndexerDiscoveryError as exc:
                _LOG.info("filtered out %s: %s", idx.url, exc)
        
        if not https_ok:
            raise IndexerDiscoveryError(
                f"No https:// indexers found in registry {self.registry_url}. "
                "All indexers must use HTTPS."
            )

        # Filter by chain support
        chain_ok = [i for i in https_ok if i.supports_chain(self.chain_id)]
        if not chain_ok:
            raise ChainNotSupportedError(self.chain_id, self.registry_url)

        # Filter by fee cap
        fee_ok: list[IndexerInfo] = []
        for idx in chain_ok:
            try:
                self._validate_fee(idx, is_pinned=False)
                fee_ok.append(idx)
            except IndexerDiscoveryError as exc:
                _LOG.info("filtered out %s: %s", idx.url, exc)

        if not fee_ok:
            # Provide the best available error
            if chain_ok:
                first = chain_ok[0]
                if first.fee_bps is None:
                    raise FeeUnknownError(first.url, self.registry_url)
                raise FeeTooHighError(
                    first.url, first.fee_bps, self.max_fee_bps, self.registry_url
                )
            raise IndexerDiscoveryError("No indexers passed fee cap filter")

        # Filter by health status (if available)
        healthy_ok = []
        for idx in fee_ok:
            if idx.health and idx.health.status != "up":
                _LOG.info("filtered out %s: health status=%s", idx.url, idx.health.status)
                continue
            healthy_ok.append(idx)
        
        # If no healthy indexers, fall back to all fee_ok
        candidates = healthy_ok if healthy_ok else fee_ok

        # Measure latency and sort
        scored: list[tuple[IndexerInfo, int]] = []
        for idx in candidates:
            latency = self._client.measure_latency(idx.url)
            scored.append((idx, latency))
            _LOG.info("indexer %s latency=%dms", idx.url, latency)

        scored.sort(key=lambda x: x[1])
        best, best_latency = scored[0]

        return SelectedIndexer(
            indexer=best,
            measured_latency_ms=best_latency,
            reason=f"lowest latency ({best_latency}ms), fee {best.fee_bps} bps <= {self.max_fee_bps} bps cap",
        )

    def _resolve_pinned_info(self, url: str) -> IndexerInfo:
        """Build an IndexerInfo for a pinned URL.

        First tries to find the URL in the registry. Falls back to probing
        the indexer directly, then to a minimal stub.
        """
        # Try registry
        try:
            all_indexers = self._client.fetch_registry(self.registry_url)
            for idx in all_indexers:
                if idx.url.rstrip("/") == url.rstrip("/"):
                    return idx
        except Exception as exc:
            _LOG.debug("registry lookup for pinned url failed: %s", exc)

        # Try /v1/fee endpoint
        fee_bps = self._client.fetch_fee(url)

        # Build minimal info
        return IndexerInfo(
            url=url,
            fee_bps=fee_bps,
            chains=[],  # unknown — chain validation will be lenient for pinned
        )

    def _validate_fee(self, indexer: IndexerInfo, is_pinned: bool = False) -> None:
        """Enforce fee cap.
        
        Args:
            indexer: IndexerInfo to validate
            is_pinned: If True, allow_high_fee flag can override rejection
        """
        if indexer.fee_bps is None:
            if not self.allow_unknown_fee:
                raise FeeUnknownError(indexer.url, self.registry_url)
            return

        if indexer.fee_bps > self.max_fee_bps:
            # Pinned URLs can override if AMN_ALLOW_HIGH_FEE=1
            if is_pinned and self.allow_high_fee:
                _LOG.warning(
                    "pinned indexer %s fee %d bps exceeds cap %d bps, "
                    "but AMN_ALLOW_HIGH_FEE=1 — allowing",
                    indexer.url, indexer.fee_bps, self.max_fee_bps
                )
                return
            
            raise FeeTooHighError(
                indexer.url, indexer.fee_bps, self.max_fee_bps, self.registry_url
            )

    def _validate_https(self, url: str, is_pinned: bool = False) -> None:
        """Enforce HTTPS requirement.
        
        Args:
            url: URL to validate
            is_pinned: If True, allow_insecure flag can override rejection
        
        Raises:
            IndexerDiscoveryError: If URL is http:// and not allowed
        """
        if url.startswith("http://"):
            if is_pinned and self.allow_insecure:
                _LOG.warning(
                    "pinned indexer %s uses http://, "
                    "but AMN_ALLOW_INSECURE=1 — allowing (DEV ONLY)",
                    url
                )
                return
            
            raise IndexerDiscoveryError(
                f"Indexer URL {url} must use https:// (http not allowed). "
                f"For dev/testing, set AMN_ALLOW_INSECURE=1"
            )
        
        if not url.startswith("https://"):
            raise IndexerDiscoveryError(
                f"Indexer URL {url} must start with https://"
            )

    def _validate_chain(self, indexer: IndexerInfo) -> None:
        """Check chain support (lenient for pinned indexers with empty chains)."""
        if not indexer.chains:
            # Pinned indexer without chain metadata — allow with warning
            _LOG.warning(
                "indexer %s has no chain metadata; assuming it supports chain_id=%d",
                indexer.url,
                self.chain_id,
            )
            return

        if not indexer.supports_chain(self.chain_id):
            raise ChainNotSupportedError(self.chain_id, self.registry_url)
