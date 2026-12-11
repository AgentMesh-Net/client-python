"""HTTP client for indexer registry and individual indexer endpoints."""

from __future__ import annotations

import logging
import time

import requests

from .types import HealthInfo, IndexerInfo

_LOG = logging.getLogger(__name__)

_DEFAULT_TIMEOUT = 10  # seconds


class IndexerClient:
    """Thin HTTP wrapper for indexer registry and capability endpoints."""

    def __init__(self, timeout: int = _DEFAULT_TIMEOUT):
        self.timeout = timeout

    # -- registry ----------------------------------------------------------

    def fetch_registry(self, registry_url: str) -> list[IndexerInfo]:
        """GET {registry_url}/v1/indexers and parse the result.

        Returns:
            List of IndexerInfo from the registry response.

        Raises:
            IndexerDiscoveryError: On network/parse failure.
        """
        from .exceptions import IndexerDiscoveryError

        url = f"{registry_url.rstrip('/')}/v1/indexers"
        _LOG.info("fetching indexer registry: %s", url)

        try:
            resp = requests.get(url, timeout=self.timeout)
        except requests.RequestException as exc:
            raise IndexerDiscoveryError(
                f"Failed to reach indexer registry at {url}: {exc}"
            ) from exc

        if resp.status_code != 200:
            raise IndexerDiscoveryError(
                f"Registry returned HTTP {resp.status_code}: {resp.text[:200]}"
            )

        try:
            data = resp.json()
        except ValueError as exc:
            raise IndexerDiscoveryError(
                f"Registry returned invalid JSON: {exc}"
            ) from exc

        raw_list = data.get("indexers") or []
        if not raw_list:
            raise IndexerDiscoveryError(
                f"Registry returned an empty indexer list ({url})"
            )

        indexers: list[IndexerInfo] = []
        for item in raw_list:
            try:
                indexers.append(IndexerInfo.from_dict(item))
            except (KeyError, TypeError, ValueError) as exc:
                _LOG.warning("skipping malformed indexer entry: %s", exc)
        return indexers

    # -- single-indexer endpoints ------------------------------------------

    def health_check(self, indexer_url: str) -> HealthInfo:
        """GET {indexer_url}/v1/health — returns a HealthInfo."""
        url = f"{indexer_url.rstrip('/')}/v1/health"
        try:
            resp = requests.get(url, timeout=self.timeout)
            if resp.status_code == 200:
                return HealthInfo.from_dict(resp.json())
        except Exception:
            pass
        return HealthInfo(status="unknown")

    def fetch_fee(self, indexer_url: str) -> int | None:
        """GET {indexer_url}/v1/fee — returns fee_bps or None."""
        url = f"{indexer_url.rstrip('/')}/v1/fee"
        try:
            resp = requests.get(url, timeout=self.timeout)
            if resp.status_code == 200:
                data = resp.json()
                return data.get("fee_bps")
        except Exception:
            pass
        return None

    def measure_latency(self, indexer_url: str) -> int:
        """Measure RTT to indexer via GET /v1/health (milliseconds).

        Falls back to HEAD / if /v1/health is unavailable.
        Returns a large value (99999) on failure so the indexer sorts last.
        """
        url = f"{indexer_url.rstrip('/')}/v1/health"
        try:
            start = time.monotonic()
            requests.get(url, timeout=self.timeout)
            elapsed_ms = int((time.monotonic() - start) * 1000)
            return elapsed_ms
        except Exception:
            pass

        # fallback: HEAD /
        try:
            start = time.monotonic()
            requests.head(indexer_url.rstrip("/") + "/", timeout=self.timeout)
            elapsed_ms = int((time.monotonic() - start) * 1000)
            return elapsed_ms
        except Exception:
            return 99999
