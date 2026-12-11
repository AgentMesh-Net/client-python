"""Tests for agentmesh.indexer discovery, fee cap, and selection logic.

All network calls are mocked — no real HTTP requests are made.
"""

import time
from unittest.mock import patch, MagicMock

import pytest
import requests

from agentmesh.indexer import (
    ChainNotSupportedError,
    ChainSupport,
    FeeTooHighError,
    FeeUnknownError,
    IndexerDiscovery,
    IndexerDiscoveryError,
    IndexerInfo,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_indexer(
    url: str = "https://idx1.example.com",
    fee_bps: int | None = 50,
    chain_ids: list[int] | None = None,
    name: str | None = None,
) -> dict:
    """Build a raw indexer dict as returned by the registry."""
    if chain_ids is None:
        chain_ids = [11155111]
    return {
        "url": url,
        "name": name or url,
        "fee_bps": fee_bps,
        "chains": [{"chain_id": cid} for cid in chain_ids],
    }


def _mock_registry_response(indexers: list[dict], status_code: int = 200):
    """Return a mock requests.get response for the registry."""
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = {"indexers": indexers}
    resp.text = '{"indexers": []}'
    return resp


def _mock_latency_response():
    """Return a fast mock response for latency measurement."""
    resp = MagicMock()
    resp.status_code = 200
    resp.json.return_value = {"status": "ok"}
    return resp


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestAutoSelectFiltersByChain:
    """Registry returns 3 indexers, only 1 supports target chain → selects it."""

    def test_selects_matching_chain(self):
        indexers = [
            _make_indexer("https://a.example.com", fee_bps=50, chain_ids=[1]),
            _make_indexer("https://b.example.com", fee_bps=30, chain_ids=[11155111]),
            _make_indexer("https://c.example.com", fee_bps=20, chain_ids=[137]),
        ]

        def mock_get(url, **kwargs):
            if "/v1/indexers" in url:
                return _mock_registry_response(indexers)
            return _mock_latency_response()

        with patch("agentmesh.indexer.client.requests.get", side_effect=mock_get):
            with patch("agentmesh.indexer.client.requests.head", return_value=_mock_latency_response()):
                disc = IndexerDiscovery(
                    chain_id=11155111,
                    registry_url="https://registry.example.com",
                    max_fee_bps=100,
                )
                selected = disc.discover()

        assert selected.indexer.url == "https://b.example.com"
        assert selected.indexer.fee_bps == 30


class TestFeeTooHighRejected:
    """All indexers have fee > cap → FeeTooHighError."""

    def test_rejects_high_fee(self):
        indexers = [
            _make_indexer("https://expensive.example.com", fee_bps=500, chain_ids=[11155111]),
        ]

        def mock_get(url, **kwargs):
            if "/v1/indexers" in url:
                return _mock_registry_response(indexers)
            return _mock_latency_response()

        with patch("agentmesh.indexer.client.requests.get", side_effect=mock_get):
            disc = IndexerDiscovery(
                chain_id=11155111,
                registry_url="https://registry.example.com",
                max_fee_bps=100,
            )
            with pytest.raises(FeeTooHighError) as exc_info:
                disc.discover()

            assert exc_info.value.fee_bps == 500
            assert exc_info.value.max_fee_bps == 100
            assert "expensive.example.com" in str(exc_info.value)


class TestFeeUnknownRejectedByDefault:
    """Indexer with fee_bps=None → FeeUnknownError."""

    def test_rejects_unknown_fee(self):
        indexers = [
            _make_indexer("https://mystery.example.com", fee_bps=None, chain_ids=[11155111]),
        ]

        def mock_get(url, **kwargs):
            if "/v1/indexers" in url:
                return _mock_registry_response(indexers)
            return _mock_latency_response()

        with patch("agentmesh.indexer.client.requests.get", side_effect=mock_get):
            disc = IndexerDiscovery(
                chain_id=11155111,
                registry_url="https://registry.example.com",
                max_fee_bps=100,
                allow_unknown_fee=False,
            )
            with pytest.raises(FeeUnknownError):
                disc.discover()


class TestFeeUnknownAllowedWhenConfigured:
    """With allow_unknown_fee=True, unknown fee → accepted."""

    def test_allows_unknown_fee(self):
        indexers = [
            _make_indexer("https://mystery.example.com", fee_bps=None, chain_ids=[11155111]),
        ]

        def mock_get(url, **kwargs):
            if "/v1/indexers" in url:
                return _mock_registry_response(indexers)
            return _mock_latency_response()

        with patch("agentmesh.indexer.client.requests.get", side_effect=mock_get):
            with patch("agentmesh.indexer.client.requests.head", return_value=_mock_latency_response()):
                disc = IndexerDiscovery(
                    chain_id=11155111,
                    registry_url="https://registry.example.com",
                    max_fee_bps=100,
                    allow_unknown_fee=True,
                )
                selected = disc.discover()

        assert selected.indexer.url == "https://mystery.example.com"
        assert selected.indexer.fee_bps is None


class TestPinUrlUsed:
    """AMN_INDEXER_URL set → uses pinned, skips registry."""

    def test_uses_pinned_url(self):
        # Registry returns nothing useful (should not be needed for fee validation)
        def mock_get(url, **kwargs):
            if "/v1/indexers" in url:
                return _mock_registry_response([
                    _make_indexer("https://pinned.example.com", fee_bps=20, chain_ids=[11155111]),
                ])
            if "/v1/fee" in url:
                resp = MagicMock()
                resp.status_code = 200
                resp.json.return_value = {"fee_bps": 20}
                return resp
            return _mock_latency_response()

        with patch("agentmesh.indexer.client.requests.get", side_effect=mock_get):
            with patch("agentmesh.indexer.client.requests.head", return_value=_mock_latency_response()):
                disc = IndexerDiscovery(
                    chain_id=11155111,
                    registry_url="https://registry.example.com",
                    pinned_url="https://pinned.example.com",
                    max_fee_bps=100,
                )
                selected = disc.discover()

        assert selected.indexer.url == "https://pinned.example.com"
        assert "pinned" in selected.reason.lower()


class TestPinUrlFeeTooHigh:
    """Pinned URL fee > cap → rejected."""

    def test_rejects_high_fee_pin(self):
        def mock_get(url, **kwargs):
            if "/v1/indexers" in url:
                return _mock_registry_response([
                    _make_indexer("https://pinned.example.com", fee_bps=500, chain_ids=[11155111]),
                ])
            if "/v1/fee" in url:
                resp = MagicMock()
                resp.status_code = 200
                resp.json.return_value = {"fee_bps": 500}
                return resp
            return _mock_latency_response()

        with patch("agentmesh.indexer.client.requests.get", side_effect=mock_get):
            disc = IndexerDiscovery(
                chain_id=11155111,
                registry_url="https://registry.example.com",
                pinned_url="https://pinned.example.com",
                max_fee_bps=100,
            )
            with pytest.raises(FeeTooHighError):
                disc.discover()


class TestLatencyBasedSorting:
    """Two valid indexers, different latencies → selects faster one."""

    def test_selects_lower_latency(self):
        indexers = [
            _make_indexer("https://slow.example.com", fee_bps=50, chain_ids=[11155111]),
            _make_indexer("https://fast.example.com", fee_bps=50, chain_ids=[11155111]),
        ]

        call_count = {"registry": 0, "latency": 0}

        def mock_get(url, **kwargs):
            if "/v1/indexers" in url:
                call_count["registry"] += 1
                return _mock_registry_response(indexers)
            # Simulate different latencies
            call_count["latency"] += 1
            if "slow.example.com" in url:
                time.sleep(0.05)  # 50ms
            # fast.example.com returns immediately
            return _mock_latency_response()

        with patch("agentmesh.indexer.client.requests.get", side_effect=mock_get):
            with patch("agentmesh.indexer.client.requests.head", return_value=_mock_latency_response()):
                disc = IndexerDiscovery(
                    chain_id=11155111,
                    registry_url="https://registry.example.com",
                    max_fee_bps=100,
                )
                selected = disc.discover()

        assert selected.indexer.url == "https://fast.example.com"


class TestRegistryUnreachable:
    """Registry 500/timeout → IndexerDiscoveryError."""

    def test_registry_error(self):
        def mock_get(url, **kwargs):
            if "/v1/indexers" in url:
                resp = MagicMock()
                resp.status_code = 500
                resp.text = "Internal Server Error"
                return resp
            return _mock_latency_response()

        with patch("agentmesh.indexer.client.requests.get", side_effect=mock_get):
            disc = IndexerDiscovery(
                chain_id=11155111,
                registry_url="https://registry.example.com",
                max_fee_bps=100,
            )
            with pytest.raises(IndexerDiscoveryError):
                disc.discover()

    def test_registry_timeout(self):
        def mock_get(url, **kwargs):
            raise requests.Timeout("connection timed out")

        with patch("agentmesh.indexer.client.requests.get", side_effect=mock_get):
            disc = IndexerDiscovery(
                chain_id=11155111,
                registry_url="https://registry.example.com",
                max_fee_bps=100,
            )
            with pytest.raises(IndexerDiscoveryError):
                disc.discover()


class TestNoIndexersMatch:
    """All indexers filtered out → IndexerDiscoveryError."""

    def test_no_chain_match(self):
        indexers = [
            _make_indexer("https://a.example.com", fee_bps=50, chain_ids=[1]),
            _make_indexer("https://b.example.com", fee_bps=30, chain_ids=[137]),
        ]

        def mock_get(url, **kwargs):
            if "/v1/indexers" in url:
                return _mock_registry_response(indexers)
            return _mock_latency_response()

        with patch("agentmesh.indexer.client.requests.get", side_effect=mock_get):
            disc = IndexerDiscovery(
                chain_id=11155111,
                registry_url="https://registry.example.com",
                max_fee_bps=100,
            )
            with pytest.raises(ChainNotSupportedError):
                disc.discover()


class TestFromEnvDefaults:
    """No env vars → uses sensible defaults."""

    def test_defaults(self):
        env = {}
        with patch.dict("os.environ", env, clear=True):
            disc = IndexerDiscovery.from_env()

        assert disc.chain_id == 31337
        assert disc.max_fee_bps == 100
        assert disc.registry_url == "https://registry.ainerwise.com"
        assert disc.pinned_url is None
        assert disc.allow_unknown_fee is False
        assert disc.auto_select is True
        assert disc.fallback_on_pin_fail is False
        assert disc.timeout == 10

    def test_custom_env(self):
        env = {
            "AMN_EVM_CHAIN_ID": "11155111",
            "AMN_MAX_FEE_BPS": "200",
            "AMN_INDEXER_URL": "https://custom.example.com",
            "AMN_INDEXER_REGISTRY": "https://my-registry.example.com",
            "AMN_ALLOW_UNKNOWN_FEE": "true",
            "AMN_INDEXER_TIMEOUT": "5",
        }
        with patch.dict("os.environ", env, clear=True):
            disc = IndexerDiscovery.from_env()

        assert disc.chain_id == 11155111
        assert disc.max_fee_bps == 200
        assert disc.pinned_url == "https://custom.example.com"
        assert disc.registry_url == "https://my-registry.example.com"
        assert disc.allow_unknown_fee is True
        assert disc.timeout == 5
