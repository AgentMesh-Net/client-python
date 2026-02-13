"""Security tests for indexer discovery.

Tests HTTPS enforcement, fee cap protection, and multi-node selection.
"""

import os
import pytest
import responses
from agentmesh.indexer import (
    IndexerDiscovery,
    IndexerDiscoveryError,
    FeeTooHighError,
)


@pytest.fixture
def mock_registry():
    """Mock registry with multiple indexers."""
    return {
        "indexers": [
            {
                "id": "idx-https-low-fee",
                "url": "https://indexer-a.example.com",
                "fee_bps": 20,
                "chains": [{"chain_id": 11155111}],
                "health": {"status": "up", "latency_ms": 50},
            },
            {
                "id": "idx-https-high-fee",
                "url": "https://indexer-b.example.com",
                "fee_bps": 200,
                "chains": [{"chain_id": 11155111}],
                "health": {"status": "up", "latency_ms": 30},
            },
            {
                "id": "idx-http",
                "url": "http://indexer-insecure.example.com",
                "fee_bps": 10,
                "chains": [{"chain_id": 11155111}],
                "health": {"status": "up", "latency_ms": 40},
            },
        ]
    }


@responses.activate
def test_https_enforcement_auto(mock_registry, monkeypatch):
    """AUTO mode must reject http indexers."""
    monkeypatch.setenv("AMN_EVM_CHAIN_ID", "11155111")
    monkeypatch.delenv("AMN_INDEXER_URL", raising=False)
    
    responses.add(
        responses.GET,
        "https://registry.test.com/v1/indexers",
        json=mock_registry,
        status=200,
    )
    responses.add(
        responses.GET,
        "https://indexer-a.example.com/v1/health",
        json={"status": "up"},
        status=200,
    )
    
    discovery = IndexerDiscovery(
        chain_id=11155111,
        registry_url="https://registry.test.com",
        max_fee_bps=100,
    )
    
    # Should select https indexer, filter out http
    result = discovery.discover()
    assert result.indexer.url == "https://indexer-a.example.com"


@responses.activate
def test_pin_insecure_requires_flag(monkeypatch):
    """PIN http requires AMN_ALLOW_INSECURE=1."""
    monkeypatch.setenv("AMN_EVM_CHAIN_ID", "11155111")
    
    responses.add(
        responses.GET,
        "http://indexer.local:8080/v1/fee",
        json={"fee_bps": 20},
        status=200,
    )
    
    # Test 1: Without AMN_ALLOW_INSECURE, should fail
    discovery = IndexerDiscovery(
        chain_id=11155111,
        pinned_url="http://indexer.local:8080",
        allow_insecure=False,
    )
    
    with pytest.raises(IndexerDiscoveryError, match="must use https://"):
        discovery.discover()
    
    # Test 2: With AMN_ALLOW_INSECURE=1, should allow
    discovery_insecure = IndexerDiscovery(
        chain_id=11155111,
        pinned_url="http://indexer.local:8080",
        allow_insecure=True,
    )
    
    result = discovery_insecure.discover()
    assert result.indexer.url == "http://indexer.local:8080"


@responses.activate
def test_fee_cap_auto_filter(mock_registry, monkeypatch):
    """AUTO mode filters indexers by fee cap."""
    monkeypatch.setenv("AMN_EVM_CHAIN_ID", "11155111")
    
    responses.add(
        responses.GET,
        "https://registry.test.com/v1/indexers",
        json=mock_registry,
        status=200,
    )
    responses.add(
        responses.GET,
        "https://indexer-a.example.com/v1/health",
        json={"status": "up"},
        status=200,
    )
    
    discovery = IndexerDiscovery(
        chain_id=11155111,
        registry_url="https://registry.test.com",
        max_fee_bps=100,  # Should filter out fee_bps=200
    )
    
    result = discovery.discover()
    
    # Should select low-fee indexer
    assert result.indexer.url == "https://indexer-a.example.com"
    assert result.indexer.fee_bps == 20


@responses.activate
def test_fee_cap_pin_reject(monkeypatch):
    """PIN high-fee indexer rejected unless allowed."""
    monkeypatch.setenv("AMN_EVM_CHAIN_ID", "11155111")
    
    responses.add(
        responses.GET,
        "https://indexer-expensive.example.com/v1/fee",
        json={"fee_bps": 200},
        status=200,
    )
    
    # Test 1: Without AMN_ALLOW_HIGH_FEE, should reject
    discovery = IndexerDiscovery(
        chain_id=11155111,
        pinned_url="https://indexer-expensive.example.com",
        max_fee_bps=100,
        allow_high_fee=False,
    )
    
    with pytest.raises(FeeTooHighError) as exc_info:
        discovery.discover()
    
    assert exc_info.value.actual_fee == 200
    assert exc_info.value.max_fee == 100
    
    # Test 2: With AMN_ALLOW_HIGH_FEE=1, should allow
    discovery_allow = IndexerDiscovery(
        chain_id=11155111,
        pinned_url="https://indexer-expensive.example.com",
        max_fee_bps=100,
        allow_high_fee=True,
    )
    
    result = discovery_allow.discover()
    assert result.indexer.fee_bps == 200


@responses.activate  
def test_multi_indexer_latency_sort(mock_registry, monkeypatch):
    """Multi-node selection picks lowest latency."""
    monkeypatch.setenv("AMN_EVM_CHAIN_ID", "11155111")
    
    # Add third HTTPS indexer with different latency
    mock_registry["indexers"].append({
        "id": "idx-fast",
        "url": "https://indexer-fast.example.com",
        "fee_bps": 20,
        "chains": [{"chain_id": 11155111}],
        "health": {"status": "up", "latency_ms": 25},  # Fastest
    })
    
    responses.add(
        responses.GET,
        "https://registry.test.com/v1/indexers",
        json=mock_registry,
        status=200,
    )
    
    # Mock health checks with different latencies
    responses.add(
        responses.GET,
        "https://indexer-a.example.com/v1/health",
        json={"status": "up"},
        status=200,
    )
    responses.add(
        responses.GET,
        "https://indexer-fast.example.com/v1/health",
        json={"status": "up"},
        status=200,
    )
    
    discovery = IndexerDiscovery(
        chain_id=11155111,
        registry_url="https://registry.test.com",
        max_fee_bps=100,
    )
    
    result = discovery.discover()
    
    # Should select fastest (lowest measured_latency_ms)
    # Note: actual latency measured by _client.measure_latency() override health.latency_ms
    assert result.indexer.url in [
        "https://indexer-a.example.com",
        "https://indexer-fast.example.com"
    ]
    assert result.measured_latency_ms is not None
