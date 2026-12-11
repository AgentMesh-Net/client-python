"""Data types for indexer discovery and selection."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ChainSupport:
    """A chain that an indexer supports."""

    chain_id: int
    settlement_contract: str | None = None
    rpc_hints: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict) -> "ChainSupport":
        return cls(
            chain_id=int(d["chain_id"]),
            settlement_contract=d.get("settlement_contract"),
            rpc_hints=d.get("rpc_hints") or [],
        )


@dataclass
class HealthInfo:
    """Health status of an indexer."""

    status: str  # "ok" | "degraded" | "down"
    latency_ms: int | None = None

    @classmethod
    def from_dict(cls, d: dict) -> "HealthInfo":
        return cls(
            status=d.get("status", "unknown"),
            latency_ms=d.get("latency_ms"),
        )


@dataclass
class IndexerInfo:
    """Metadata about a single indexer endpoint."""

    url: str
    name: str | None = None
    region: str | None = None
    version: str | None = None
    chains: list[ChainSupport] = field(default_factory=list)
    fee_bps: int | None = None
    min_fee_bps: int | None = None
    max_fee_bps: int | None = None
    updated_at: str | None = None
    health: HealthInfo | None = None

    @classmethod
    def from_dict(cls, d: dict) -> "IndexerInfo":
        chains_raw = d.get("chains") or []
        chains = [ChainSupport.from_dict(c) for c in chains_raw]

        health_raw = d.get("health")
        health = HealthInfo.from_dict(health_raw) if health_raw else None

        return cls(
            url=d["url"].rstrip("/"),
            name=d.get("name"),
            region=d.get("region"),
            version=d.get("version"),
            chains=chains,
            fee_bps=d.get("fee_bps"),
            min_fee_bps=d.get("min_fee_bps"),
            max_fee_bps=d.get("max_fee_bps"),
            updated_at=d.get("updated_at"),
            health=health,
        )

    def supports_chain(self, chain_id: int) -> bool:
        """Return True if this indexer lists *chain_id* in its chains."""
        return any(c.chain_id == chain_id for c in self.chains)


@dataclass
class SelectedIndexer:
    """Result of the discovery process — the chosen indexer."""

    indexer: IndexerInfo
    measured_latency_ms: int | None = None
    reason: str = ""
