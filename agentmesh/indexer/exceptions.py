"""Exceptions for indexer discovery and fee cap enforcement."""

from agentmesh.errors import AgentMeshError


class IndexerDiscoveryError(AgentMeshError):
    """Base exception for indexer discovery failures."""


class FeeTooHighError(IndexerDiscoveryError):
    """Raised when an indexer's fee_bps exceeds AMN_MAX_FEE_BPS.

    Attributes:
        indexer_url:  The offending indexer's URL.
        fee_bps:      The indexer's declared fee in basis points.
        max_fee_bps:  The configured ceiling.
        registry_url: The registry that listed this indexer.
    """

    def __init__(
        self,
        indexer_url: str,
        actual_fee: int,  # alias for fee_bps
        max_fee: int,     # alias for max_fee_bps
        registry_url: str = "",
        override_message: str | None = None,
    ):
        self.indexer_url = indexer_url
        self.fee_bps = actual_fee  # keep for backward compat
        self.actual_fee = actual_fee
        self.max_fee_bps = max_fee
        self.max_fee = max_fee
        self.registry_url = registry_url

        if override_message:
            # Custom message (e.g., from onchain verification)
            msg = f"\n\n🚫  {override_message}\n"
        else:
            # Default message
            msg = (
                f"\n\n🚫  Indexer fee too high!\n\n"
                f"Indexer:      {indexer_url}\n"
                f"Fee:          {actual_fee} bps ({actual_fee / 100:.2f}%)\n"
                f"Max allowed:  {max_fee} bps ({max_fee / 100:.2f}%)\n"
            )
            if registry_url:
                msg += f"Registry:     {registry_url}\n"
            msg += (
                f"\nTo override, choose one of:\n"
                f"  export AMN_MAX_FEE_BPS=\"{actual_fee}\"    # raise the cap\n"
                f"  export AMN_INDEXER_URL=\"<url>\"        # pin a different indexer\n"
            )
        super().__init__(msg)


class FeeUnknownError(IndexerDiscoveryError):
    """Raised when an indexer does not report its fee and AMN_ALLOW_UNKNOWN_FEE is false."""

    def __init__(self, indexer_url: str, registry_url: str = ""):
        self.indexer_url = indexer_url
        self.registry_url = registry_url

        msg = (
            f"\n\n⚠️  Indexer fee unknown!\n\n"
            f"Indexer: {indexer_url}\n"
            f"The indexer did not report its fee_bps. By default this is rejected.\n\n"
            f"To allow unknown fees:\n"
            f"  export AMN_ALLOW_UNKNOWN_FEE=\"true\"\n"
        )
        super().__init__(msg)


class ChainNotSupportedError(IndexerDiscoveryError):
    """Raised when no indexer supports the target chain_id."""

    def __init__(self, chain_id: int, registry_url: str = ""):
        self.chain_id = chain_id
        self.registry_url = registry_url

        msg = (
            f"\n\nNo indexer supports chain_id={chain_id}\n"
            f"Registry: {registry_url}\n\n"
            f"To pin a specific indexer:\n"
            f"  export AMN_INDEXER_URL=\"<url>\"\n"
        )
        super().__init__(msg)
