"""Onchain escrow fee verification.

This module verifies escrow contract fees directly from the blockchain
before settlement operations, protecting users from high fees or fake contracts.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from web3 import Web3
from web3.exceptions import ContractLogicError

if TYPE_CHECKING:
    from eth_typing import ChecksumAddress

from agentmesh.indexer.exceptions import FeeTooHighError

_LOG = logging.getLogger(__name__)

# Minimal ABI for feeBps() and feeRecipient()
ESCROW_FEE_ABI = [
    {
        "inputs": [],
        "name": "feeBps",
        "outputs": [{"type": "uint16"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [],
        "name": "feeRecipient",
        "outputs": [{"type": "address"}],
        "stateMutability": "view",
        "type": "function",
    },
]


def verify_escrow_fee(
    escrow_address: str,
    rpc_url: str,
    max_fee_bps: int,
    allow_high_fee: bool = False,
) -> tuple[int, str]:
    """Verify escrow fee configuration onchain.
    
    Reads feeBps() and feeRecipient() from the escrow contract to:
    1. Enforce fee cap (max_fee_bps) protection
    2. Log the actual fee recipient for audit trail
    3. Detect fake/malicious contracts early
    
    Args:
        escrow_address: Ethereum address of escrow contract
        rpc_url: RPC endpoint URL
        max_fee_bps: Maximum allowed fee in basis points (default 100 = 1%)
        allow_high_fee: If True, allow fees > max_fee_bps (for dev/override)
    
    Returns:
        tuple of (fee_bps, fee_recipient_address)
    
    Raises:
        FeeTooHighError: If onchain fee > max_fee_bps and not allowed
        ValueError: If contract call fails or invalid response
    
    Example:
        >>> fee_bps, recipient = verify_escrow_fee(
        ...     escrow_address="0xf2223eA479736FA2c70fa0BB1430346D937C7C3C",
        ...     rpc_url="https://rpc.sepolia.org",
        ...     max_fee_bps=100,
        ... )
        >>> print(f"Onchain fee: {fee_bps} bps -> {recipient}")
        Onchain fee: 20 bps -> 0x664031aABAbeC741a472249ADE1f950992Ff3112
    """
    w3 = Web3(Web3.HTTPProvider(rpc_url))
    
    if not w3.is_connected():
        raise ValueError(f"Failed to connect to RPC: {rpc_url}")
    
    # Checksum address
    try:
        escrow_addr: ChecksumAddress = w3.to_checksum_address(escrow_address)
    except ValueError as exc:
        raise ValueError(f"Invalid escrow address {escrow_address}: {exc}")
    
    # Create contract instance
    contract = w3.eth.contract(address=escrow_addr, abi=ESCROW_FEE_ABI)
    
    # Read feeBps
    try:
        fee_bps = contract.functions.feeBps().call()
    except ContractLogicError as exc:
        raise ValueError(
            f"Failed to read feeBps() from escrow {escrow_address}. "
            f"Contract may not be AgentMeshEscrow: {exc}"
        )
    except Exception as exc:
        raise ValueError(f"Error calling feeBps(): {exc}")
    
    # Read feeRecipient
    try:
        fee_recipient = contract.functions.feeRecipient().call()
    except Exception as exc:
        raise ValueError(f"Error calling feeRecipient(): {exc}")
    
    # Validate types
    if not isinstance(fee_bps, int):
        raise ValueError(f"feeBps() returned non-integer: {fee_bps}")
    
    if not isinstance(fee_recipient, str):
        raise ValueError(f"feeRecipient() returned non-address: {fee_recipient}")
    
    # Enforce fee cap
    if fee_bps > max_fee_bps:
        if allow_high_fee:
            _LOG.warning(
                "Onchain escrow fee %d bps exceeds cap %d bps, "
                "but AMN_ALLOW_HIGH_FEE=1 — allowing",
                fee_bps, max_fee_bps
            )
        else:
            raise FeeTooHighError(
                indexer_url=escrow_address,
                actual_fee=fee_bps,
                max_fee=max_fee_bps,
                registry_url="onchain",
                override_message=(
                    f"Onchain escrow fee {fee_bps} bps exceeds cap {max_fee_bps} bps. "
                    f"To override, set AMN_ALLOW_HIGH_FEE=1 (verify fee recipient first!)"
                ),
            )
    
    _LOG.info(
        "Onchain fee verified: %d bps -> %s (cap: %d bps)",
        fee_bps, fee_recipient, max_fee_bps
    )
    
    return fee_bps, fee_recipient
