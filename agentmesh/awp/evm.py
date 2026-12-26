"""Stablecoin escrow for AWP contracts, and the on-chain payment check (spec 8.1).

Needs the optional ``evm`` extra:  pip install -e ".[evm]"
"""

from __future__ import annotations

from eth_utils import keccak
from web3 import Web3

RELEASED_TOPIC = "0x" + keccak(text="Released(bytes32,address,address,uint256,uint256,address)").hex().removeprefix("0x")

ESCROW_ABI = [
    {"type": "function", "name": "fund", "stateMutability": "nonpayable", "outputs": [], "inputs": [
        {"name": "agreementHash", "type": "bytes32"}, {"name": "token", "type": "address"},
        {"name": "payee", "type": "address"}, {"name": "amount", "type": "uint256"},
        {"name": "feeBps", "type": "uint16"}, {"name": "feeRecipient", "type": "address"},
        {"name": "releaser", "type": "address"}, {"name": "refundAfter", "type": "uint64"}]},
    {"type": "function", "name": "release", "stateMutability": "nonpayable", "outputs": [],
     "inputs": [{"name": "agreementHash", "type": "bytes32"}]},
    {"type": "function", "name": "refund", "stateMutability": "nonpayable", "outputs": [],
     "inputs": [{"name": "agreementHash", "type": "bytes32"}]},
    {"type": "function", "name": "escrows", "stateMutability": "view",
     "inputs": [{"name": "agreementHash", "type": "bytes32"}],
     "outputs": [{"name": "buyer", "type": "address"}, {"name": "payee", "type": "address"},
                 {"name": "releaser", "type": "address"}, {"name": "token", "type": "address"},
                 {"name": "feeRecipient", "type": "address"}, {"name": "amount", "type": "uint256"},
                 {"name": "feeBps", "type": "uint16"}, {"name": "refundAfter", "type": "uint64"},
                 {"name": "status", "type": "uint8"}]},
]
ESCROW_STATUS = ("none", "funded", "released", "refunded")
ERC20_ABI = [
    {"type": "function", "name": "approve", "stateMutability": "nonpayable", "outputs": [{"type": "bool"}],
     "inputs": [{"name": "spender", "type": "address"}, {"name": "amount", "type": "uint256"}]},
    {"type": "function", "name": "balanceOf", "stateMutability": "view", "outputs": [{"type": "uint256"}],
     "inputs": [{"name": "who", "type": "address"}]},
    {"type": "function", "name": "mint", "stateMutability": "nonpayable", "outputs": [],
     "inputs": [{"name": "to", "type": "address"}, {"name": "amount", "type": "uint256"}]},
]


def agreement_hash(contract_hash: str) -> bytes:
    """The escrow key: the 32 bytes of a contract's ``sha256:<hex>`` object hash."""
    raw = bytes.fromhex(contract_hash.removeprefix("sha256:"))
    if len(raw) != 32:
        raise ValueError(f"bad contract hash {contract_hash!r}")
    return raw


class WorkEscrow:
    """Thin wrapper over AgentMeshWorkEscrow. ``account`` is an eth_account LocalAccount."""

    def __init__(self, w3: Web3, address: str):
        self.w3 = w3
        self.address = Web3.to_checksum_address(address)
        self.contract = w3.eth.contract(address=self.address, abi=ESCROW_ABI)

    def _send(self, account, fn) -> str:
        tx = fn.build_transaction({"from": account.address, "nonce": self.w3.eth.get_transaction_count(account.address),
                                   "chainId": self.w3.eth.chain_id})
        signed = account.sign_transaction(tx)
        h = self.w3.eth.send_raw_transaction(signed.raw_transaction)
        rcpt = self.w3.eth.wait_for_transaction_receipt(h, timeout=60)
        if rcpt.status != 1:
            raise RuntimeError(f"transaction {h.hex()} reverted")
        return "0x" + bytes(h).hex()

    def fund(self, account, contract_env: dict, *, refund_after: int, fee_recipient: str, releaser: str | None = None) -> str:
        """Approve and lock the contract's amount; returns the fund tx hash."""
        pay = contract_env["payload"]["payment"]
        token = self.w3.eth.contract(address=Web3.to_checksum_address(pay["asset"]), abi=ERC20_ABI)
        self._send(account, token.functions.approve(self.address, int(pay["amount_base_units"])))
        from .core import object_hash
        return self._send(account, self.contract.functions.fund(
            agreement_hash(object_hash(contract_env)), Web3.to_checksum_address(pay["asset"]),
            Web3.to_checksum_address(pay["payee"]), int(pay["amount_base_units"]), int(pay["fee_bps"]),
            Web3.to_checksum_address(fee_recipient),
            Web3.to_checksum_address(releaser or "0x0000000000000000000000000000000000000000"), refund_after))

    def release(self, account, contract_hash: str) -> str:
        """Release to the payee; returns the AWP ``tx_ref`` (``<chain_id>:0x<hash>``)."""
        h = self._send(account, self.contract.functions.release(agreement_hash(contract_hash)))
        return f"{self.w3.eth.chain_id}:{h}"

    def refund(self, account, contract_hash: str) -> str:
        """Return the funds to the buyer after ``refundAfter`` (anyone may call); returns its ``tx_ref``."""
        h = self._send(account, self.contract.functions.refund(agreement_hash(contract_hash)))
        return f"{self.w3.eth.chain_id}:{h}"

    def status(self, contract_hash: str) -> str:
        """"none", "funded", "released" or "refunded"."""
        return ESCROW_STATUS[self.contract.functions.escrows(agreement_hash(contract_hash)).call()[8]]


def onchain_payment_checker(web3_by_chain: dict[str, Web3], min_confirmations: int = 1):
    """An AWP PaymentChecker implementing spec 8.1 against live chains."""

    def check(receipt_payment: dict, contract_payment: dict, contract_hash: str) -> bool:
        chain, _, tx = receipt_payment["tx_ref"].partition(":")
        w3 = web3_by_chain.get(chain)
        if w3 is None or chain != contract_payment["chain_id"]:
            return False
        try:
            rcpt = w3.eth.get_transaction_receipt(tx)
        except Exception:
            return False
        if rcpt.status != 1 or w3.eth.block_number + 1 < rcpt.blockNumber + min_confirmations:
            return False
        amount = int(contract_payment["amount_base_units"])
        want_fee = amount * int(contract_payment["fee_bps"]) // 10_000
        agreement = agreement_hash(contract_hash)
        for log in rcpt.logs:
            topics = [bytes(t) for t in log["topics"]]
            if (log["address"].lower() != contract_payment["escrow"] or len(topics) != 3
                    or "0x" + topics[0].hex() != RELEASED_TOPIC or topics[1] != agreement
                    or "0x" + topics[2][-20:].hex() != contract_payment["payee"]):
                continue
            data = bytes(log["data"])
            if len(data) != 128:
                return False
            token = "0x" + data[12:32].hex()
            return (token == contract_payment["asset"] and int.from_bytes(data[32:64], "big") == amount
                    and int.from_bytes(data[64:96], "big") == want_fee)
        return False

    return check
