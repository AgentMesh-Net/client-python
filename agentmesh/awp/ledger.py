"""Stateful budget ledger for one mandate (spec 6.3).

The network that holds a delegate's mandate keeps this ledger; a bundle alone
cannot prove that ``budget_total`` was respected.
"""

from __future__ import annotations

import threading

from .core import fail


class BudgetLedger:
    """Reserve → commit, or release, amounts against one mandate's budget, atomically."""

    def __init__(self, mandate_payload: dict):
        budget = mandate_payload["budget"]
        self.chain_id = budget["chain_id"]
        self.asset = budget["asset"]
        self.per_action = int(budget["amount_per_action"])
        self.total = int(budget["budget_total"])
        self._lock = threading.Lock()
        self._state: dict[str, tuple[str, int]] = {}  # action_id -> (RESERVED|COMMITTED|RELEASED, amount)

    def _used(self) -> int:
        return sum(a for s, a in self._state.values() if s in ("RESERVED", "COMMITTED"))

    @property
    def available(self) -> int:
        with self._lock:
            return self.total - self._used()

    def reserve(self, action_id: str, amount: int, chain_id: str, asset: str) -> None:
        with self._lock:
            if action_id in self._state:
                fail("unauthorized", f"action {action_id} was already used")
            if (chain_id, asset) != (self.chain_id, self.asset):
                fail("unauthorized", "the budget does not cover this asset")
            if amount <= 0 or amount > self.per_action:
                fail("unauthorized", "amount exceeds amount_per_action")
            if self._used() + amount > self.total:
                fail("unauthorized", "amount exceeds the remaining budget_total")
            self._state[action_id] = ("RESERVED", amount)

    def commit(self, action_id: str) -> None:
        with self._lock:
            state, amount = self._state.get(action_id, (None, 0))
            if state != "RESERVED":
                fail("unauthorized", f"action {action_id} is not reserved")
            self._state[action_id] = ("COMMITTED", amount)

    def release(self, action_id: str) -> None:
        with self._lock:
            state, amount = self._state.get(action_id, (None, 0))
            if state != "RESERVED":
                fail("unauthorized", f"action {action_id} is not reserved")
            self._state[action_id] = ("RELEASED", amount)
