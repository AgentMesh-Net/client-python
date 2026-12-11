"""HTTP client for an AWP micro-network gateway (spec section 9.1, /v2)."""

from __future__ import annotations

import requests

from .core import AWPError


class GatewayClient:
    def __init__(self, base_url: str, timeout: float = 30.0, session: requests.Session | None = None):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = session or requests.Session()

    def _call(self, method: str, path: str, **kw):
        resp = self.session.request(method, self.base_url + path, timeout=self.timeout, **kw)
        try:
            body = resp.json()
        except ValueError:
            body = None
        if resp.status_code >= 400:
            if isinstance(body, dict) and "code" in body:
                raise AWPError(body["code"], body.get("message", ""))
            raise AWPError("http_error", f"{method} {path}: HTTP {resp.status_code}")
        return body

    def network(self) -> dict:
        """{"object_hash", "envelope"} of the gateway's network descriptor."""
        return self._call("GET", "/v2/network")

    def submit(self, envelope: dict) -> str:
        """Submit one signed object; returns its object hash."""
        return self._call("POST", "/v2/objects", json=envelope)["object_hash"]

    def submit_all(self, *envelopes: dict) -> list[str]:
        return [self.submit(e) for e in envelopes]

    def get(self, object_hash: str) -> dict:
        return self._call("GET", f"/v2/objects/{object_hash}")

    def list(self, **filters) -> list[dict]:
        """Filters: type, contract_hash, principal_id, deployment_id, limit."""
        return self._call("GET", "/v2/objects", params=filters)["items"]

    def issue_receipt(self, contract_hash: str, delivery_hash: str, verification_hash: str, tx_ref: str) -> dict:
        """Ask the gateway to check everything, including payment on chain, and sign a receipt.

        Returns {"receipt_hash", "bundle"}.
        """
        return self._call("POST", "/v2/receipts", json={
            "contract_hash": contract_hash, "delivery_hash": delivery_hash,
            "verification_hash": verification_hash, "tx_ref": tx_ref})

    def bundle(self, receipt_hash: str) -> dict:
        return self._call("GET", f"/v2/receipts/{receipt_hash}/bundle")

    def verify(self, receipt_hash: str, bundle: dict) -> dict:
        """{"valid": true, "receipt": …} or {"valid": false, "code", "message"}."""
        return self._call("POST", "/v2/receipts/verify", json={"receipt_hash": receipt_hash, "bundle": bundle})
