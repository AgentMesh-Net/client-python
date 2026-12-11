"""High-level builders for AWP 2.0-draft objects.

A :class:`Principal` is a person or company with a root key. It binds agent
deployments and gives them mandates; an :class:`Agent` then signs contracts,
signatures, deliveries and verifications on the principal's behalf.

    acme = Principal.generate("organization", "Acme Ltd", network_id="net:demo")
    bot = acme.deploy_agent()
    bot.mandate = acme.grant(bot, actions=["sign_contract"], chain_id="31337", asset=USD,
                             amount_per_action="500000000", budget_total="2000000000")
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone

from .core import Key, object_hash, sign_envelope, terms_hash


def ts(dt: datetime | None = None) -> str:
    """An AWP timestamp (YYYY-MM-DDTHH:MM:SSZ), now by default."""
    return (dt or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _oid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:16]}"


class Principal:
    """A responsible person or organization, holding its root key."""

    def __init__(self, key: Key, kind: str, display_name: str, *, network_id: str,
                 verification_level: str = "self", attestations: list | None = None,
                 affiliations: list | None = None):
        self.key = key
        self.kind = kind
        self.display_name = display_name
        self.network_id = network_id
        self.verification_level = verification_level
        self.attestations = attestations or []
        self.affiliations = affiliations or []
        self._binding_versions: dict[str, int] = {}

    @classmethod
    def generate(cls, kind: str, display_name: str, **kw) -> "Principal":
        return cls(Key.generate(), kind, display_name, **kw)

    @property
    def principal_id(self) -> str:
        return self.key.principal_id

    def _root(self, object_type: str, payload: dict, created_at: str | None = None) -> dict:
        return sign_envelope(key=self.key, object_type=object_type, object_id=_oid(object_type[:4]),
                             network_id=self.network_id, created_at=created_at or ts(), payload=payload)

    def profile(self) -> dict:
        """The signed ``principal`` object."""
        return self._root("principal", {
            "principal_id": self.principal_id, "kind": self.kind, "display_name": self.display_name,
            "verification_level": self.verification_level, "attestations": self.attestations,
            "affiliations": self.affiliations})

    def deploy_agent(self, key: Key | None = None) -> "Agent":
        """A new agent deployment acting for this principal (not yet bound)."""
        return Agent(key or Key.generate(), self)

    def bind(self, agent: "Agent", *, status: str = "active", valid_from: str | None = None,
             expires_in: timedelta = timedelta(days=365)) -> dict:
        """Sign the next binding version for ``agent``: bind, renew, suspend or revoke it (spec 6.4)."""
        version = self._binding_versions.get(agent.deployment_id, 0) + 1
        self._binding_versions[agent.deployment_id] = version
        start = valid_from or ts()
        expires = ts(datetime.strptime(start, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) + expires_in)
        env = self._root("binding", {
            "principal_id": self.principal_id, "deployment_id": agent.deployment_id,
            "deployment_pubkey": agent.key.pubkey_b64, "binding_version": version, "status": status,
            "valid_from": start, "expires_at": expires}, created_at=start)
        agent.binding_hash = object_hash(env)
        return env

    def revoke(self, agent: "Agent", *, valid_from: str | None = None) -> dict:
        return self.bind(agent, status="revoked", valid_from=valid_from)

    def grant(self, agent: "Agent", *, actions: list[str], chain_id: str, asset: str,
              amount_per_action: str, budget_total: str, counterparties: list[str] | None = None,
              max_depth: int = 0, expires_in: timedelta = timedelta(days=180)) -> dict:
        """Sign a root mandate for ``agent`` under its current binding and attach it to the agent."""
        if agent.binding_hash is None:
            raise ValueError("bind the agent before granting it a mandate")
        now = datetime.now(timezone.utc)
        env = self._root("mandate", _mandate_payload(
            self.principal_id, agent.deployment_id, agent.binding_hash, None, actions, chain_id, asset,
            amount_per_action, budget_total, counterparties, ts(now), ts(now + expires_in), max_depth))
        agent.mandate_hash = object_hash(env)
        return env

    def sign(self, object_type: str, payload: dict) -> dict:
        """Sign any object with the root key, e.g. a contract signature by the company itself."""
        return self._root(object_type, payload)


def _mandate_payload(principal_id, deployment_id, binding_hash, parent, actions, chain_id, asset,
                     amount_per_action, budget_total, counterparties, valid_from, expires_at, max_depth):
    return {"principal_id": principal_id, "delegate_deployment_id": deployment_id, "binding_hash": binding_hash,
            "parent_mandate_hash": parent, "allowed_actions": list(actions),
            "budget": {"chain_id": chain_id, "asset": asset, "amount_per_action": amount_per_action,
                       "budget_total": budget_total},
            "counterparties": counterparties, "valid_from": valid_from, "expires_at": expires_at,
            "max_depth": max_depth}


class Agent:
    """An agent deployment: signs for its principal under a mandate."""

    def __init__(self, key: Key, principal: Principal):
        self.key = key
        self.principal = principal
        self.binding_hash: str | None = None
        self.mandate_hash: str | None = None

    @property
    def deployment_id(self) -> str:
        return self.key.deployment_id

    def sign(self, object_type: str, payload: dict) -> dict:
        if self.mandate_hash is None:
            raise ValueError("this agent has no mandate")
        return sign_envelope(key=self.key, object_type=object_type, object_id=_oid(object_type[:4]),
                             network_id=self.principal.network_id, created_at=ts(), payload=payload,
                             principal_id=self.principal.principal_id, mandate_hash=self.mandate_hash)

    def delegate(self, sub: "Agent", sub_binding_hash: str, *, actions: list[str], parent_payload: dict,
                 expires_in: timedelta = timedelta(days=30)) -> dict:
        """Sign a narrower mandate for ``sub`` (which the principal has bound) under this agent's mandate."""
        now = datetime.now(timezone.utc)
        b = parent_payload["budget"]
        env = self.sign("mandate", _mandate_payload(
            self.principal.principal_id, sub.deployment_id, sub_binding_hash, self.mandate_hash, actions,
            b["chain_id"], b["asset"], b["amount_per_action"], b["budget_total"], parent_payload["counterparties"],
            ts(now), min(ts(now + expires_in), parent_payload["expires_at"]), 0))
        sub.binding_hash = sub_binding_hash
        sub.mandate_hash = object_hash(env)
        return env


# ── object payloads ───────────────────────────────────────────────────────────

def contract_payload(*, contract_id: str, buyer: str, provider: str, verifier: str, terms: dict,
                     chain_id: str, asset: str, amount_base_units: str, fee_bps: int, fee_recipient: str,
                     escrow: str, payee: str, delivery_due_at: str, review_due_at: str,
                     dispute_policy_id: str = "named-reviewer-v1", split: list | None = None) -> dict:
    p = {"contract_id": contract_id, "buyer_principal_id": buyer, "provider_principal_id": provider,
         "verifier_principal_id": verifier, "terms": terms, "terms_hash": terms_hash(terms),
         "payment": {"chain_id": chain_id, "asset": asset.lower(), "amount_base_units": amount_base_units,
                     "fee_bps": fee_bps, "fee_recipient": fee_recipient, "escrow": escrow.lower(),
                     "payee": payee.lower()},
         "deadlines": {"delivery_due_at": delivery_due_at, "review_due_at": review_due_at},
         "dispute_policy_id": dispute_policy_id}
    if split:
        p["split"] = split
    return p


def signature_payload(contract_env: dict, role: str, principal_id: str, relationships: list | None = None) -> dict:
    return {"contract_hash": object_hash(contract_env), "role": role, "principal_id": principal_id,
            "terms_hash": contract_env["payload"]["terms_hash"], "declared_relationships": relationships or []}


def artifact(name: str, content: bytes, media_type: str, uri: str) -> dict:
    return {"name": name, "hash_algorithm": "sha256", "digest": hashlib.sha256(content).hexdigest(),
            "size_bytes": len(content), "media_type": media_type, "uri": uri}


def delivery_payload(contract_env: dict, artifacts: list[dict]) -> dict:
    return {"contract_hash": object_hash(contract_env), "artifacts": artifacts, "submitted_at": ts()}


def verification_payload(contract_env: dict, delivery_env: dict, verdict: str, reasons: str = "",
                         relationships: list | None = None) -> dict:
    return {"contract_hash": object_hash(contract_env), "delivery_hash": object_hash(delivery_env),
            "verdict": verdict, "reasons": reasons, "declared_relationships": relationships or [],
            "checked_at": ts()}
