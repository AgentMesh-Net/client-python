"""Evidence bundles, authority resolution, contract activation, receipt validity.

Spec sections 6-9.
"""

from __future__ import annotations

from typing import Callable, Iterable

from .core import AWPError, check_ts, fail, is_root_signed, object_hash, verify_envelope
from .objects import validate_object

MAX_CHAIN = 8
PaymentChecker = Callable[[dict, dict, str], bool]
"""(receipt_payment, contract_payment, contract_hash) -> True when the payment is confirmed (spec 8.1)."""


class Bundle:
    """A set of envelopes indexed by object hash. Objects are checked on first use."""

    def __init__(self, objects: Iterable[dict]):
        self._by_hash: dict[str, dict] = {}
        for env in objects:
            self._by_hash.setdefault(object_hash(env), env)
        self._checked: set[str] = set()

    @classmethod
    def from_json(cls, data: dict) -> "Bundle":
        if not isinstance(data, dict) or data.get("bundle_version") != "2.0-draft" \
                or not isinstance(data.get("objects"), list):
            fail("bad_object", "not a 2.0-draft evidence bundle")
        return cls(data["objects"])

    def to_json(self) -> dict:
        return {"bundle_version": "2.0-draft", "objects": list(self._by_hash.values())}

    def get(self, h: str, object_type: str) -> dict:
        env = self._by_hash.get(h)
        if env is None:
            fail("missing_object", f"{object_type} {h} is not in the bundle")
        if h not in self._checked:
            verify_envelope(env)
            validate_object(env)
            self._checked.add(h)
        if env["object_type"] != object_type:
            fail("bad_object", f"{h} is a {env['object_type']}, expected {object_type}")
        return env

    def of_type(self, object_type: str) -> list[tuple[str, dict]]:
        return [(h, e) for h, e in self._by_hash.items() if e.get("object_type") == object_type]

    def principal(self, principal_id: str) -> dict:
        for h, env in self.of_type("principal"):
            if env.get("payload", {}).get("principal_id") == principal_id:
                return self.get(h, "principal")["payload"]
        fail("missing_object", f"principal object for {principal_id} is not in the bundle")


def _within(t, payload: dict) -> bool:
    return check_ts(payload["valid_from"], "valid_from") <= t < check_ts(payload["expires_at"], "expires_at")


def bindings_for(bundle: Bundle, principal_id: str, deployment_id: str) -> list[tuple[str, dict]]:
    """All valid bindings in the bundle for one principal and deployment; versions must be unique."""
    out, versions = [], {}
    for h, env in bundle.of_type("binding"):
        p = env.get("payload")
        if isinstance(p, dict) and p.get("principal_id") == principal_id and p.get("deployment_id") == deployment_id:
            b = bundle.get(h, "binding")["payload"]
            if b["binding_version"] in versions:
                fail("bad_object", f"two bindings for {deployment_id} share version {b['binding_version']}")
            versions[b["binding_version"]] = h
            out.append((h, b))
    return out


def binding_in_effect(bundle: Bundle, principal_id: str, deployment_id: str, t) -> tuple[str, dict]:
    """The highest-version binding whose valid_from <= t (6.4)."""
    started = [(h, b) for h, b in bindings_for(bundle, principal_id, deployment_id)
               if check_ts(b["valid_from"], "valid_from") <= t]
    if not started:
        fail("unauthorized", f"no binding of {deployment_id} is in effect at {t:%Y-%m-%dT%H:%M:%SZ}")
    return max(started, key=lambda hb: hb[1]["binding_version"])


def signing_deployments(bundle: Bundle, env: dict) -> set[str]:
    """The deployment that signed ``env`` and every delegator in its mandate chain (6.4)."""
    out = set()
    for _ in range(MAX_CHAIN + 1):
        if is_root_signed(env):
            break
        out.add(env["signer"]["deployment_id"])
        env = bundle.get(env["signer"]["mandate_hash"], "mandate")
        if env["payload"]["parent_mandate_hash"] is None:
            break
    return out


def check_mandate(bundle: Bundle, mandate_hash: str, t, depth: int = 0) -> dict:
    """Return the mandate payload if the mandate and its whole chain are valid at ``t`` (6.2)."""
    if depth >= MAX_CHAIN:
        fail("unauthorized", "mandate chain longer than 8")
    env = bundle.get(mandate_hash, "mandate")
    m = env["payload"]
    if not _within(t, m):
        fail("unauthorized", f"mandate {mandate_hash} is not valid at {t:%Y-%m-%dT%H:%M:%SZ}")
    if m["parent_mandate_hash"] is None:
        return m
    parent = check_mandate(bundle, m["parent_mandate_hash"], t, depth + 1)
    if "delegate" not in parent["allowed_actions"] or parent["max_depth"] < 1:
        fail("unauthorized", "the parent mandate does not allow delegation")
    if m["principal_id"] != parent["principal_id"]:
        fail("unauthorized", "a delegated mandate must keep the parent's principal")
    if not set(m["allowed_actions"]) <= set(parent["allowed_actions"]):
        fail("unauthorized", "a delegated mandate allows actions its parent does not")
    if m["max_depth"] > parent["max_depth"] - 1:
        fail("unauthorized", "a delegated mandate must reduce max_depth")
    if check_ts(m["valid_from"], "valid_from") < check_ts(parent["valid_from"], "valid_from") or \
            check_ts(m["expires_at"], "expires_at") > check_ts(parent["expires_at"], "expires_at"):
        fail("unauthorized", "a delegated mandate outlives its parent")
    cb, pb = m["budget"], parent["budget"]
    if (cb["chain_id"], cb["asset"]) != (pb["chain_id"], pb["asset"]) or \
            int(cb["amount_per_action"]) > int(pb["amount_per_action"]) or \
            int(cb["budget_total"]) > int(pb["budget_total"]):
        fail("unauthorized", "a delegated mandate widens the budget")
    if parent["counterparties"] is not None and (
            m["counterparties"] is None or not set(m["counterparties"]) <= set(parent["counterparties"])):
        fail("unauthorized", "a delegated mandate widens counterparties")
    if env["signer"]["mandate_hash"] != m["parent_mandate_hash"]:
        fail("unauthorized", "a delegated mandate must be signed under its parent")
    authorize(bundle, env, m["principal_id"], "delegate", at=t, _depth=depth + 1)
    return m


def authorize(bundle: Bundle, env: dict, party: str, action: str, *,
              contract: dict | None = None, counterparty: str | None = None, at=None, _depth: int = 0) -> None:
    """Check that ``env``'s signer may perform ``action`` for principal ``party`` at ``at``
    (default: the object's created_at), per 6.1 and 6.4."""
    signer = env["signer"]
    if signer["principal_id"] != party:
        fail("unauthorized", f"{env['object_type']} is signed for {signer['principal_id']}, not {party}")
    if is_root_signed(env):
        return
    t = at if at is not None else check_ts(env["created_at"], "created_at")
    m = check_mandate(bundle, signer["mandate_hash"], t, _depth)
    if m["principal_id"] != party or m["delegate_deployment_id"] != signer["deployment_id"]:
        fail("unauthorized", "the mandate does not name this principal and deployment")
    b = bundle.get(m["binding_hash"], "binding")["payload"]
    if b["principal_id"] != party or b["deployment_id"] != signer["deployment_id"] \
            or b["deployment_pubkey"] != signer["pubkey"]:
        fail("unauthorized", "the binding does not match the signer")
    effective_hash, effective = binding_in_effect(bundle, party, signer["deployment_id"], t)
    if effective_hash != m["binding_hash"]:
        fail("unauthorized", f"binding version {b['binding_version']} was superseded by version "
                             f"{effective['binding_version']} ({effective['status']})")
    if b["status"] != "active" or not _within(t, b):
        fail("unauthorized", f"the binding is {b['status']} or not valid at signing time")
    if action not in m["allowed_actions"]:
        fail("unauthorized", f"the mandate does not allow {action}")
    if contract is not None and action == "sign_contract" and party == contract["buyer_principal_id"]:
        pay, bud = contract["payment"], m["budget"]
        if (pay["chain_id"], pay["asset"]) != (bud["chain_id"], bud["asset"]):
            fail("unauthorized", "the contract pays in an asset the mandate does not cover")
        if int(pay["amount_base_units"]) > int(bud["amount_per_action"]):
            fail("unauthorized", "the contract amount exceeds the mandate's amount_per_action")
    if counterparty is not None and m["counterparties"] is not None and counterparty not in m["counterparties"]:
        fail("unauthorized", "the counterparty is not allowed by the mandate")


def active_contract(bundle: Bundle, contract_hash: str) -> tuple[dict, list[dict]]:
    """Return (contract envelope, accepted signature envelopes) if the contract is active (section 7)."""
    c_env = bundle.get(contract_hash, "contract")
    c = c_env["payload"]
    other = {c["buyer_principal_id"]: c["provider_principal_id"], c["provider_principal_id"]: c["buyer_principal_id"]}
    signer_party = c_env["signer"]["principal_id"]
    authorize(bundle, c_env, signer_party, "sign_contract", contract=c, counterparty=other[signer_party])

    roles = {"buyer": c["buyer_principal_id"], "provider": c["provider_principal_id"],
             "verifier": c["verifier_principal_id"]}
    needed = {"buyer", "provider"} | ({"verifier"} if roles["verifier"] != roles["buyer"] else set())
    accepted: dict[str, dict] = {}  # role -> signature envelope
    for h, env in bundle.of_type("contract_signature"):
        if env.get("payload", {}).get("contract_hash") != contract_hash:
            continue
        try:
            s = bundle.get(h, "contract_signature")["payload"]
            role = s["role"]
            if role in accepted or role not in needed or s["principal_id"] != roles[role] \
                    or s["terms_hash"] != c["terms_hash"]:
                continue
            authorize(bundle, env, roles[role], "sign_contract", contract=c,
                      counterparty=other.get(roles[role]))
            accepted[role] = env
        except AWPError:
            continue
    missing = needed - set(accepted)
    if missing:
        fail("contract_not_active", f"no valid contract_signature for {sorted(missing)}")
    return c_env, list(accepted.values())


def _related(a: str, b: str, principals: dict[str, dict], declarations: list[tuple[str, list]]) -> bool:
    if b in principals[a]["affiliations"] or a in principals[b]["affiliations"]:
        return True
    for declarer, rels in declarations:
        named = {r["principal_id"] for r in rels}
        if (declarer == a and b in named) or (declarer == b and a in named):
            return True
    return False


def verify_receipt(bundle: Bundle, receipt_hash: str, payment_checker: PaymentChecker) -> dict:
    """Check every section 8 rule for a receipt. Returns a summary or raises AWPError."""
    r_env = bundle.get(receipt_hash, "receipt")
    r = r_env["payload"]

    n_env = bundle.get(r["network_hash"], "network")
    n = n_env["payload"]
    if n["network_id"] != r_env["network_id"] or r_env["signer"]["pubkey"] not in n["gateway_keys"]:
        fail("gateway_not_listed", "the receipt is not signed by a gateway of its network")

    c_env, sig_envs = active_contract(bundle, r["contract_hash"])
    c = c_env["payload"]
    signatures = [e["payload"] for e in sig_envs]
    if (r["buyer_principal_id"], r["provider_principal_id"]) != (c["buyer_principal_id"], c["provider_principal_id"]):
        fail("bad_object", "the receipt names different parties than the contract")
    if c["payment"]["fee_bps"] > n["max_fee_bps"]:
        fail("fee_over_cap", f"fee {c['payment']['fee_bps']} bps exceeds the network cap {n['max_fee_bps']}")

    d_env = bundle.get(r["delivery_hash"], "delivery")
    d = d_env["payload"]
    if d["contract_hash"] != r["contract_hash"]:
        fail("bad_object", "the delivery belongs to another contract")
    authorize(bundle, d_env, c["provider_principal_id"], "deliver")
    submitted = check_ts(d["submitted_at"], "submitted_at")
    if submitted > check_ts(c["deadlines"]["delivery_due_at"], "delivery_due_at"):
        fail("late_delivery", "the delivery was submitted after delivery_due_at")

    v_env = bundle.get(r["verification_hash"], "verification")
    v = v_env["payload"]
    authorize(bundle, v_env, c["verifier_principal_id"], "verify")
    if v["delivery_hash"] != r["delivery_hash"] or v["contract_hash"] != r["contract_hash"] \
            or v["verdict"] != "accepted":
        fail("not_accepted", "the designated verifier did not accept this delivery")

    checked_by_dep: dict[str, dict] = {}
    for h in r["bindings_checked"]:
        b = bundle.get(h, "binding")["payload"]
        if b["deployment_id"] in checked_by_dep:
            fail("bad_object", f"bindings_checked lists {b['deployment_id']} twice")
        checked_by_dep[b["deployment_id"]] = b
    deployments = set()
    for env in [c_env, *sig_envs, d_env, v_env]:
        deployments |= signing_deployments(bundle, env)
    for dep in sorted(deployments):
        b = checked_by_dep.get(dep)
        if b is None:
            fail("status_unchecked", f"the gateway did not check the binding status of {dep}")
        newest = max(x["binding_version"] for _, x in bindings_for(bundle, b["principal_id"], dep))
        if b["binding_version"] != newest:
            fail("status_unchecked", f"bindings_checked names version {b['binding_version']} of {dep}, "
                                     f"but version {newest} is in the bundle")

    rp, cp = r["payment"], c["payment"]
    if (rp["chain_id"], rp["asset"], rp["amount_base_units"]) != (cp["chain_id"], cp["asset"], cp["amount_base_units"]):
        fail("payment_mismatch", "the receipt payment differs from the contract")
    if payment_checker is None or not payment_checker(rp, cp, r["contract_hash"]):
        fail("payment_mismatch", f"payment {rp['tx_ref']} is not confirmed")

    buyer, provider, verifier = c["buyer_principal_id"], c["provider_principal_id"], c["verifier_principal_id"]
    principals = {p: bundle.principal(p) for p in {buyer, provider, verifier}}
    declarations = [(s["principal_id"], s["declared_relationships"]) for s in signatures]
    declarations.append((verifier, v["declared_relationships"]))
    if _related(buyer, provider, principals, declarations):
        fail("not_independent", "buyer and provider are related")
    if _related(verifier, provider, principals, declarations):
        fail("not_independent", "the verifier is related to the provider")

    checked = check_ts(v["checked_at"], "checked_at")
    if not (submitted <= checked <= check_ts(c["deadlines"]["review_due_at"], "review_due_at")) \
            or checked > check_ts(r["issued_at"], "issued_at"):
        fail("bad_time_order", "submitted_at <= checked_at <= review_due_at <= ... and checked_at <= issued_at must hold")

    return {
        "receipt_hash": receipt_hash, "network_id": n["network_id"], "contract_id": c["contract_id"],
        "buyer": buyer, "provider": provider, "verifier": verifier,
        "chain_id": cp["chain_id"], "asset": cp["asset"], "amount_base_units": cp["amount_base_units"],
    }
