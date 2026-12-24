"""Deterministic AWP 2.0-draft test vectors (spec section 12).

``build_chain(**variant)`` produces one complete receipt chain. Each negative
case changes one thing and re-signs whatever depends on it, so it fails on the
intended rule rather than on a stale hash.
"""

from __future__ import annotations

import hashlib

from ..canonicaljson import canonicalize
from .core import PROTOCOL_VERSION, SIGN_DOMAIN, Key, b64, object_hash, preimage, sign_envelope, terms_hash

NET = "net:alpha"
CHAIN = "8453"
ASSET = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
AMOUNT = "250000000"
TX_REF = "8453:0x" + hashlib.sha256(b"amn-test-vector:payment").hexdigest()
ESCROW = "0x" + hashlib.sha256(b"amn-test-vector:escrow").hexdigest()[:40]
PAYEE = "0x" + hashlib.sha256(b"amn-test-vector:payee").hexdigest()[:40]

KEY_NAMES = ["buyer", "provider", "verifier", "operator", "gateway", "rogue_gateway",
             "buyer_agent", "provider_agent", "provider_subagent"]


def seed(name: str) -> bytes:
    return hashlib.sha256(f"amn-test-vector:{name}".encode()).digest()


def keys() -> dict[str, Key]:
    return {n: Key.from_seed(seed(n)) for n in KEY_NAMES}


def build_chain(**v) -> dict:
    """Return {"objects": [(name, envelope)], "receipt_hash": str}. ``v`` selects a variant."""
    K = keys()
    out: list[tuple[str, dict]] = []

    def put(name, env):
        out.append((name, env))
        return object_hash(env)

    def root(key, otype, oid, at, payload):
        return sign_envelope(key=key, object_type=otype, object_id=oid, network_id=NET,
                             created_at=at, payload=payload)

    def dep(key, principal, mandate_h, otype, oid, at, payload):
        return sign_envelope(key=key, object_type=otype, object_id=oid, network_id=NET, created_at=at,
                             payload=payload, principal_id=principal, mandate_hash=mandate_h)

    B, P, V, O = (K[n].principal_id for n in ("buyer", "provider", "verifier", "operator"))
    t0 = "2026-12-01T00:00:00Z"

    def principal(name, kind, level, affiliations=()):
        return {"principal_id": K[name].principal_id, "kind": kind, "display_name": f"Example {name}",
                "verification_level": level,
                "attestations": [{"issuer": "example-kyb-provider", "type": level, "ref": f"att-{name}"}],
                "affiliations": list(affiliations)}

    put("principal_buyer", root(K["buyer"], "principal", "pr-buyer", t0, principal("buyer", "organization", "kyb")))
    put("principal_provider", root(K["provider"], "principal", "pr-provider", t0,
                                   principal("provider", "organization", "kyb", [B] if v.get("affiliated") else [])))
    put("principal_verifier", root(K["verifier"], "principal", "pr-verifier", t0, principal("verifier", "person", "kyc")))
    put("principal_operator", root(K["operator"], "principal", "pr-operator", t0, principal("operator", "organization", "kyb")))
    net_h = put("network", root(K["operator"], "network", "net-alpha-1", t0, {
        "network_id": NET, "operator_principal_id": O, "gateway_keys": [K["gateway"].pubkey_b64],
        "settlement_assets": [{"chain_id": CHAIN, "asset": ASSET, "symbol": "USDC"}], "max_fee_bps": 100}))

    newest_binding: dict[str, str] = {}  # deployment key name -> hash of its newest binding

    def binding(principal_key, dep_key, oid, status="active", version=1, valid_from=t0):
        env = root(K[principal_key], "binding", oid, valid_from, {
            "principal_id": K[principal_key].principal_id, "deployment_id": K[dep_key].deployment_id,
            "deployment_pubkey": K[dep_key].pubkey_b64, "binding_version": version, "status": status,
            "valid_from": valid_from, "expires_at": "2027-12-01T00:00:00Z"})
        h = put(f"binding_{dep_key}" + (f"_v{version}" if version > 1 else ""), env)
        newest_binding[dep_key] = h
        return h

    def mandate(principal_key, dep_key, binding_h, actions, per_action, max_depth, parent=None,
                expires="2027-06-01T00:00:00Z"):
        return {"principal_id": K[principal_key].principal_id, "delegate_deployment_id": K[dep_key].deployment_id,
                "binding_hash": binding_h, "parent_mandate_hash": parent, "allowed_actions": actions,
                "budget": {"chain_id": CHAIN, "asset": ASSET, "amount_per_action": per_action,
                           "budget_total": "2000000000"},
                "counterparties": None, "valid_from": t0, "expires_at": expires, "max_depth": max_depth}

    bb_h = binding("buyer", "buyer_agent", "bind-buyer-agent")
    bm_h = put("mandate_buyer_agent", root(K["buyer"], "mandate", "mandate-buyer-agent", t0, mandate(
        "buyer", "buyer_agent", bb_h, ["quote", "sign_contract"],
        "100000000" if v.get("low_budget") else "500000000", 0,
        expires="2026-12-02T00:00:00Z" if v.get("mandate_expired") else "2027-06-01T00:00:00Z")))
    pb_h = binding("provider", "provider_agent", "bind-provider-agent")
    pm_h = put("mandate_provider_agent", root(K["provider"], "mandate", "mandate-provider-agent", t0, mandate(
        "provider", "provider_agent", pb_h, ["quote", "sign_contract", "deliver", "delegate"], "500000000", 1)))
    sb_h = binding("provider", "provider_subagent", "bind-provider-subagent",
                   "revoked" if v.get("binding_revoked") else "active")
    sub_actions = ["deliver", "verify"] if v.get("child_wider") else ["deliver"]
    sm_h = put("mandate_provider_subagent", dep(K["provider_agent"], P, pm_h, "mandate", "mandate-provider-subagent",
                                                "2026-12-02T00:00:00Z",
                                                mandate("provider", "provider_subagent", sb_h, sub_actions,
                                                        "500000000", 0, parent=pm_h)))

    # Later binding versions (section 6.4): revocations, renewals.
    stale_checked = None
    if v.get("revoke_subagent_at"):
        stale_checked = newest_binding["provider_subagent"]
        binding("provider", "provider_subagent", "bind-provider-subagent-v2", "revoked", 2, v["revoke_subagent_at"])
    if v.get("renew_subagent_at"):
        binding("provider", "provider_subagent", "bind-provider-subagent-v2", "active", 2, v["renew_subagent_at"])
    if v.get("revoke_parent_at"):
        binding("provider", "provider_agent", "bind-provider-agent-v2", "revoked", 2, v["revoke_parent_at"])

    terms = {"title": "Fix failing CI tests in example/repo",
             "scope": "Make the test suite on branch main pass without disabling tests.",
             "deliverables": ["pull request", "CI run link"],
             "acceptance_criteria": "All CI jobs green on the merged commit; no test removed or skipped."}
    contract = {
        "contract_id": "ct-0001", "buyer_principal_id": B, "provider_principal_id": P, "verifier_principal_id": V,
        "terms": terms, "terms_hash": terms_hash(terms),
        "payment": {"chain_id": CHAIN, "asset": ASSET, "amount_base_units": AMOUNT,
                    "fee_bps": 200 if v.get("fee_over_cap") else 20, "fee_recipient": O,
                    "escrow": ESCROW, "payee": PAYEE},
        "deadlines": {"delivery_due_at": "2026-12-10T00:00:00Z", "review_due_at": "2026-12-13T00:00:00Z"},
        "split": [{"principal_id": P, "share_bps": 10000}], "dispute_policy_id": "named-reviewer-v1"}
    ct_at = "2026-12-03T00:00:00Z"
    c_h = put("contract", dep(K["buyer_agent"], B, bm_h, "contract", "ct-0001", ct_at, contract))

    def sig(role, principal, rels=()):
        return {"contract_hash": c_h, "role": role, "principal_id": principal, "terms_hash": contract["terms_hash"],
                "declared_relationships": [dict(r) for r in rels]}

    put("signature_buyer", dep(K["buyer_agent"], B, bm_h, "contract_signature", "sig-buyer", ct_at, sig("buyer", B)))
    prov_rels = [{"principal_id": B, "relation": "same corporate group"}] if v.get("declared_related") else []
    put("signature_provider", root(K["provider"], "contract_signature", "sig-provider", ct_at,
                                   sig("provider", P, prov_rels)))
    if not v.get("no_verifier_signature"):
        put("signature_verifier", root(K["verifier"], "contract_signature", "sig-verifier", ct_at, sig("verifier", V)))

    submitted = "2026-12-11T00:00:00Z" if v.get("late") else "2026-12-08T00:00:00Z"
    d_h = put("delivery", dep(K["provider_subagent"], P, sm_h, "delivery", "dlv-0001", submitted, {
        "contract_hash": c_h, "submitted_at": submitted,
        "artifacts": [{"name": "pull request", "hash_algorithm": "sha256",
                       "digest": hashlib.sha256(b"example patch").hexdigest(), "size_bytes": 13,
                       "media_type": "text/x-diff", "uri": "https://example.invalid/pr/1"}]}))

    checked = "2026-12-12T00:00:00Z" if v.get("late") else "2026-12-09T00:00:00Z"
    verdict = "rejected" if v.get("rejected") else "accepted"
    vkey = K["buyer"] if v.get("wrong_verifier") else K["verifier"]
    v_h = put("verification", root(vkey, "verification", "ver-0001", checked, {
        "contract_hash": c_h, "delivery_hash": d_h, "verdict": verdict,
        "reasons": "CI green on merged commit" if verdict == "accepted" else "two jobs still failing",
        "declared_relationships": [], "checked_at": checked}))

    issued = "2026-12-08T12:00:00Z" if v.get("issued_early") else "2026-12-12T12:00:00Z"
    checked_deps = ["buyer_agent", "provider_agent"] + ([] if v.get("omit_status") else ["provider_subagent"])
    bindings_checked = [newest_binding[d] for d in checked_deps]
    if v.get("stale_status"):
        bindings_checked[-1] = stale_checked
    gkey = K["rogue_gateway"] if v.get("rogue_gateway") else K["gateway"]
    receipt = root(gkey, "receipt", "rcpt-0001", issued, {
        "network_hash": net_h, "contract_hash": c_h, "delivery_hash": d_h, "verification_hash": v_h,
        "buyer_principal_id": B, "provider_principal_id": P,
        "payment": {"chain_id": CHAIN, "asset": ASSET,
                    "amount_base_units": "240000000" if v.get("paid_less") else AMOUNT, "tx_ref": TX_REF},
        "bindings_checked": bindings_checked, "issued_at": issued})
    if v.get("v01_domain"):  # signed over the bare canonical body, as v0.1 does
        body = {k: x for k, x in receipt.items() if k != "signature"}
        receipt["signature"] = b64(gkey.sign(canonicalize(body)))
    if v.get("tampered"):  # edited after signing
        receipt["payload"]["payment"]["amount_base_units"] = "1"
    r_h = put("receipt", receipt)
    return {"objects": out, "receipt_hash": r_h}


CASES = [
    ("valid", {}, [TX_REF], "valid", "A complete, independent, paid and accepted receipt chain."),
    ("tampered_after_signing", {"tampered": True}, [TX_REF], "bad_signature", "Receipt amount edited after signing."),
    ("v01_signing_domain", {"v01_domain": True}, [TX_REF], "bad_signature",
     "Receipt signed without the 2.0 domain prefix."),
    ("rogue_gateway", {"rogue_gateway": True}, [TX_REF], "gateway_not_listed",
     "Receipt signed by a key the network does not list."),
    ("missing_verifier_signature", {"no_verifier_signature": True}, [TX_REF], "contract_not_active",
     "The designated verifier never accepted the contract."),
    ("buyer_mandate_too_small", {"low_budget": True}, [TX_REF], "unauthorized",
     "Buyer agent signed a contract above its amount_per_action."),
    ("buyer_mandate_expired", {"mandate_expired": True}, [TX_REF], "unauthorized",
     "Buyer agent signed after its mandate expired."),
    ("fee_over_network_cap", {"fee_over_cap": True}, [TX_REF], "fee_over_cap",
     "Contract fee is above the network's max_fee_bps."),
    ("delegated_mandate_wider", {"child_wider": True}, [TX_REF], "unauthorized",
     "Sub-agent mandate allows an action its parent does not."),
    ("subagent_binding_revoked", {"binding_revoked": True}, [TX_REF], "unauthorized",
     "Delivery signed by a deployment whose binding is revoked."),
    ("subagent_revoked_before_delivery", {"revoke_subagent_at": "2026-12-05T00:00:00Z"}, [TX_REF], "unauthorized",
     "A newer binding revokes the sub-agent before it signs the delivery."),
    ("subagent_revoked_after_delivery", {"revoke_subagent_at": "2026-12-09T00:00:00Z"}, [TX_REF], "valid",
     "The revocation takes effect after the delivery, so the delivery stays valid."),
    ("subagent_renewed_old_mandate", {"renew_subagent_at": "2026-12-05T00:00:00Z"}, [TX_REF], "unauthorized",
     "A renewed binding withdraws mandates issued under the older version."),
    ("parent_revoked_cascades", {"revoke_parent_at": "2026-12-05T00:00:00Z"}, [TX_REF], "unauthorized",
     "Revoking the delegating agent withdraws the sub-agent's delegated mandate."),
    ("status_not_checked", {"omit_status": True}, [TX_REF], "status_unchecked",
     "The receipt does not name a checked binding for the sub-agent."),
    ("status_checked_stale", {"revoke_subagent_at": "2026-12-09T00:00:00Z", "stale_status": True}, [TX_REF],
     "status_unchecked", "The receipt names an older binding than the newest one in the bundle."),
    ("late_delivery", {"late": True}, [TX_REF], "late_delivery", "Delivery submitted after delivery_due_at."),
    ("verification_by_wrong_party", {"wrong_verifier": True}, [TX_REF], "unauthorized",
     "Verification signed by the buyer, who is not the designated verifier."),
    ("verdict_rejected", {"rejected": True}, [TX_REF], "not_accepted", "The verifier rejected the delivery."),
    ("paid_less_than_contract", {"paid_less": True}, [TX_REF], "payment_mismatch",
     "Receipt payment amount differs from the contract."),
    ("payment_unconfirmed", {}, [], "payment_mismatch", "The payment checker does not confirm tx_ref."),
    ("affiliated_parties", {"affiliated": True}, [TX_REF], "not_independent",
     "Provider lists the buyer among its affiliations."),
    ("declared_relationship", {"declared_related": True}, [TX_REF], "not_independent",
     "Provider declares a relationship with the buyer when signing."),
    ("issued_before_verification", {"issued_early": True}, [TX_REF], "bad_time_order",
     "Receipt issued before the verification."),
]


def audit_vectors(valid: dict, K: dict) -> dict:
    """A gateway audit log (spec 9.2) for the valid chain, its signed head, and negative cases."""
    import copy

    from .audit import new_event, seal, sign_head

    objs = dict(valid["objects"])
    h = {name: object_hash(env) for name, env in valid["objects"]}
    B, O, G = K["buyer"].principal_id, K["operator"].principal_id, K["gateway"].principal_id
    bm = objs["contract"]["signer"]["mandate_hash"]
    refused = dict(build_chain(low_budget=True)["objects"])["contract"]  # above amount_per_action
    ev = lambda at, kind, **f: new_event(NET, at, kind, **f)  # noqa: E731
    events = seal([
        ev("2026-12-01T00:00:00Z", "object_admitted", object_hash=h["network"], object_type="network", principal_id=O),
        ev("2026-12-03T00:00:00Z", "object_admitted", object_hash=h["contract"], object_type="contract",
           contract_hash=h["contract"], principal_id=B, deployment_id=K["buyer_agent"].deployment_id),
        ev("2026-12-03T00:00:00Z", "budget_reserved", contract_hash=h["contract"], principal_id=B,
           deployment_id=K["buyer_agent"].deployment_id, mandate_hash=bm, amount_base_units=AMOUNT),
        ev("2026-12-03T00:05:00Z", "object_refused", object_hash=object_hash(refused), object_type="contract",
           contract_hash=object_hash(refused), principal_id=refused["signer"]["principal_id"],
           deployment_id=refused["signer"]["deployment_id"], code="unauthorized",
           detail="contract amount is above the mandate's amount_per_action"),
        ev("2026-12-12T11:59:00Z", "receipt_refused", contract_hash=h["contract"], code="payment_mismatch",
           detail="the payment checker does not confirm tx_ref"),
        ev("2026-12-12T12:00:00Z", "receipt_issued", object_hash=h["receipt"], object_type="receipt",
           contract_hash=h["contract"], principal_id=G),
        ev("2026-12-12T12:00:00Z", "budget_committed", contract_hash=h["contract"], principal_id=B,
           deployment_id=K["buyer_agent"].deployment_id, mandate_hash=bm, amount_base_units=AMOUNT),
    ])
    events[3]["evidence"] = refused
    head = sign_head(K["gateway"], NET, len(events), events[-1]["event_hash"], "2026-12-12T12:00:05Z")

    def case(name, desc, expect, mutate=None):
        evs, hd = copy.deepcopy(events), copy.deepcopy(head)
        if mutate:
            evs, hd = mutate(evs, hd)
        return {"name": name, "description": desc, "expect": expect, "events": evs, "head": hd}

    def edit_detail(evs, hd):
        evs[3]["detail"] = "accepted"
        return evs, hd

    def drop(evs, hd):
        del evs[2]
        return evs, hd

    def swap(evs, hd):
        evs[1], evs[2] = evs[2], evs[1]
        return evs, hd

    def rogue(evs, hd):
        return evs, sign_head(K["rogue_gateway"], NET, hd["seq"], hd["event_hash"], hd["signed_at"])

    def evidence(evs, hd):
        evs[3]["evidence"] = objs["contract"]
        return evs, hd

    def rewritten(evs, hd):  # the gateway edits a refusal and re-chains; an old head exposes it
        evs[3]["detail"] = "accepted"
        resealed = seal([{k: v for k, v in e.items() if k not in ("event_hash", "evidence")} for e in evs])
        resealed[3]["evidence"] = evs[3]["evidence"]
        return resealed, hd

    def extra(evs, hd):
        return seal([{k: v for k, v in e.items() if k not in ("event_hash", "evidence")} for e in evs]
                    + [new_event(NET, "2026-12-12T12:01:00Z", "budget_released", contract_hash=h["contract"],
                                 mandate_hash=bm, amount_base_units=AMOUNT, detail="lapsed")]), hd

    return {
        "head_domain": "AMN/2.0-draft/audit-head\n",
        "network_object": "network",
        "events": events,
        "head": head,
        "cases": [
            case("valid", "The complete log, matching its signed head.", "valid"),
            case("edited_event", "A refusal's detail edited after the fact.", "audit_mismatch", edit_detail),
            case("dropped_event", "The budget reservation removed from the log.", "audit_mismatch", drop),
            case("reordered_events", "Two events swapped.", "audit_mismatch", swap),
            case("rogue_head", "Head signed by a key the network does not list.", "audit_mismatch", rogue),
            case("swapped_evidence", "The refused envelope replaced by another one.", "audit_mismatch", evidence),
            case("rewritten_history", "A refusal edited and the log re-chained; a previously signed head exposes it.",
                 "audit_mismatch", rewritten),
            case("beyond_head", "One more event than the head covers.", "audit_mismatch", extra),
        ],
    }


def generate() -> dict:
    """The full test-vector document, byte-stable across runs and machines."""
    K = keys()
    valid = build_chain()
    doc = {
        "spec": "spec/awp/accountable-work-protocol-2.0-draft.md",
        "protocol_version": PROTOCOL_VERSION,
        "sign_domain": SIGN_DOMAIN.decode(),
        "keys": [{"name": n, "seed_hex": seed(n).hex(), "pubkey": K[n].pubkey_b64,
                  "principal_id": K[n].principal_id, "deployment_id": K[n].deployment_id} for n in KEY_NAMES],
        "objects": [{"name": name, "object_hash": object_hash(env),
                     "preimage_sha256": hashlib.sha256(preimage(env)).hexdigest(), "envelope": env}
                    for name, env in valid["objects"]],
        "cases": [],
    }
    for name, variant, confirmed, expect, desc in CASES:
        chain = build_chain(**variant)
        doc["cases"].append({
            "name": name, "description": desc, "expect": expect, "receipt_hash": chain["receipt_hash"],
            "confirmed_tx_refs": confirmed,
            "bundle": {"bundle_version": "2.0-draft", "objects": [env for _, env in chain["objects"]]},
        })
    doc["audit"] = audit_vectors(valid, K)
    return doc


def tx_checker(confirmed: list[str]):
    allowed = set(confirmed)
    return lambda receipt_payment, contract_payment, contract_hash: receipt_payment["tx_ref"] in allowed


def dump(doc: dict) -> str:
    import json
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":  # python -m agentmesh.awp.vectors <output.json>
    import sys
    with open(sys.argv[1], "w", encoding="utf-8") as f:
        f.write(dump(generate()))
