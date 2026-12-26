"""Per-object payload rules (spec section 5)."""

from __future__ import annotations

from .core import (
    DEPLOYMENT_RE, check_amount, check_asset, check_b64, check_chain, check_fields,
    check_hash, check_int, check_network_id, check_principal, check_str, check_ts,
    deployment_id_for, fail, is_root_signed, terms_hash,
)

ACTIONS = frozenset({"quote", "sign_contract", "deliver", "verify", "delegate"})
MAX_FEE_BPS = 1000


def _principal_list(value, field: str, max_len: int = 256) -> list:
    if not isinstance(value, list) or len(value) > max_len:
        fail("bad_object", f"{field} must be a list of at most {max_len} principal ids")
    for i, p in enumerate(value):
        check_principal(p, f"{field}[{i}]")
    if len(set(value)) != len(value):
        fail("bad_object", f"{field} has duplicates")
    return value


def _relationships(value, field: str) -> list:
    if not isinstance(value, list) or len(value) > 64:
        fail("bad_object", f"{field} must be a list")
    for i, r in enumerate(value):
        check_fields(r, {"principal_id", "relation"}, f"{field}[{i}]")
        check_principal(r["principal_id"], f"{field}[{i}].principal_id")
        check_str(r["relation"], f"{field}[{i}].relation", 1, 100)
    return value


def _validity(p: dict, field: str) -> None:
    if check_ts(p["valid_from"], f"{field}.valid_from") >= check_ts(p["expires_at"], f"{field}.expires_at"):
        fail("bad_object", f"{field}: valid_from must be before expires_at")


def _signed_by_root_of(env: dict, principal_id: str, what: str) -> None:
    if not is_root_signed(env) or env["signer"]["principal_id"] != principal_id:
        fail("bad_object", f"{what} must be signed by the root key of {principal_id}")


def v_principal(env: dict) -> None:
    p = check_fields(env["payload"], {"principal_id", "kind", "display_name", "verification_level",
                                      "attestations", "affiliations"}, "principal")
    check_principal(p["principal_id"], "principal_id")
    _signed_by_root_of(env, p["principal_id"], "principal")
    if p["kind"] not in ("person", "organization"):
        fail("bad_object", "kind must be person or organization")
    check_str(p["display_name"], "display_name")
    if p["verification_level"] not in ("none", "self", "kyc", "kyb"):
        fail("bad_object", "verification_level must be none, self, kyc or kyb")
    if not isinstance(p["attestations"], list) or len(p["attestations"]) > 32:
        fail("bad_object", "attestations must be a list")
    for i, a in enumerate(p["attestations"]):
        check_fields(a, {"issuer", "type", "ref"}, f"attestations[{i}]")
        for k in ("issuer", "type", "ref"):
            check_str(a[k], f"attestations[{i}].{k}")
    _principal_list(p["affiliations"], "affiliations")
    if p["principal_id"] in p["affiliations"]:
        fail("bad_object", "a principal cannot list itself in affiliations")


def v_network(env: dict) -> None:
    p = check_fields(env["payload"], {"network_id", "operator_principal_id", "gateway_keys",
                                      "settlement_assets", "max_fee_bps"}, "network")
    if check_network_id(p["network_id"], "network_id") != env["network_id"]:
        fail("bad_object", "payload.network_id must equal envelope network_id")
    check_principal(p["operator_principal_id"], "operator_principal_id")
    _signed_by_root_of(env, p["operator_principal_id"], "network")
    keys = p["gateway_keys"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= 16 or len(set(keys)) != len(keys):
        fail("bad_object", "gateway_keys must list 1-16 distinct keys")
    for i, k in enumerate(keys):
        check_b64(k, f"gateway_keys[{i}]", 32)
    assets = p["settlement_assets"]
    if not isinstance(assets, list) or len(assets) > 32:
        fail("bad_object", "settlement_assets must be a list")
    for i, a in enumerate(assets):
        check_fields(a, {"chain_id", "asset", "symbol"}, f"settlement_assets[{i}]")
        check_chain(a["chain_id"], f"settlement_assets[{i}].chain_id")
        check_asset(a["asset"], f"settlement_assets[{i}].asset")
        check_str(a["symbol"], f"settlement_assets[{i}].symbol", 1, 16)
    check_int(p["max_fee_bps"], "max_fee_bps", 0, MAX_FEE_BPS)


def v_binding(env: dict) -> None:
    p = check_fields(env["payload"], {"principal_id", "deployment_id", "deployment_pubkey",
                                      "binding_version", "status", "valid_from", "expires_at"}, "binding")
    check_principal(p["principal_id"], "principal_id")
    _signed_by_root_of(env, p["principal_id"], "binding")
    pub = check_b64(p["deployment_pubkey"], "deployment_pubkey", 32)
    if not isinstance(p["deployment_id"], str) or not DEPLOYMENT_RE.match(p["deployment_id"]) \
            or p["deployment_id"] != deployment_id_for(pub):
        fail("bad_object", "deployment_id must match deployment_pubkey")
    check_int(p["binding_version"], "binding_version", 1)
    if p["status"] not in ("active", "suspended", "revoked"):
        fail("bad_object", "status must be active, suspended or revoked")
    _validity(p, "binding")


def check_budget(b, field: str) -> dict:
    check_fields(b, {"chain_id", "asset", "amount_per_action", "budget_total"}, field)
    check_chain(b["chain_id"], f"{field}.chain_id")
    check_asset(b["asset"], f"{field}.asset")
    if check_amount(b["amount_per_action"], f"{field}.amount_per_action") > \
            check_amount(b["budget_total"], f"{field}.budget_total"):
        fail("bad_object", f"{field}: amount_per_action exceeds budget_total")
    return b


def v_mandate(env: dict) -> None:
    p = check_fields(env["payload"], {"principal_id", "delegate_deployment_id", "binding_hash",
                                      "parent_mandate_hash", "allowed_actions", "budget",
                                      "counterparties", "valid_from", "expires_at", "max_depth"}, "mandate")
    check_principal(p["principal_id"], "principal_id")
    if not isinstance(p["delegate_deployment_id"], str) or not DEPLOYMENT_RE.match(p["delegate_deployment_id"]):
        fail("bad_object", "delegate_deployment_id must be a deployment id")
    check_hash(p["binding_hash"], "binding_hash")
    if p["parent_mandate_hash"] is None:
        _signed_by_root_of(env, p["principal_id"], "root mandate")
    else:
        check_hash(p["parent_mandate_hash"], "parent_mandate_hash")
        if is_root_signed(env) or env["signer"]["principal_id"] != p["principal_id"]:
            fail("bad_object", "a delegated mandate is signed by the parent's delegate deployment")
    acts = p["allowed_actions"]
    if not isinstance(acts, list) or not acts or len(set(acts)) != len(acts) or not set(acts) <= ACTIONS:
        fail("bad_object", f"allowed_actions must be a non-empty subset of {sorted(ACTIONS)}")
    check_budget(p["budget"], "budget")
    if p["counterparties"] is not None:
        _principal_list(p["counterparties"], "counterparties")
    _validity(p, "mandate")
    check_int(p["max_depth"], "max_depth", 0, 8)


def v_contract(env: dict) -> None:
    p = check_fields(env["payload"], {"contract_id", "buyer_principal_id", "provider_principal_id",
                                      "verifier_principal_id", "terms", "terms_hash", "payment",
                                      "deadlines", "dispute_policy_id"}, "contract", {"split"})
    check_str(p["contract_id"], "contract_id", 1, 128)
    buyer = check_principal(p["buyer_principal_id"], "buyer_principal_id")
    provider = check_principal(p["provider_principal_id"], "provider_principal_id")
    verifier = check_principal(p["verifier_principal_id"], "verifier_principal_id")
    if buyer == provider:
        fail("bad_object", "buyer and provider must differ")
    if verifier == provider:
        fail("bad_object", "the verifier must not be the provider")
    if env["signer"]["principal_id"] not in (buyer, provider):
        fail("bad_object", "a contract offer is signed by the buyer or the provider")
    if not isinstance(p["terms"], dict) or not p["terms"]:
        fail("bad_object", "terms must be a non-empty object")
    if check_hash(p["terms_hash"], "terms_hash") != terms_hash(p["terms"]):
        fail("bad_object", "terms_hash does not match terms")
    pay = check_fields(p["payment"], {"chain_id", "asset", "amount_base_units", "fee_bps", "fee_recipient",
                                      "escrow", "payee"}, "payment")
    check_chain(pay["chain_id"], "payment.chain_id")
    check_asset(pay["asset"], "payment.asset")
    if check_amount(pay["amount_base_units"], "payment.amount_base_units") == 0:
        fail("bad_object", "payment.amount_base_units must be positive")
    check_int(pay["fee_bps"], "payment.fee_bps", 0, MAX_FEE_BPS)
    check_principal(pay["fee_recipient"], "payment.fee_recipient")
    check_asset(pay["escrow"], "payment.escrow")
    check_asset(pay["payee"], "payment.payee")
    d = check_fields(p["deadlines"], {"delivery_due_at", "review_due_at"}, "deadlines")
    if check_ts(d["delivery_due_at"], "delivery_due_at") >= check_ts(d["review_due_at"], "review_due_at"):
        fail("bad_object", "delivery_due_at must be before review_due_at")
    if "split" in p:
        split = p["split"]
        if not isinstance(split, list) or not 1 <= len(split) <= 64:
            fail("bad_object", "split must list 1-64 entries")
        total = 0
        for i, s in enumerate(split):
            check_fields(s, {"principal_id", "share_bps"}, f"split[{i}]")
            check_principal(s["principal_id"], f"split[{i}].principal_id")
            total += check_int(s["share_bps"], f"split[{i}].share_bps", 1, 10000)
        if total != 10000:
            fail("bad_object", "split shares must sum to 10000")
    check_str(p["dispute_policy_id"], "dispute_policy_id", 1, 128)


def v_contract_signature(env: dict) -> None:
    p = check_fields(env["payload"], {"contract_hash", "role", "principal_id", "terms_hash",
                                      "declared_relationships"}, "contract_signature")
    check_hash(p["contract_hash"], "contract_hash")
    if p["role"] not in ("buyer", "provider", "verifier"):
        fail("bad_object", "role must be buyer, provider or verifier")
    if check_principal(p["principal_id"], "principal_id") != env["signer"]["principal_id"]:
        fail("bad_object", "principal_id must equal signer.principal_id")
    check_hash(p["terms_hash"], "terms_hash")
    _relationships(p["declared_relationships"], "declared_relationships")


def v_delivery(env: dict) -> None:
    p = check_fields(env["payload"], {"contract_hash", "artifacts", "submitted_at"}, "delivery")
    check_hash(p["contract_hash"], "contract_hash")
    arts = p["artifacts"]
    if not isinstance(arts, list) or not 1 <= len(arts) <= 64:
        fail("bad_object", "artifacts must list 1-64 entries")
    for i, a in enumerate(arts):
        check_fields(a, {"name", "hash_algorithm", "digest", "size_bytes", "media_type", "uri"}, f"artifacts[{i}]")
        check_str(a["name"], f"artifacts[{i}].name")
        if a["hash_algorithm"] != "sha256":
            fail("bad_object", "hash_algorithm must be sha256")
        if not isinstance(a["digest"], str) or len(a["digest"]) != 64 or \
                any(c not in "0123456789abcdef" for c in a["digest"]):
            fail("bad_object", f"artifacts[{i}].digest must be 64 lowercase hex")
        check_int(a["size_bytes"], f"artifacts[{i}].size_bytes")
        check_str(a["media_type"], f"artifacts[{i}].media_type", 1, 100)
        check_str(a["uri"], f"artifacts[{i}].uri", 1, 2000)
    check_ts(p["submitted_at"], "submitted_at")


def v_verification(env: dict) -> None:
    p = check_fields(env["payload"], {"contract_hash", "delivery_hash", "verdict", "reasons",
                                      "declared_relationships", "checked_at"}, "verification")
    check_hash(p["contract_hash"], "contract_hash")
    check_hash(p["delivery_hash"], "delivery_hash")
    if p["verdict"] not in ("accepted", "rejected"):
        fail("bad_object", "verdict must be accepted or rejected")
    check_str(p["reasons"], "reasons", 0, 4000)
    _relationships(p["declared_relationships"], "declared_relationships")
    check_ts(p["checked_at"], "checked_at")


def v_receipt(env: dict) -> None:
    p = check_fields(env["payload"], {"network_hash", "contract_hash", "delivery_hash", "verification_hash",
                                      "buyer_principal_id", "provider_principal_id", "payment",
                                      "bindings_checked", "issued_at"}, "receipt")
    for k in ("network_hash", "contract_hash", "delivery_hash", "verification_hash"):
        check_hash(p[k], k)
    check_principal(p["buyer_principal_id"], "buyer_principal_id")
    check_principal(p["provider_principal_id"], "provider_principal_id")
    pay = check_fields(p["payment"], {"chain_id", "asset", "amount_base_units", "tx_ref"}, "payment")
    check_chain(pay["chain_id"], "payment.chain_id")
    check_asset(pay["asset"], "payment.asset")
    check_amount(pay["amount_base_units"], "payment.amount_base_units")
    tx_ref = check_str(pay["tx_ref"], "payment.tx_ref", 1, 200)
    chain, _, tx = tx_ref.partition(":")
    if chain != pay["chain_id"] or len(tx) != 66 or not tx.startswith("0x") or \
            any(ch not in "0123456789abcdef" for ch in tx[2:]):
        fail("bad_object", "payment.tx_ref must be <chain_id>:0x<64 lowercase hex>")
    checked = p["bindings_checked"]
    if not isinstance(checked, list) or len(checked) > 64 or len(set(map(str, checked))) != len(checked):
        fail("bad_object", "bindings_checked must list at most 64 distinct binding hashes")
    for i, h in enumerate(checked):
        check_hash(h, f"bindings_checked[{i}]")
    check_ts(p["issued_at"], "issued_at")
    if not is_root_signed(env):
        fail("bad_object", "a receipt is signed by a gateway key, not a deployment")


VALIDATORS = {
    "principal": v_principal, "network": v_network, "binding": v_binding, "mandate": v_mandate,
    "contract": v_contract, "contract_signature": v_contract_signature, "delivery": v_delivery,
    "verification": v_verification, "receipt": v_receipt,
}


def validate_object(env: dict) -> None:
    VALIDATORS[env["object_type"]](env)
