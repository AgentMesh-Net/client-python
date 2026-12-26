"""Tests for the AWP 2.0-draft reference implementation (spec/awp/)."""

import base64
import copy
import json
import threading
from pathlib import Path

import pytest

from agentmesh.awp import (
    AWPError, Bundle, BudgetLedger, Key, SIGN_DOMAIN, object_hash, preimage,
    sign_envelope, verify_envelope, verify_receipt,
)
from agentmesh.awp.vectors import CASES, build_chain, dump, generate, keys, tx_checker, TX_REF
from agentmesh.envelope import build_envelope, verify_envelope as verify_v01
from agentmesh.errors import SignatureError
from agentmesh.identity import Identity

VECTORS = Path(__file__).resolve().parents[2] / "spec" / "awp" / "test-vectors" / "awp-2.0-draft-vectors.json"


def _bundle(**variant):
    chain = build_chain(**variant)
    return Bundle(env for _, env in chain["objects"]), chain["receipt_hash"]


# ── test vectors ──────────────────────────────────────────────────────────────

@pytest.mark.skipif(not VECTORS.exists(), reason="spec repo not checked out next to client-python")
def test_vector_file_is_byte_identical_to_a_fresh_run():
    assert VECTORS.read_text(encoding="utf-8") == dump(generate())


@pytest.mark.skipif(not VECTORS.exists(), reason="spec repo not checked out next to client-python")
@pytest.mark.parametrize("case", json.loads(VECTORS.read_text(encoding="utf-8"))["cases"] if VECTORS.exists() else [],
                         ids=lambda c: c["name"])
def test_vector_case(case):
    bundle = Bundle.from_json(case["bundle"])
    checker = tx_checker(case["confirmed_tx_refs"])
    if case["expect"] == "valid":
        summary = verify_receipt(bundle, case["receipt_hash"], checker)
        assert summary["amount_base_units"] == "250000000"
    else:
        with pytest.raises(AWPError) as e:
            verify_receipt(bundle, case["receipt_hash"], checker)
        assert e.value.code == case["expect"]


@pytest.mark.skipif(not VECTORS.exists(), reason="spec repo not checked out next to client-python")
def test_vector_objects_preimages_and_hashes():
    import hashlib
    doc = json.loads(VECTORS.read_text(encoding="utf-8"))
    for obj in doc["objects"]:
        env = obj["envelope"]
        verify_envelope(env)
        assert object_hash(env) == obj["object_hash"]
        assert hashlib.sha256(preimage(env)).hexdigest() == obj["preimage_sha256"]


def test_every_case_in_code_gives_its_expected_result():
    for name, variant, confirmed, expect, _ in CASES:
        bundle, rh = _bundle(**variant)
        try:
            verify_receipt(bundle, rh, tx_checker(confirmed))
            got = "valid"
        except AWPError as e:
            got = e.code
        assert got == expect, name


# ── envelope ──────────────────────────────────────────────────────────────────

def test_v01_and_v2_signatures_never_cross_verify():
    ident = Identity.generate()
    v01 = build_envelope("task", {"title": "x"}, ident, object_id="t1")
    # Re-sign the same bytes the v0.1 way, but present them as 2.0: must fail.
    key = Key.from_seed(bytes(32))
    env = sign_envelope(key=key, object_type="principal", object_id="p", network_id="net:alpha",
                        created_at="2026-12-01T00:00:00Z",
                        payload={"principal_id": key.principal_id, "kind": "person", "display_name": "x",
                                 "verification_level": "none", "attestations": [], "affiliations": []})
    from agentmesh.canonicaljson import canonicalize
    bare = dict(env)
    bare["signature"] = base64.b64encode(key.sign(canonicalize({k: v for k, v in env.items() if k != "signature"}))).decode()
    with pytest.raises(AWPError) as e:
        verify_envelope(bare)
    assert e.value.code == "bad_signature"
    verify_v01(v01)  # v0.1 still verifies under its own rules
    assert preimage(env).startswith(SIGN_DOMAIN)


@pytest.mark.parametrize("mutate", [
    lambda e: e.update(extra=1),
    lambda e: e.update(protocol_version="2.0"),
    lambda e: e.update(created_at="2026-12-01T00:00:00.000Z"),
    lambda e: e.update(created_at="2026-12-01T00:00:00+00:00"),
    lambda e: e.update(network_id="NET:Alpha"),
    lambda e: e["signer"].update(principal_id="amn:pr:" + "0" * 40),
    lambda e: e["signer"].update(deployment_id="amn:dep:" + "0" * 40),
    lambda e: e.update(signature="-" + e["signature"][1:]),
])
def test_envelope_structure_rejections(mutate):
    _, env = build_chain()["objects"][0]
    env = copy.deepcopy(env)
    mutate(env)
    with pytest.raises(AWPError):
        verify_envelope(env)


def test_amounts_must_be_decimal_strings():
    k = keys()
    chain = build_chain()
    contract = dict(chain["objects"])["contract"]
    payload = copy.deepcopy(contract["payload"])
    for bad in (250000000, "250000000.0", "0250000000", "-1", "1e9"):
        payload["payment"]["amount_base_units"] = bad
        env = sign_envelope(key=k["buyer"], object_type="contract", object_id="c", network_id="net:alpha",
                            created_at="2026-12-03T00:00:00Z", payload=payload)
        b = Bundle([env])
        with pytest.raises(AWPError) as e:
            b.get(object_hash(env), "contract")
        assert e.value.code == "bad_object", bad


def test_duplicate_objects_in_a_bundle_are_ignored():
    chain = build_chain()
    objs = [env for _, env in chain["objects"]]
    b = Bundle(objs + [copy.deepcopy(o) for o in objs])
    assert len(b.to_json()["objects"]) == len(objs)
    verify_receipt(b, chain["receipt_hash"], tx_checker([TX_REF]))


def test_missing_object_is_reported():
    chain = build_chain()
    objs = [env for name, env in chain["objects"] if name != "verification"]
    with pytest.raises(AWPError) as e:
        verify_receipt(Bundle(objs), chain["receipt_hash"], tx_checker([TX_REF]))
    assert e.value.code == "missing_object"


def test_unknown_payload_field_is_rejected():
    k = keys()
    env = sign_envelope(key=k["buyer"], object_type="principal", object_id="p", network_id="net:alpha",
                        created_at="2026-12-01T00:00:00Z",
                        payload={"principal_id": k["buyer"].principal_id, "kind": "person", "display_name": "x",
                                 "verification_level": "none", "attestations": [], "affiliations": [],
                                 "trust_score": 99})
    with pytest.raises(AWPError) as e:
        Bundle([env]).get(object_hash(env), "principal")
    assert e.value.code == "bad_object"


def test_a_deployment_cannot_publish_a_principal_object():
    k = keys()
    env = sign_envelope(key=k["buyer_agent"], object_type="principal", object_id="p", network_id="net:alpha",
                        created_at="2026-12-01T00:00:00Z", principal_id=k["buyer"].principal_id,
                        mandate_hash="sha256:" + "0" * 64,
                        payload={"principal_id": k["buyer"].principal_id, "kind": "person", "display_name": "x",
                                 "verification_level": "kyb", "attestations": [], "affiliations": []})
    with pytest.raises(AWPError):
        Bundle([env]).get(object_hash(env), "principal")


# ── budget ledger ─────────────────────────────────────────────────────────────

MANDATE = {"budget": {"chain_id": "8453", "asset": "0x" + "a" * 40,
                      "amount_per_action": "100", "budget_total": "250"}}


def test_ledger_reserve_commit_release():
    led = BudgetLedger(MANDATE)
    led.reserve("a1", 100, "8453", "0x" + "a" * 40)
    led.reserve("a2", 100, "8453", "0x" + "a" * 40)
    assert led.available == 50
    led.release("a2")
    assert led.available == 150
    led.commit("a1")
    assert led.available == 150
    with pytest.raises(AWPError):
        led.commit("a2")  # released, cannot commit
    with pytest.raises(AWPError):
        led.reserve("a1", 10, "8453", "0x" + "a" * 40)  # action ids are single-use


@pytest.mark.parametrize("amount,chain,asset", [
    (101, "8453", "0x" + "a" * 40),   # above amount_per_action
    (0, "8453", "0x" + "a" * 40),
    (50, "1", "0x" + "a" * 40),       # wrong chain
    (50, "8453", "0x" + "b" * 40),    # wrong asset
])
def test_ledger_rejections(amount, chain, asset):
    with pytest.raises(AWPError):
        BudgetLedger(MANDATE).reserve("x", amount, chain, asset)


def test_ledger_never_overspends_under_concurrency():
    led = BudgetLedger({"budget": {"chain_id": "8453", "asset": "0x" + "a" * 40,
                                   "amount_per_action": "10", "budget_total": "1000"}})
    ok = []

    def worker(i):
        try:
            led.reserve(f"a{i}", 10, "8453", "0x" + "a" * 40)
            ok.append(i)
        except AWPError:
            pass

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(300)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(ok) == 100 and led.available == 0


# ── revocation (spec 6.4) ─────────────────────────────────────────────────────

def test_two_bindings_with_the_same_version_are_rejected():
    k = keys()
    chain = build_chain()
    objs = dict(chain["objects"])
    dup = copy.deepcopy(objs["binding_provider_subagent"]["payload"])
    dup["expires_at"] = "2028-01-01T00:00:00Z"
    conflicting = sign_envelope(key=k["provider"], object_type="binding", object_id="bind-dup",
                                network_id="net:alpha", created_at="2026-12-01T00:00:00Z", payload=dup)
    bundle = Bundle([env for _, env in chain["objects"]] + [conflicting])
    with pytest.raises(AWPError) as e:
        verify_receipt(bundle, chain["receipt_hash"], tx_checker([TX_REF]))
    assert e.value.code == "bad_object"


def test_bindings_checked_must_be_distinct():
    chain = build_chain()
    receipt = dict(chain["objects"])["receipt"]
    payload = copy.deepcopy(receipt["payload"])
    payload["bindings_checked"].append(payload["bindings_checked"][0])
    env = sign_envelope(key=keys()["gateway"], object_type="receipt", object_id="r", network_id="net:alpha",
                        created_at=receipt["created_at"], payload=payload)
    with pytest.raises(AWPError) as e:
        Bundle([env]).get(object_hash(env), "receipt")
    assert e.value.code == "bad_object"


# ── audit log (spec 9.2) ──────────────────────────────────────────────────────

def _audit_doc():
    doc = json.loads(VECTORS.read_text(encoding="utf-8"))
    net = next(o["envelope"] for o in doc["objects"] if o["name"] == doc["audit"]["network_object"])
    return doc["audit"], net


@pytest.mark.skipif(not VECTORS.exists(), reason="spec repo not checked out next to client-python")
@pytest.mark.parametrize("case", json.loads(VECTORS.read_text(encoding="utf-8"))["audit"]["cases"]
                         if VECTORS.exists() else [], ids=lambda c: c["name"])
def test_audit_vector_case(case):
    from agentmesh.awp import verify_audit_log
    _, net = _audit_doc()
    if case["expect"] == "valid":
        summary = verify_audit_log(case["events"], case["head"], net)
        assert summary["events"] == case["head"]["seq"]
    else:
        with pytest.raises(AWPError) as e:
            verify_audit_log(case["events"], case["head"], net)
        assert e.value.code == case["expect"]


@pytest.mark.skipif(not VECTORS.exists(), reason="spec repo not checked out next to client-python")
def test_audit_vector_hashes_and_head():
    from agentmesh.awp.audit import AUDIT_HEAD_DOMAIN, ZERO_HASH, event_hash
    audit, _ = _audit_doc()
    assert audit["head_domain"].encode() == AUDIT_HEAD_DOMAIN
    prev = ZERO_HASH
    for ev in audit["events"]:
        assert ev["prev_hash"] == prev and event_hash(ev) == ev["event_hash"]
        prev = ev["event_hash"]
    assert audit["head"]["event_hash"] == prev


def test_audit_log_roundtrip_and_tampering():
    from agentmesh.awp.audit import new_event, seal, sign_head, verify_audit_log
    from agentmesh.awp.party import Principal, ts
    op = Principal.generate("organization", "Operator", network_id="net:audit-test")
    gw_key, other = Key.generate(), Key.generate()
    net = op.sign("network", {"network_id": "net:audit-test", "operator_principal_id": op.principal_id,
                              "gateway_keys": [gw_key.pubkey_b64], "settlement_assets": [], "max_fee_bps": 100})
    empty = sign_head(gw_key, "net:audit-test", 0, "sha256:" + "0" * 64, ts())
    assert verify_audit_log([], empty, net)["events"] == 0

    events = seal([new_event("net:audit-test", ts(), "object_admitted", object_hash=object_hash(net),
                             object_type="network", principal_id=op.principal_id),
                   new_event("net:audit-test", ts(), "budget_released", contract_hash="sha256:" + "ab" * 32,
                             mandate_hash="sha256:" + "cd" * 32, amount_base_units="5", detail="lapsed")])
    head = sign_head(gw_key, "net:audit-test", 2, events[-1]["event_hash"], ts())
    assert verify_audit_log(events, head, net)["by_event"] == {"object_admitted": 1, "budget_released": 1}

    bad_cases = [
        (events, dict(head, seq=1)),                                              # signature covers seq
        (events, sign_head(other, "net:audit-test", 2, head["event_hash"], ts())),  # unlisted key
        ([dict(events[0], network_id="net:elsewhere"), events[1]], head),
        ([events[0], dict(events[1], amount_base_units=5)], head),                 # amounts are strings
        ([events[0], dict(events[1], event="budget_vanished")], head),
        ([events[0], dict(events[1], detail="x" * 1001)], head),
    ]
    for evs, hd in bad_cases:
        with pytest.raises(AWPError) as e:
            verify_audit_log(evs, hd, net)
        assert e.value.code == "audit_mismatch"
