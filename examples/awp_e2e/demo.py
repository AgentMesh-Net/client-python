"""AWP 2.0-draft end to end: one real stablecoin deal through a micro-network gateway.

Three independent parties (a buyer company, a provider company, a named reviewer)
contract through their agents, the buyer funds an on-chain escrow, the provider's
sub-agent delivers, the reviewer accepts, the buyer releases, and the gateway
issues a work receipt only after checking the release on chain. The receipt is
then verified again, independently, straight against the chain.

A second deal falls through: its escrow is refunded on chain and the gateway
releases the buyer agent's budget only after checking that refund. Finally the
gateway's audit log, every admission, refusal, budget move and receipt, is
fetched and verified against the gateway's signed head.

Run through run.sh, which starts a local chain, Postgres and the indexer.
"""

from __future__ import annotations

import copy
import os
import sys
from datetime import datetime, timedelta, timezone

from eth_account import Account
from web3 import Web3

from agentmesh.awp import AWPError, Bundle, object_hash, verify_audit_log, verify_receipt
from agentmesh.awp.evm import ERC20_ABI, WorkEscrow, onchain_payment_checker
from agentmesh.awp.gateway import GatewayClient
from agentmesh.awp.party import (
    Principal, artifact, contract_payload, delivery_payload, signature_payload, ts, verification_payload,
)

ENV = os.environ
GATEWAY, RPC = ENV["AWP_GATEWAY_URL"], ENV["AWP_RPC_URL"]
ESCROW, TOKEN = ENV["AWP_ESCROW"].lower(), ENV["AWP_TOKEN"].lower()
CHAIN_ID = ENV.get("AWP_CHAIN_ID", "31337")
USD = 10**6  # mUSD has 6 decimals

w3 = Web3(Web3.HTTPProvider(RPC))
buyer_wallet = Account.from_key(ENV["AWP_BUYER_KEY"])
payee_wallet = Account.from_key(ENV["AWP_PAYEE_KEY"])
fee_wallet = Account.from_key(ENV["AWP_FEE_KEY"])
token = w3.eth.contract(address=Web3.to_checksum_address(TOKEN), abi=ERC20_ABI)
escrow = WorkEscrow(w3, ESCROW)
gw = GatewayClient(GATEWAY)

step_no = 0


def step(text: str) -> None:
    global step_no
    step_no += 1
    print(f"\n[{step_no}] {text}")


def expect_refusal(code: str, fn, what: str) -> None:
    try:
        fn()
    except AWPError as e:
        if e.code != code:
            sys.exit(f"FAIL: {what}: expected {code}, got {e.code}: {e.message}")
        print(f"    refused as expected ({e.code}): {e.message[:110]}")
        return
    sys.exit(f"FAIL: {what} was accepted")


def balance(addr: str) -> str:
    return f"{token.functions.balanceOf(addr).call() / USD:,.2f} mUSD"


def in_days(n: float) -> str:
    return ts(datetime.now(timezone.utc) + timedelta(days=n))


# ── 1. the micro-network ──────────────────────────────────────────────────────
step("Gateway network descriptor")
net = gw.network()
network_id = net["envelope"]["network_id"]
operator_id = net["envelope"]["payload"]["operator_principal_id"]
print(f"    {network_id}  max_fee_bps={net['envelope']['payload']['max_fee_bps']}  hash={net['object_hash'][:23]}…")

# ── 2. three independent principals and their agents ──────────────────────────
step("Principals bind agents and grant mandates")
acme = Principal.generate("organization", "Acme Retail Ltd", network_id=network_id, verification_level="kyb")
builder = Principal.generate("organization", "Builder Studio GmbH", network_id=network_id, verification_level="kyb")
reviewer = Principal.generate("person", "Dana Reviewer", network_id=network_id, verification_level="kyc")
for p in (acme, builder, reviewer):
    gw.submit(p.profile())

acme_bot = acme.deploy_agent()          # buyer's purchasing agent
builder_bot = builder.deploy_agent()    # provider's lead agent
builder_sub = builder.deploy_agent()    # provider's sub-agent that does the work
gw.submit(acme.bind(acme_bot))
gw.submit(acme.grant(acme_bot, actions=["quote", "sign_contract"], chain_id=CHAIN_ID, asset=TOKEN,
                     amount_per_action=str(500 * USD), budget_total=str(600 * USD)))
gw.submit(builder.bind(builder_bot))
lead_mandate = builder.grant(builder_bot, actions=["quote", "sign_contract", "deliver", "delegate"],
                             chain_id=CHAIN_ID, asset=TOKEN, amount_per_action=str(500 * USD),
                             budget_total=str(5000 * USD), max_depth=1)
gw.submit(lead_mandate)
sub_binding = builder.bind(builder_sub)
gw.submit(sub_binding)
gw.submit(builder_bot.delegate(builder_sub, object_hash(sub_binding), actions=["deliver"],
                               parent_payload=lead_mandate["payload"]))
print(f"    Acme agent may commit up to 500 mUSD per contract, 600 mUSD in total")
print(f"    Builder's lead agent delegated 'deliver' to a sub-agent")


def new_contract(cid: str, amount: int) -> dict:
    return acme_bot.sign("contract", contract_payload(
        contract_id=cid, buyer=acme.principal_id, provider=builder.principal_id, verifier=reviewer.principal_id,
        terms={"title": "Migrate the checkout service to the new payments API",
               "deliverables": ["pull request", "migration notes"],
               "acceptance_criteria": "All checkout tests pass on staging; reviewer signs off."},
        chain_id=CHAIN_ID, asset=TOKEN, amount_base_units=str(amount * USD), fee_bps=20, fee_recipient=operator_id,
        escrow=ESCROW, payee=payee_wallet.address, delivery_due_at=in_days(1), review_due_at=in_days(2)))


# ── 3. contract ───────────────────────────────────────────────────────────────
step("Acme's agent offers a 250 mUSD contract; all three parties sign")
contract = new_contract("ct-checkout-migration", 250)
c_hash = gw.submit(contract)
gw.submit(acme_bot.sign("contract_signature", signature_payload(contract, "buyer", acme.principal_id)))
gw.submit(builder.sign("contract_signature", signature_payload(contract, "provider", builder.principal_id)))
gw.submit(reviewer.sign("contract_signature", signature_payload(contract, "verifier", reviewer.principal_id)))
print(f"    contract {c_hash[:23]}…  (250 mUSD reserved against Acme's mandate)")

# ── 4. escrow ─────────────────────────────────────────────────────────────────
step("Acme funds the on-chain escrow")
fund_tx = escrow.fund(buyer_wallet, contract, fee_recipient=fee_wallet.address,
                      refund_after=int((datetime.now(timezone.utc) + timedelta(days=3)).timestamp()))
print(f"    fund tx {fund_tx[:18]}…  escrow holds {balance(escrow.address)}")

# ── 5. delivery and verification ──────────────────────────────────────────────
step("Builder's sub-agent delivers; the reviewer accepts")
delivery = builder_sub.sign("delivery", delivery_payload(contract, [
    artifact("pull request", b"diff --git a/checkout b/checkout ...", "text/x-diff", "https://example.invalid/pr/42")]))
d_hash = gw.submit(delivery)
verification = reviewer.sign("verification", verification_payload(
    contract, delivery, "accepted", "Checkout tests green on staging; migration notes complete."))
v_hash = gw.submit(verification)
print(f"    delivery {d_hash[:23]}…  verification {v_hash[:23]}…")

# ── 6. release ────────────────────────────────────────────────────────────────
step("Acme releases the escrow")
before = token.functions.balanceOf(payee_wallet.address).call()
tx_ref = escrow.release(buyer_wallet, c_hash)
print(f"    {tx_ref[:26]}…  payee received {(token.functions.balanceOf(payee_wallet.address).call() - before) / USD:,.2f} mUSD,"
      f" fee wallet {balance(fee_wallet.address)}")

# ── 7. receipt ────────────────────────────────────────────────────────────────
step("Gateway refuses a receipt that points at the funding tx instead of the release")
expect_refusal("payment_mismatch",
               lambda: gw.issue_receipt(c_hash, d_hash, v_hash, f"{CHAIN_ID}:{fund_tx}"), "receipt with fund tx")

step("Gateway checks everything, including the release on chain, and issues the receipt")
issued = gw.issue_receipt(c_hash, d_hash, v_hash, tx_ref)
r_hash, bundle = issued["receipt_hash"], issued["bundle"]
print(f"    receipt {r_hash[:23]}…  bundle of {len(bundle['objects'])} signed objects")

# ── 8. independent verification ───────────────────────────────────────────────
step("Anyone can re-verify the receipt, straight against the chain")
summary = verify_receipt(Bundle.from_json(gw.bundle(r_hash)), r_hash,
                         onchain_payment_checker({CHAIN_ID: w3}))
print(f"    Python verifier: valid — {summary['amount_base_units']} base units, "
      f"buyer {summary['buyer'][:15]}… provider {summary['provider'][:15]}…")
again = gw.verify(r_hash, bundle)
assert again["valid"], again
print("    Gateway /v2/receipts/verify: valid")

# ── 9. guard rails ────────────────────────────────────────────────────────────
step("Guard rails")
contract2 = new_contract("ct-follow-up", 250)
c2 = gw.submit(contract2)
print("    a second 250 mUSD contract fits the budget (500 of 600 mUSD used)")
expect_refusal("unauthorized", lambda: gw.submit(new_contract("ct-one-too-many", 250)),
               "a third contract over budget_total")
gw.submit(builder.revoke(builder_bot))
print("    Builder revokes its lead agent")
expect_refusal("unauthorized", lambda: gw.submit(builder_sub.sign("delivery", delivery_payload(contract2, [
    artifact("notes", b"follow-up", "text/plain", "https://example.invalid/n")]))),
    "a delivery by the sub-agent after its delegator was revoked")
tampered = dict(issued["bundle"])
tampered["objects"] = [o for o in bundle["objects"] if o["object_type"] != "verification"]
bad = gw.verify(r_hash, tampered)
assert not bad["valid"] and bad["code"] == "missing_object", bad
print(f"    a bundle with the verification removed fails ({bad['code']})")

# ── 10. a deal that falls through ─────────────────────────────────────────────
step("The follow-up deal falls through: refund on chain, then release the budget")
chain_now = w3.eth.get_block("latest")["timestamp"]
escrow.fund(buyer_wallet, contract2, fee_recipient=fee_wallet.address, refund_after=chain_now + 60)
print(f"    Acme funds the follow-up escrow (refundable after 60 s); escrow status: {escrow.status(c2)}")
expect_refusal("release_refused", lambda: gw.release_budget(c2), "a budget release while the deal is still open")
w3.provider.make_request("evm_increaseTime", [120])  # local chain only: let refundAfter pass
w3.provider.make_request("evm_mine", [])
refund_ref = escrow.refund(payee_wallet, c2)  # after refundAfter anyone may trigger the refund
print(f"    refunded on chain by a third party: {refund_ref[:26]}…  escrow status: {escrow.status(c2)}")
expect_refusal("payment_mismatch", lambda: gw.release_budget(c2, tx_ref), "a release citing another contract's tx")
rel = gw.release_budget(c2, refund_ref)
freed = sum(int(r["amount_base_units"]) for r in rel["released"]) / USD
print(f"    gateway checked the refund on chain and released {freed:,.2f} mUSD ({rel['reason']})")
gw.submit(new_contract("ct-one-more-try", 250))
print("    the 250 mUSD contract refused earlier now fits Acme's budget again")

# ── 11. audit ─────────────────────────────────────────────────────────────────
step("The gateway's audit log, verified against its signed head")
head, events = gw.audit_log()
summary = verify_audit_log(events, head, net["envelope"])
print(f"    {summary['events']} hash-chained events; head {head['event_hash'][:23]}… signed by a listed gateway key")
for kind, n in sorted(summary["by_event"].items()):
    print(f"      {kind:<17} {n}")
for e in events:
    if e["event"] == "object_refused":
        who = e["evidence"]["signer"].get("deployment_id") or e["evidence"]["signer"]["principal_id"]
        print(f"    refused {e['object_type']} ({e['code']}), signed by {who[:20]}…; evidence kept")
    elif e["event"] == "receipt_refused":
        print(f"    refused receipt ({e['code']}): {e['detail'][:70]}…")
    elif e["event"] == "budget_released":
        print(f"    released {int(e['amount_base_units']) / USD:,.2f} mUSD: {e['detail'][:60]}…")
trail = [e["event"] for e in gw.audit_events(contract_hash=c_hash)]
assert trail[0] == "object_admitted" and trail[-2:] == ["receipt_issued", "budget_committed"], trail
print(f"    the first contract's trail: {len(trail)} events, from admission to receipt and budget commit")
edited = copy.deepcopy(events)
next(e for e in edited if e["event"] == "object_refused")["detail"] = "nothing happened"
expect_refusal("audit_mismatch", lambda: verify_audit_log(edited, head, net["envelope"]), "an edited audit log")

print("\nPASS: contract → escrow → delivery → acceptance → release → receipt, verified on chain;"
      "\n      refund → budget release; audit log verified against the gateway's signed head")
