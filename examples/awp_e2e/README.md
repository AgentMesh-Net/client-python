# AWP 2.0-draft end to end

One complete deal through a micro-network gateway, on this machine:
contract → stablecoin escrow → delivery → acceptance → release → work receipt → independent verification against the chain.
Then a deal that falls through (escrow refunded on chain, buyer agent's budget released), and a check of the gateway's whole audit log against its signed head.

```bash
examples/awp_e2e/run.sh
```

`run.sh` starts a local chain (anvil), Postgres (docker, `postgres:16-alpine`) and the indexer as gateway, deploys `MockStablecoin` and `AgentMeshWorkEscrow`, then runs `demo.py`. The gateway reads its operator and gateway keys from `0600` files (`AMN_AWP_OPERATOR_SEED_FILE`, `AMN_AWP_GATEWAY_SEED_FILE`). Everything it starts is stopped on exit.

Needs Foundry (`anvil`, `forge`, `cast`), Docker, Go, and this repo's `.venv` with `pip install -e ".[dev,evm]"`. It expects `indexer-go` and `settlement-evm` checked out next to `client-python`. The wallets are anvil's public development keys and hold no real funds.

The demo also shows the gateway refusing: a receipt that points at the funding transaction instead of the release, a contract over the buyer agent's `budget_total`, a delivery by a sub-agent after its delegator was revoked, a budget release while the deal is still open, and a release that cites another contract's transaction. Every refusal of a signed object stays in the audit log with the envelope as evidence; editing any event breaks the chain.
