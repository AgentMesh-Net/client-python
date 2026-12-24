#!/usr/bin/env bash
# AWP 2.0-draft end-to-end run on this machine: local chain (anvil), Postgres (docker),
# the indexer as micro-network gateway, the escrow contracts, then demo.py.
#
# Needs: anvil, forge, cast (Foundry); docker; go; this repo's .venv with ".[dev,evm]".
# Expects the sibling checkouts ../indexer-go and ../settlement-evm next to client-python.
# Everything it starts is stopped on exit.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CLIENT="$(cd "$HERE/../.." && pwd)"
ROOT="$(cd "$CLIENT/.." && pwd)"
WORK="$(mktemp -d)"
RPC_PORT="${AWP_RPC_PORT:-8601}"
HTTP_PORT="${AWP_HTTP_PORT:-8602}"
PG_PORT="${AWP_PG_PORT:-55432}"
PG_NAME="amn-awp-e2e-pg-$$"
RPC="http://127.0.0.1:$RPC_PORT"
PY="$CLIENT/.venv/bin/python"

PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
  docker rm -f "$PG_NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

# Anvil's well-known development accounts (public test keys; never hold real funds).
MNEMONIC="test test test test test test test test test test test junk"
key() { cast wallet private-key --mnemonic "$MNEMONIC" --mnemonic-index "$1"; }
DEPLOYER_KEY="$(key 0)"; BUYER_KEY="$(key 1)"; PAYEE_KEY="$(key 2)"; FEE_KEY="$(key 3)"

echo "== local chain on :$RPC_PORT"
anvil --port "$RPC_PORT" --silent &
PIDS+=($!)

echo "== postgres on :$PG_PORT"
docker run -d --rm --name "$PG_NAME" -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=indexer \
  -p "127.0.0.1:$PG_PORT:5432" postgres:16-alpine >/dev/null
for _ in $(seq 1 60); do
  docker exec "$PG_NAME" pg_isready -U postgres -d indexer >/dev/null 2>&1 && break; sleep 0.5
done
for _ in $(seq 1 60); do cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.25; done

echo "== deploy MockStablecoin and AgentMeshWorkEscrow"
FORGE=(--root "$ROOT/settlement-evm" --out "$WORK/out" --cache-path "$WORK/cache" --use 0.8.20)
deploy() {
  forge create "${FORGE[@]}" --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" --broadcast "$1" 2>/dev/null \
    | awk '/Deployed to:/ {print $3}'
}
TOKEN="$(deploy src/test/MockStablecoin.sol:MockStablecoin)"
ESCROW="$(deploy src/AgentMeshWorkEscrow.sol:AgentMeshWorkEscrow)"
BUYER_ADDR="$(cast wallet address --private-key "$BUYER_KEY")"
cast send --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" "$TOKEN" "mint(address,uint256)" "$BUYER_ADDR" 10000000000 >/dev/null
echo "   token  $TOKEN"
echo "   escrow $ESCROW"

echo "== indexer gateway on :$HTTP_PORT"
(cd "$ROOT/indexer-go" && go build -o "$WORK/indexer" ./cmd/indexer)
TOKEN_LC="$(echo "$TOKEN" | tr 'A-F' 'a-f')"
# The operator and gateway keys live in files only the gateway's user can read.
(umask 077; openssl rand -hex 32 >"$WORK/operator.seed"; openssl rand -hex 32 >"$WORK/gateway.seed")
AMN_DB_DSN="postgres://postgres:postgres@127.0.0.1:$PG_PORT/indexer?sslmode=disable" \
AMN_HTTP_ADDR="127.0.0.1:$HTTP_PORT" \
SUPPORTED_CHAINS_JSON='[]' \
AMN_AWP_NETWORK_ID="net:local-demo" \
AMN_AWP_OPERATOR_SEED_FILE="$WORK/operator.seed" \
AMN_AWP_GATEWAY_SEED_FILE="$WORK/gateway.seed" \
AMN_AWP_MAX_FEE_BPS=100 \
AMN_AWP_ASSETS_JSON="[{\"chain_id\":\"31337\",\"asset\":\"$TOKEN_LC\",\"symbol\":\"mUSD\"}]" \
AMN_AWP_RPC_URLS="{\"31337\":\"$RPC\"}" \
  "$WORK/indexer" >"$WORK/indexer.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 80); do curl -sf "http://127.0.0.1:$HTTP_PORT/v2/network" >/dev/null && break; sleep 0.25; done
curl -sf "http://127.0.0.1:$HTTP_PORT/v2/network" >/dev/null || { cat "$WORK/indexer.log"; exit 1; }

echo "== demo"
AWP_GATEWAY_URL="http://127.0.0.1:$HTTP_PORT" AWP_RPC_URL="$RPC" AWP_ESCROW="$ESCROW" AWP_TOKEN="$TOKEN" \
AWP_BUYER_KEY="$BUYER_KEY" AWP_PAYEE_KEY="$PAYEE_KEY" AWP_FEE_KEY="$FEE_KEY" \
  "$PY" "$HERE/demo.py" || { echo "--- indexer log"; tail -40 "$WORK/indexer.log"; exit 1; }
