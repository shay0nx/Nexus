#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
ENV_FILE="${1:-$ROOT_DIR/.env.node}"
BIN="$ROOT_DIR/dist/storagenode"

if [ ! -f "$ENV_FILE" ]; then
  echo "ERROR: Missing $ENV_FILE (copy from .env.node.example first)"
  exit 1
fi

if [ ! -x "$BIN" ]; then
  echo "ERROR: Missing executable $BIN"
  exit 1
fi

# shellcheck disable=SC1090
source "$ENV_FILE"

if [ -z "${NODE_ADVERTISE_IP:-}" ]; then
  if command -v tailscale >/dev/null 2>&1; then
    NODE_ADVERTISE_IP="$(tailscale ip -4 | head -n1)"
  else
    echo "ERROR: NODE_ADVERTISE_IP is empty and tailscale CLI not found."
    exit 1
  fi
fi

ADVERTISE_URL="http://${NODE_ADVERTISE_IP}:${NODE_PORT}"
mkdir -p "$NODE_DIR"

export NEXUS_NODE_TOKEN NEXUS_JWT_SECRET

echo "Starting ${NODE_ID} -> Coordinator: ${COORDINATOR_URL} | Advertise: ${ADVERTISE_URL}"
exec "$BIN" \
  -port "$NODE_PORT" \
  -id "$NODE_ID" \
  -dir "$NODE_DIR" \
  -coordinator "$COORDINATOR_URL" \
  -advertise "$ADVERTISE_URL"
