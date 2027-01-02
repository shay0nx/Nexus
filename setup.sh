#!/usr/bin/env bash
set -euo pipefail

NEXUS_DIR="${NEXUS_DIR:-$HOME/nexus}"
DATA_DIR="$NEXUS_DIR/data"
ENV_FILE="$NEXUS_DIR/.env"

echo "[1/5] Preparing directories..."
mkdir -p "$DATA_DIR"/node-9001 "$DATA_DIR"/node-9002 "$DATA_DIR"/node-9003 "$DATA_DIR"/node-9004

# Add 1GB swap if none exists (helps prevent OOM stalls on 1 GiB RAM Standard_B2ats_v2)
if ! swapon --show | grep -q '/swapfile'; then
  echo "[2/5] Creating 1G swapfile for stability..."
  sudo fallocate -l 1G /swapfile
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile >/dev/null
  sudo swapon /swapfile
  if ! grep -q '/swapfile' /etc/fstab; then
    echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
  fi
else
  echo "[2/5] Swapfile already active, skipping."
fi

# Generate persistent secrets once so restarts keep valid tokens & admin account
if [ ! -f "$ENV_FILE" ]; then
  echo "[3/5] Generating $ENV_FILE with fresh secrets..."
  cat > "$ENV_FILE" <<EOF
NEXUS_NODE_TOKEN="$(openssl rand -hex 24)"
NEXUS_JWT_SECRET="$(openssl rand -hex 32)"
NEXUS_BOOTSTRAP_ADMIN_EMAIL="admin@nexus.local"
NEXUS_BOOTSTRAP_ADMIN_PASSWORD="ChangeMeAdmin!2026"

# Optional Google OAuth 2.0 (uncomment and fill in your credentials to enable)
NEXUS_WEB_UI_URL="http://172-198-162-125.nip.io:8090"
# GOOGLE_CLIENT_ID=""
# GOOGLE_CLIENT_SECRET=""
# GOOGLE_REDIRECT_URL="http://172-198-162-125.nip.io:8080/auth/google/callback"
EOF
  chmod 600 "$ENV_FILE"
else
  echo "[3/5] Found existing $ENV_FILE, reusing secrets."
fi

# Export every variable defined in .env (including GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, etc.)
set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a

echo "[4/5] Verifying binaries & stopping any old processes..."
cd "$NEXUS_DIR"
for bin in coordinator storagenode client; do
  if [ ! -f "./$bin" ]; then
    echo "ERROR: Missing $NEXUS_DIR/$bin — upload your linux/amd64 compiled binaries first." >&2
    exit 1
  fi
  chmod +x "./$bin"
done

pkill -f './coordinator' 2>/dev/null || true
pkill -f './storagenode' 2>/dev/null || true
pkill -f './client'      2>/dev/null || true
sleep 1

echo "[5/5] Starting NEXUS stack..."
nohup ./coordinator \
  -port 8080 \
  -db ./data/coordinator.db \
  -strategy=adaptive \
  -min-replicas 2 \
  -max-replicas 3 \
  -hot-thresholds "2,5" > coord.log 2>&1 &

sleep 2

for port in 9001 9002 9003 9004; do
  nohup ./storagenode \
    -port "$port" \
    -id "node-$port" \
    -dir "./data/node-$port" \
    -coordinator "http://localhost:8080" > "node-${port}.log" 2>&1 &
done

nohup ./client -web -addr :8090 > webui.log 2>&1 &

sleep 2
echo ""
echo "NEXUS is up. Active processes:"
ps aux | grep -E './coordinator|./storagenode|./client' | grep -v grep || true
echo ""
echo "Admin email: $NEXUS_BOOTSTRAP_ADMIN_EMAIL"
echo "Secrets file: $ENV_FILE"
echo "Logs: ~/nexus/coord.log, ~/nexus/node-900*.log, ~/nexus/webui.log"
