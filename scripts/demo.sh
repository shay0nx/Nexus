#!/usr/bin/env bash
# End-to-end integration demo for NEXUS (CSC 4273 - Software Architecture & Design Patterns).
#
# Demonstrates:
#   1. Coordinator-Worker cluster boot (1 Coordinator -strategy=adaptive + 4 Storage Nodes on 9001-9004)
#   2. Zero-knowledge multi-chunk upload (Hybrid ML-KEM-768 + X25519, XChaCha20-Poly1305 STREAM, Ed25519)
#   3. AdaptivePopularityStrategy scale-up (2 -> 3 replicas) triggered by repeated downloads
#   4. Node failure (kill -9), heartbeat timeout, NodeDownEvent, State transitions
#      (HEALTHY -> UNDER_REPLICATED -> REPAIRING -> HEALTHY), and self-healing onto a surviving node
#   5. 1-byte bit-flip tamper detection on disk and end-to-end Client rejection
#
# Optional environment variables:
#   COORD_PORT=8080     Coordinator HTTP port (default: 8080)
#   PAUSE_DASHBOARD=1   Keep the cluster running at the end to inspect /dashboard
#   KEEP_WORK=1         Preserve the temporary workspace directory on exit

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d -t nexus-demo-XXXXXX)"
COORD_PORT="${COORD_PORT:-8080}"
COORD_URL="http://localhost:${COORD_PORT}"
export NEXUS_NODE_TOKEN="${NEXUS_NODE_TOKEN:-$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')}"
export NEXUS_JWT_SECRET="${NEXUS_JWT_SECRET:-$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')}"
export NEXUS_BOOTSTRAP_ADMIN_EMAIL="${NEXUS_BOOTSTRAP_ADMIN_EMAIL:-admin@nexus.local}"
export NEXUS_BOOTSTRAP_ADMIN_PASSWORD="${NEXUS_BOOTSTRAP_ADMIN_PASSWORD:-NexusAdmin!2026}"
PORTS=(9001 9002 9003 9004)

COORD_PID=""
declare -A NODE_PIDS=()

banner() {
  printf '\n====================================================================\n'
  printf '  %s\n' "$1"
  printf '====================================================================\n'
}

cleanup() {
  local rc=$?
  if [[ "${PAUSE_DASHBOARD:-0}" == "1" && -n "$COORD_PID" ]] && kill -0 "$COORD_PID" 2>/dev/null; then
    printf '\nDashboard live at %s/dashboard — press Enter to stop cluster... ' "$COORD_URL"
    read -r _ || true
  fi

  for port in "${!NODE_PIDS[@]}"; do
    local pid="${NODE_PIDS[$port]}"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done

  if [[ -n "$COORD_PID" ]] && kill -0 "$COORD_PID" 2>/dev/null; then
    kill "$COORD_PID" 2>/dev/null || true
    wait "$COORD_PID" 2>/dev/null || true
  fi

  if [[ "${KEEP_WORK:-0}" != "1" ]]; then
    rm -rf "$WORK"
  else
    printf 'Preserved workspace at %s\n' "$WORK"
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

mkdir -p "$WORK/bin" "$WORK/logs" "$WORK/downloads" "$WORK/tampered"
for port in "${PORTS[@]}"; do
  mkdir -p "$WORK/node-${port}"
done

# ------------------------------------------------------------------
# Phase 0: Build binaries
# ------------------------------------------------------------------
banner "Phase 0: Building NEXUS binaries (GOTOOLCHAIN=local)"
(
  cd "$REPO_ROOT"
  GOTOOLCHAIN=local go build -o "$WORK/bin/coordinator" ./cmd/coordinator
  GOTOOLCHAIN=local go build -o "$WORK/bin/storagenode" ./cmd/storagenode
  GOTOOLCHAIN=local go build -o "$WORK/bin/client" ./cmd/client
)
echo "Built coordinator, storagenode, and client into $WORK/bin"

# ------------------------------------------------------------------
# Phase 1: Start Coordinator + 4 Storage Nodes (9001-9004)
# ------------------------------------------------------------------
banner "Phase 1: Booting Coordinator (-strategy=adaptive) & 4 Storage Nodes"
"$WORK/bin/coordinator" \
  -port "$COORD_PORT" \
  -db "$WORK/coordinator.db" \
  -strategy=adaptive \
  -min-replicas 2 \
  -max-replicas 3 \
  -hot-thresholds "2,5" \
  -heartbeat-timeout 7s \
  -monitor-interval 1s \
  -cache-ttl 10s \
  -node-token "$NEXUS_NODE_TOKEN" \
  >"$WORK/logs/coordinator.log" 2>&1 &
COORD_PID=$!

ready=0
for _ in $(seq 1 30); do
  if curl -fsS "${COORD_URL}/health" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.2
done
if [[ "$ready" -ne 1 ]]; then
  echo "ERROR: Coordinator failed to start. Log:" >&2
  cat "$WORK/logs/coordinator.log" >&2
  exit 1
fi
echo "Coordinator listening at ${COORD_URL} (PID ${COORD_PID})"
echo "Live Web Status Dashboard: ${COORD_URL}/dashboard (admin JWT required)"

# Authenticate bootstrapped admin + register two isolated user accounts (alice & bob)
ADMIN_JWT="$("$WORK/bin/client" -coordinator "$COORD_URL" login -email "$NEXUS_BOOTSTRAP_ADMIN_EMAIL" -password "$NEXUS_BOOTSTRAP_ADMIN_PASSWORD" | awk '/Access Token:/ {print $3}')"
ALICE_JWT="$("$WORK/bin/client" -coordinator "$COORD_URL" register -email "alice@nexus.local" -password "AlicePassword!2026" | awk '/Access Token:/ {print $3}')"
BOB_JWT="$("$WORK/bin/client" -coordinator "$COORD_URL" register -email "bob@nexus.local" -password "BobPassword!2026" | awk '/Access Token:/ {print $3}')"
if [[ -z "$ADMIN_JWT" || -z "$ALICE_JWT" || -z "$BOB_JWT" ]]; then
  echo "ERROR: Failed to obtain JWTs for admin/alice/bob." >&2
  exit 1
fi
echo "Authenticated admin + registered isolated accounts (alice@nexus.local, bob@nexus.local)."

for port in "${PORTS[@]}"; do
  "$WORK/bin/storagenode" \
    -port "$port" \
    -id "node-${port}" \
    -dir "$WORK/node-${port}" \
    -coordinator "$COORD_URL" \
    -token "$NEXUS_NODE_TOKEN" \
    >"$WORK/logs/node-${port}.log" 2>&1 &
  NODE_PIDS["$port"]=$!
done

online_ready=0
for _ in $(seq 1 30); do
  status_out="$("$WORK/bin/client" -coordinator "$COORD_URL" -token "$ADMIN_JWT" -quiet status 2>/dev/null || true)"
  if grep -q "4 total (4 ONLINE, 0 OFFLINE)" <<<"$status_out"; then
    online_ready=1
    break
  fi
  sleep 0.2
done
if [[ "$online_ready" -ne 1 ]]; then
  echo "ERROR: Not all 4 Storage Nodes came ONLINE." >&2
  "$WORK/bin/client" -coordinator "$COORD_URL" -token "$ADMIN_JWT" -quiet status || true
  exit 1
fi
echo "All 4 Storage Nodes registered and ONLINE (ports 9001-9004)."

# Zero-Trust RBAC sanity check (401 / 403 / 200)
code_unauth="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${COORD_URL}/nodes/register" -d '{"nodeId":"rogue"}')"
code_user_logs="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${ALICE_JWT}" "${COORD_URL}/api/logs")"
code_user_replicate="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer ${ALICE_JWT}" "http://localhost:9001/replicate" -d '{}')"
code_admin_logs="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${ADMIN_JWT}" "${COORD_URL}/api/logs")"
if [[ "$code_unauth" != "401" || "$code_user_logs" != "403" || "$code_user_replicate" != "403" || "$code_admin_logs" != "200" ]]; then
  echo "ERROR: RBAC check failed (unauth=$code_unauth, user->logs=$code_user_logs, user->replicate=$code_user_replicate, admin->logs=$code_admin_logs)" >&2
  exit 1
fi
echo "Zero-Trust RBAC verified: unauth=401, user->logs=403, user->replicate=403, admin->logs=200."

# ------------------------------------------------------------------
# Phase 2: Zero-Knowledge Multi-Chunk Upload (as Alice) & Owner Isolation
# ------------------------------------------------------------------
banner "Phase 2: Zero-Knowledge Upload (~650 KiB -> 3 encrypted chunks)"
SAMPLE_FILE="$WORK/confidential-architecture-spec.bin"
{
  printf 'NEXUS ZERO-KNOWLEDGE SAMPLE PAYLOAD — CSC 4273\n'
  dd if=/dev/urandom bs=1024 count=650 status=none
} >"$SAMPLE_FILE"

UPLOAD_OUT="$("$WORK/bin/client" -coordinator "$COORD_URL" -token "$ALICE_JWT" -quiet upload -file "$SAMPLE_FILE")"
echo "$UPLOAD_OUT"

SHARE_TOKEN="$(awk '/Share Token:/ {print $3}' <<<"$UPLOAD_OUT")"
FILE_ID_HASH="$(awk '/Coordinator ID:/ {print $3}' <<<"$UPLOAD_OUT")"
if [[ -z "$SHARE_TOKEN" || -z "$FILE_ID_HASH" ]]; then
  echo "ERROR: Failed to parse Share Token or Coordinator ID from upload output." >&2
  exit 1
fi

# Strict Owner Isolation check: both Bob and Admin must receive 404 Not Found on Alice's file!
code_bob_get="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${BOB_JWT}" "${COORD_URL}/files/${FILE_ID_HASH}")"
code_admin_get="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${ADMIN_JWT}" "${COORD_URL}/files/${FILE_ID_HASH}")"
if [[ "$code_bob_get" != "404" || "$code_admin_get" != "404" ]]; then
  echo "ERROR: Owner isolation failed (bob->aliceFile=$code_bob_get, admin->aliceFile=$code_admin_get, want 404/404)" >&2
  exit 1
fi
echo "Strict Owner Isolation verified: bob->aliceFile=404, admin->aliceFile=404."

# Zero-Knowledge Delegated Token Sharing check:
# Alice mints a revocable nxs1 share token, Bob downloads & decrypts, then Alice revokes it.
SHARE_CREATE_OUT="$("$WORK/bin/client" -coordinator "$COORD_URL" -token "$ALICE_JWT" -quiet share -id "$SHARE_TOKEN" -ttl 1h)"
DELEGATED_SHARE_ID="$(awk '/Share ID:/ {print $3}' <<<"$SHARE_CREATE_OUT")"
DELEGATED_TOKEN="$(awk '/Share Token:/ {print $3}' <<<"$SHARE_CREATE_OUT")"
if [[ -z "$DELEGATED_SHARE_ID" || -z "$DELEGATED_TOKEN" ]]; then
  echo "ERROR: Failed to parse Share ID or delegated Share Token from client share output." >&2
  exit 1
fi
mkdir -p "$WORK/downloads/bob-shared"
"$WORK/bin/client" -coordinator "$COORD_URL" -token "$BOB_JWT" -quiet \
  download -id "$DELEGATED_TOKEN" -out "$WORK/downloads/bob-shared" >/dev/null
if ! cmp -s "$SAMPLE_FILE" "$WORK/downloads/bob-shared/confidential-architecture-spec.bin"; then
  echo "ERROR: Bob's shared download does not match Alice's original file!" >&2
  exit 1
fi
"$WORK/bin/client" -coordinator "$COORD_URL" -token "$ALICE_JWT" -quiet \
  revoke-share -share-id "$DELEGATED_SHARE_ID" >/dev/null
set +e
"$WORK/bin/client" -coordinator "$COORD_URL" -token "$BOB_JWT" -quiet \
  download -id "$DELEGATED_TOKEN" -out "$WORK/downloads/bob-revoked" >/dev/null 2>&1
REVOKED_RC=$?
set -e
if [[ "$REVOKED_RC" -eq 0 ]]; then
  echo "ERROR: Bob unexpectedly downloaded a revoked share!" >&2
  exit 1
fi
echo "Zero-Knowledge Token Sharing verified: Bob decrypted nxs1 share, then revoked share was rejected."

echo ""
STATUS_POST_UPLOAD="$("$WORK/bin/client" -coordinator "$COORD_URL" -token "$ADMIN_JWT" -quiet status)"
echo "$STATUS_POST_UPLOAD"

if grep -q "confidential-architecture-spec.bin" <<<"$STATUS_POST_UPLOAD"; then
  echo "ERROR: Plaintext filename leaked in Coordinator /status!" >&2
  exit 1
fi
if ! grep -q "HEALTHY" <<<"$STATUS_POST_UPLOAD" || ! grep -q "min=2 \[2 2 2\]" <<<"$STATUS_POST_UPLOAD"; then
  echo "ERROR: Expected HEALTHY file with min=2 [2 2 2] after upload." >&2
  exit 1
fi

# ------------------------------------------------------------------
# Phase 3: Popularity Spike -> AdaptivePopularityStrategy Scale-Up
# ------------------------------------------------------------------
banner "Phase 3: Triggering AdaptivePopularityStrategy Scale-Up (2 -> 3 Replicas)"
for i in 1 2 3; do
  mkdir -p "$WORK/downloads/run-${i}"
  "$WORK/bin/client" -coordinator "$COORD_URL" -token "$ALICE_JWT" -quiet \
    download -id "$SHARE_TOKEN" -out "$WORK/downloads/run-${i}" >/dev/null
  if ! cmp -s "$SAMPLE_FILE" "$WORK/downloads/run-${i}/confidential-architecture-spec.bin"; then
    echo "ERROR: Downloaded file in run-${i} does not match original!" >&2
    exit 1
  fi
  echo "Download #${i} verified byte-for-byte (original filename recovered from encrypted manifest)."
done

scaled=0
for _ in $(seq 1 25); do
  STATUS_SCALED="$("$WORK/bin/client" -coordinator "$COORD_URL" -token "$ADMIN_JWT" -quiet status)"
  if grep -q "HEALTHY" <<<"$STATUS_SCALED" && grep -q "min=3 \[3 3 3\]" <<<"$STATUS_SCALED"; then
    scaled=1
    break
  fi
  sleep 0.2
done
echo ""
echo "$STATUS_SCALED"
if [[ "$scaled" -ne 1 ]]; then
  echo "ERROR: Adaptive scale-up to 3 healthy replicas did not complete." >&2
  cat "$WORK/logs/coordinator.log" >&2
  exit 1
fi

# ------------------------------------------------------------------
# Phase 4: Kill a Storage Node -> State Transition & Self-Healing
# ------------------------------------------------------------------
banner "Phase 4: Killing a Storage Node & Waiting ~10s for Self-Healing"
VICTIM_PORT=""
for port in "${PORTS[@]}"; do
  if [[ -n "$(find "$WORK/node-${port}" -maxdepth 1 -type f 2>/dev/null | head -n 1)" ]]; then
    VICTIM_PORT="$port"
    break
  fi
done
if [[ -z "$VICTIM_PORT" ]]; then
  echo "ERROR: Could not find a Storage Node holding chunks." >&2
  exit 1
fi

VICTIM_PID="${NODE_PIDS[$VICTIM_PORT]}"
echo "Simulating abrupt crash of node-${VICTIM_PORT} (PID ${VICTIM_PID}) via kill -9..."
kill -9 "$VICTIM_PID" 2>/dev/null || true
wait "$VICTIM_PID" 2>/dev/null || true
unset 'NODE_PIDS[$VICTIM_PORT]'

echo "Waiting 10s for heartbeat timeout, NodeDownEvent, State transitions, and self-healing..."
sleep 10

healed=0
for _ in $(seq 1 15); do
  STATUS_HEALED="$("$WORK/bin/client" -coordinator "$COORD_URL" -token "$ADMIN_JWT" -quiet status)"
  if grep -q "node-${VICTIM_PORT}[[:space:]]*OFFLINE" <<<"$STATUS_HEALED" \
    && grep -q "HEALTHY" <<<"$STATUS_HEALED" \
    && grep -q "min=3 \[3 3 3\]" <<<"$STATUS_HEALED"; then
    healed=1
    break
  fi
  sleep 0.2
done

echo ""
echo "$STATUS_HEALED"
if [[ "$healed" -ne 1 ]]; then
  echo "ERROR: Expected node-${VICTIM_PORT} OFFLINE and file self-healed to HEALTHY min=3 [3 3 3]." >&2
  cat "$WORK/logs/coordinator.log" >&2
  exit 1
fi

echo ""
echo "Coordinator structured JSON audit trail (NodeDownEvent -> State transitions -> Repair):"
grep -E '"node down detected"|"file state transitioned"|"file repair finished"' "$WORK/logs/coordinator.log" || true

# ------------------------------------------------------------------
# Phase 5: Bit-Flip Tamper Detection on Disk
# ------------------------------------------------------------------
banner "Phase 5: Bit-Flip Tampering on Disk -> Client Integrity Rejection"
TARGET_HASH=""
for port in "${PORTS[@]}"; do
  if [[ "$port" == "$VICTIM_PORT" ]]; then
    continue
  fi
  first_chunk="$(find "$WORK/node-${port}" -maxdepth 1 -type f -printf '%f\n' | grep -E '^[0-9a-f]{64}$' | head -n 1 || true)"
  if [[ -n "$first_chunk" ]]; then
    TARGET_HASH="$first_chunk"
    break
  fi
done
if [[ -z "$TARGET_HASH" ]]; then
  echo "ERROR: Could not locate a chunk file on surviving nodes." >&2
  exit 1
fi

echo "Flipping 1 byte (offset 0, XOR 0xFF) in chunk ${TARGET_HASH:0:16}... across surviving replicas"
echo "(Note: corrupting only 1 replica triggers automatic ResilientChunkFetcher fallback to a healthy copy;"
echo " corrupting all surviving copies exercises fallback AND proves end-to-end client rejection.)"
tampered_count=0
for port in "${PORTS[@]}"; do
  if [[ "$port" == "$VICTIM_PORT" ]]; then
    continue
  fi
  chunk_path="$WORK/node-${port}/${TARGET_HASH}"
  if [[ -f "$chunk_path" ]]; then
    orig_dec="$(od -An -tu1 -N1 "$chunk_path" | tr -d '[:space:]')"
    flipped_dec=$(( orig_dec ^ 255 ))
    flipped_oct="$(printf '%03o' "$flipped_dec")"
    printf "\\${flipped_oct}" | dd of="$chunk_path" bs=1 count=1 conv=notrunc status=none
    tampered_count=$(( tampered_count + 1 ))
    echo "  Tampered: node-${port}/${TARGET_HASH:0:16}... (byte 0: ${orig_dec} -> ${flipped_dec})"
  fi
done
if [[ "$tampered_count" -eq 0 ]]; then
  echo "ERROR: No surviving chunk copies were tampered." >&2
  exit 1
fi

echo ""
echo "Attempting download with tampered chunk (expecting retry, fallback, and hard rejection):"
set +e
TAMPER_OUT="$("$WORK/bin/client" -coordinator "$COORD_URL" -token "$ALICE_JWT" download -id "$SHARE_TOKEN" -out "$WORK/tampered" 2>&1)"
TAMPER_RC=$?
set -e

echo "$TAMPER_OUT"
if [[ "$TAMPER_RC" -eq 0 ]]; then
  echo "ERROR: Client unexpectedly succeeded on a tampered chunk!" >&2
  exit 1
fi
if [[ -e "$WORK/tampered/confidential-architecture-spec.bin" ]]; then
  echo "ERROR: Corrupted output file was written to disk!" >&2
  exit 1
fi
echo ""
echo "Verified: Client exited with code ${TAMPER_RC}, rejected the tampered chunk, and wrote no output file."

banner "ALL 5 NEXUS DEMO STAGES PASSED"
echo "  1. Cluster Boot:          1 Coordinator (-strategy=adaptive) + 4 Storage Nodes (9001-9004)"
echo "  2. Zero-Knowledge Upload: 3 encrypted chunks, HEALTHY (min=2), filename hidden on Coordinator"
echo "  3. Adaptive Scale-Up:     Repeated downloads scaled replicas 2 -> 3 (HEALTHY, min=3)"
echo "  4. Crash & Self-Heal:     node-${VICTIM_PORT} killed -> OFFLINE detected -> self-healed to HEALTHY (min=3)"
echo "  5. Tamper Rejection:      1-byte disk bit-flip rejected with zero corrupted output"
echo "  Dashboard URL:            ${COORD_URL}/dashboard (run with PAUSE_DASHBOARD=1 to inspect live)"
