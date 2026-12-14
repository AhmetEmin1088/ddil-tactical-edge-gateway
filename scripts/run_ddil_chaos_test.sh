#!/usr/bin/env bash
set -euo pipefail

: "${TELEMETRY_ENDPOINT:?Set TELEMETRY_ENDPOINT first}"
DEVICE_ID="${DEVICE_ID:-edge-alpha-01}"
RUN_ID="ddil-$(date -u +%Y%m%d%H%M%S)"
CONTAINER_NAME="ddil-edge-node"

mkdir -p out
rm -f out/edge_manifest.json
docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true

echo "=== Starting Dockerized Tactical Edge Node (RUN_ID=$RUN_ID) ==="
docker run -d \
  --name "$CONTAINER_NAME" \
  --cap-add=NET_ADMIN \
  -e DEVICE_ID="$DEVICE_ID" \
  -e TELEMETRY_ENDPOINT="$TELEMETRY_ENDPOINT" \
  -e PRIVATE_KEY_PATH="/keys/${DEVICE_ID}.pem" \
  -e RUN_ID="$RUN_ID" \
  -e TOTAL_EVENTS="20" \
  -e PRODUCE_INTERVAL_SEC="2.0" \
  -v "$(pwd)/keys:/keys:ro" \
  -v "$(pwd)/out:/out" \
  ddil-edge-node:latest >/dev/null

# Stream container logs live in background
docker logs -f "$CONTAINER_NAME" &
LOG_PID=$!

echo ""
echo ">>> [STAGE 1: NORMAL LINK] Healthy connectivity for 8s..."
sleep 8

echo ""
echo ">>> [STAGE 2: DENIED / TOTAL BLACKOUT] Injecting tc netem loss 100% for 18s..."
docker exec -u 0 "$CONTAINER_NAME" tc qdisc replace dev eth0 root netem loss 100%
sleep 18

echo ""
echo ">>> [STAGE 3: DISRUPTED / LIMITED] Injecting tc netem delay 350ms 100ms loss 30% for 14s..."
docker exec -u 0 "$CONTAINER_NAME" tc qdisc replace dev eth0 root netem delay 350ms 100ms loss 30%
sleep 14

echo ""
echo ">>> [STAGE 4: LINK RECOVERED] Clearing tc netem fault; waiting for SQLite queue to drain..."
docker exec -u 0 "$CONTAINER_NAME" tc qdisc del dev eth0 root || true

EXIT_CODE=$(docker wait "$CONTAINER_NAME")
wait "$LOG_PID" 2>/dev/null || true
docker rm "$CONTAINER_NAME" >/dev/null 2>&1 || true

if [ "$EXIT_CODE" -ne 0 ]; then
  echo "[ERROR] Edge container exited with status $EXIT_CODE"
  exit "$EXIT_CODE"
fi
