#!/usr/bin/env bash
set -euo pipefail

# Integration test against official litespeedtech/openlitespeed container
IMAGE="${OLS_IMAGE:-litespeedtech/openlitespeed:latest}"
CONTAINER="olsp-e2e-$$"
BIN="${OLSP_BIN:-./target/x86_64-unknown-linux-musl/release/olsp}"

if [ ! -x "$BIN" ]; then
  echo "Building static olsp binary..."
  cargo build --release --target x86_64-unknown-linux-musl
fi

cleanup() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[1/6] Starting OpenLiteSpeed container ($IMAGE)..."
# --network none: see tests/e2e/lib.sh (outbound TLS interception makes `openlitespeed -t` exit 2)
docker run -d --network none --name "$CONTAINER" "$IMAGE" >/dev/null
docker cp "$BIN" "$CONTAINER:/usr/local/bin/olsp"
docker exec "$CONTAINER" chmod +x /usr/local/bin/olsp

echo "[2/6] Running olsp init --create-listeners..."
docker exec "$CONTAINER" olsp init --email admin@example.com --create-listeners

echo "[3/6] Starting mock upstream HTTP server on 127.0.0.1:9090..."
# The official image ships PHP but not python3.
docker exec "$CONTAINER" sh -c 'printf "%s" "<?php echo \"OLSP_UPSTREAM_OK:\" . \$_SERVER[\"REQUEST_URI\"];" > /tmp/router.php'
docker exec -d "$CONTAINER" php -S 127.0.0.1:9090 /tmp/router.php
sleep 1

echo "[4/6] Onboarding proxy via olsp add + verifying live HTTP proxy response..."
docker exec "$CONTAINER" olsp add app.example.test 127.0.0.1:9090 --alias www.app.example.test --ws
docker exec "$CONTAINER" olsp ls
docker exec "$CONTAINER" olsp ls --json
docker exec "$CONTAINER" olsp show app.example.test
RESP="$(docker exec "$CONTAINER" curl -sS -H 'Host: app.example.test' http://127.0.0.1:80/hello)"
echo "Live OLS proxy response: $RESP"
test "$RESP" = "OLSP_UPSTREAM_OK:/hello"

echo "[5/6] Testing olsp update, olsp doctor, and olsp reload..."
docker exec "$CONTAINER" olsp update app.example.test --timeout 90
docker exec "$CONTAINER" olsp doctor
docker exec "$CONTAINER" olsp reload

echo "[6/6] Testing olsp rm -y..."
docker exec "$CONTAINER" olsp rm app.example.test -y
docker exec "$CONTAINER" olsp ls

echo "ALL DOCKER E2E CHECKS PASSED!"
