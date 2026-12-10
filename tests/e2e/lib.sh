#!/usr/bin/env bash
# Shared helpers for olsp extreme E2E scenarios against a real OpenLiteSpeed container.
set -uo pipefail

IMAGE="${OLS_IMAGE:-litespeedtech/openlitespeed:latest}"
BIN="${OLSP_BIN:-./target/x86_64-unknown-linux-musl/release/olsp}"
RESULTS="${RESULTS:-/tmp/olsp-e2e-results.tsv}"
C=""

log() { printf '    %s\n' "$*"; }

start_ols() {
  # $@ = extra docker run flags.
  # --network none: with outbound TLS interception, OLS 1.9.5 logs an HttpFetch [ERROR]
  # and `openlitespeed -t` exits 2 even for a valid config; offline it behaves like prod.
  C="olsp-x-$$-$RANDOM"
  docker run -d --network "${OLS_NETWORK:-none}" --name "$C" "$@" "$IMAGE" >/dev/null
  docker cp "$BIN" "$C:/usr/local/bin/olsp"
  wait_until "curl -s -o /dev/null -m 1 http://127.0.0.1:${OLS_READY_PORT:-80}/" "OpenLiteSpeed"
  # Native package installs ship only a :8088 listener; prepare them like a fresh server.
  if [ "${OLS_PREPARE:-}" = init ]; then
    dx 'olsp init --create-listeners >/dev/null 2>&1'
    wait_until "curl -s -o /dev/null -m 1 http://127.0.0.1/" "OpenLiteSpeed on :80"
  fi
  dx 'cat > /tmp/router.php <<"PHP"
<?php
header("X-Upstream: php");
echo "UP_OK:" . $_SERVER["REQUEST_URI"];
PHP
nohup php -S 127.0.0.1:9090 /tmp/router.php >/tmp/php.log 2>&1 &'
  wait_until "curl -s -m 1 http://127.0.0.1:9090/ready | grep -q UP_OK" "HTTP upstream"
}

# Poll a readiness check inside the container (fixed sleeps flake under parallel load).
wait_until() {
  local check=$1 what=$2
  for _ in $(seq 1 50); do
    dx "$check" >/dev/null 2>&1 && return 0
    sleep 0.2
  done
  echo "    timed out waiting for $what" >&2
  return 1
}

# Minimal WebSocket upstream (TCP 127.0.0.1:9091 and UDS /tmp/ws.sock): completes the
# RFC 6455 handshake and sends one text frame "hello".
start_ws_upstream() {
  dx 'cat > /tmp/ws.php <<"PHP"
<?php
$srv = stream_socket_server($argv[1], $errno, $errstr);
if ($argv[1][0] === "u") { chmod(substr($argv[1], 7), 0777); }
while ($c = @stream_socket_accept($srv, -1)) {
  $req = "";
  while (($line = fgets($c)) !== false && trim($line) !== "") { $req .= $line; }
  if (preg_match("/Sec-WebSocket-Key:\\s*(\\S+)/i", $req, $m)) {
    $accept = base64_encode(sha1($m[1] . "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", true));
    fwrite($c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n\r\n");
    fwrite($c, "\x81\x05hello");
  }
  fclose($c);
}
PHP
cat > /tmp/wsclient.php <<"PHP"
<?php
$s = stream_socket_client("tcp://127.0.0.1:80", $e, $es, 5);
stream_set_timeout($s, 5);
fwrite($s, "GET {$argv[2]} HTTP/1.1\r\nHost: {$argv[1]}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
$resp = "";
while (!feof($s) && strlen($resp) < 4096) { $chunk = fread($s, 1024); if ($chunk === "" || $chunk === false) break; $resp .= $chunk; if (strpos($resp, "hello") !== false) break; }
$ok = strpos($resp, " 101 ") !== false && strpos($resp, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") !== false && strpos($resp, "hello") !== false;
echo $ok ? "WS_OK" : "WS_FAIL:" . strtok($resp, "\r\n");
PHP
nohup php /tmp/ws.php tcp://127.0.0.1:9091 >/tmp/ws-tcp.log 2>&1 &
nohup php /tmp/ws.php unix:///tmp/ws.sock >/tmp/ws-uds.log 2>&1 &'
  wait_until "test -S /tmp/ws.sock && php -r 'exit(@fsockopen(\"127.0.0.1\", 9091) ? 0 : 1);'" "WebSocket upstreams"
}

ws_probe() { dx "php /tmp/wsclient.php $1 $2"; }

stop_ols() {
  [ -n "$C" ] && docker rm -f "$C" "$C-dns" "$C-acme" >/dev/null 2>&1
  C=""
}

dx() { docker exec "$C" bash -c "$1"; }

# Install a wrapper around openlitespeed so `-t` exits 2 while /tmp/FAIL_T exists.
shim_ols_test() {
  dx 'cd /usr/local/lsws/bin && [ -f openlitespeed.real ] || mv openlitespeed openlitespeed.real
cat > openlitespeed <<"SH"
#!/bin/sh
if [ "$1" = "-t" ] && [ -f /tmp/FAIL_T ]; then echo "[ERROR] injected fatal" >&2; exit 2; fi
exec /usr/local/lsws/bin/openlitespeed.real "$@"
SH
chmod +x openlitespeed'
}

# Wrap lswsctrl so `reload` fails while /tmp/FAIL_RELOAD exists.
shim_reload() {
  dx 'cd /usr/local/lsws/bin && [ -f lswsctrl.real ] || mv lswsctrl lswsctrl.real
cat > lswsctrl <<"SH"
#!/bin/sh
if [ "$1" = "reload" ] && [ -f /tmp/FAIL_RELOAD ]; then echo "injected reload failure" >&2; exit 1; fi
exec /usr/local/lsws/bin/lswsctrl.real "$@"
SH
chmod +x lswsctrl'
}

# Fake certbot: logs invocations; issues a self-signed cert unless /tmp/FAIL_CERTBOT exists.
shim_certbot() {
  dx 'cat > /usr/local/bin/fake-certbot <<"SH"
#!/bin/sh
echo "$@" >> /tmp/certbot.calls
[ -f /tmp/FAIL_CERTBOT ] && { echo "Challenge failed (injected)" >&2; exit 1; }
[ "$1" = "delete" ] && exit 0
name=""; prev=""
for a in "$@"; do [ "$prev" = "--cert-name" ] && name="$a"; prev="$a"; done
d=/etc/letsencrypt/live/$name; mkdir -p "$d"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$d/privkey.pem" -out "$d/fullchain.pem" -days 90 -subj "/CN=$name" >/dev/null 2>&1
SH
chmod +x /usr/local/bin/fake-certbot'
}

olsp() { docker exec -e OLSP_CERTBOT_BIN=/usr/local/bin/fake-certbot "$C" olsp "$@"; }

curl_host() { dx "curl -s -m 5 -H 'Host: $1' http://127.0.0.1:80$2"; }

sha_main() { dx 'sha256sum /usr/local/lsws/conf/httpd_config.conf | cut -d" " -f1'; }

record() {
  # record <id> <PASS|FAIL> <summary>
  printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$RESULTS"
  printf '[%s] %s — %s\n' "$2" "$1" "$3"
}
