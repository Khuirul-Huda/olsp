#!/usr/bin/env bash
# Extreme E2E scenarios for olsp against real OpenLiteSpeed 1.9.x (docker, --network none).
# Usage: [OLSP_BIN=...] bash tests/e2e/scenarios.sh [scenario_fn ...]   (needs docker)
# Prints one PASS/FAIL line per scenario and exits non-zero if any failed.
source "$(dirname "$0")/lib.sh"

s01_happy_path() {
  start_ols
  olsp init --email ops@example.com >/dev/null
  olsp add app.example.test 127.0.0.1:9090 --alias www.app.example.test --header "set X-Olsp-Test yes" >/dev/null 2>&1
  local rc=$?
  local body hdr
  body=$(curl_host app.example.test /hello)
  hdr=$(dx "curl -s -m 5 -D - -o /dev/null -H 'Host: www.app.example.test' http://127.0.0.1/" | tr -d '\r' | grep -i '^x-olsp-test' || true)
  olsp update app.example.test --timeout 90 >/dev/null 2>&1
  local body2; body2=$(curl_host app.example.test /after-update)
  olsp ls --json | python3 -c 'import sys,json; json.load(sys.stdin)' 2>/dev/null || dx 'olsp ls --json' | php -r 'json_decode(stream_get_contents(STDIN)); exit(json_last_error()?1:0);'
  local json_ok=$?
  olsp rm app.example.test -y >/dev/null 2>&1
  local body3; body3=$(curl_host app.example.test /gone)
  if [ $rc -eq 0 ] && [ "$body" = "UP_OK:/hello" ] && [ -n "$hdr" ] && [ "$body2" = "UP_OK:/after-update" ] && [ $json_ok -eq 0 ] && [ "$body3" != "UP_OK:/gone" ]; then
    record S01 PASS "add/alias/header/update/ls --json/rm proxy works on real OLS"
  else
    record S01 FAIL "rc=$rc body='$body' hdr='$hdr' body2='$body2' json=$json_ok body3='$body3'"
  fi
  stop_ols
}

s02_permissions_preserved() {
  start_ols
  local before after
  before=$(dx 'stat -c "%a %U:%G" /usr/local/lsws/conf/httpd_config.conf')
  olsp add perm.example.test 127.0.0.1:9090 >/dev/null 2>&1
  after=$(dx 'stat -c "%a %U:%G" /usr/local/lsws/conf/httpd_config.conf')
  local vh; vh=$(dx 'stat -c "%a %U:%G" /usr/local/lsws/conf/vhosts/perm.example.test /usr/local/lsws/conf/vhosts/perm.example.test/vhconf.conf | tr "\n" " "')
  local ref; ref=$(dx 'stat -c "%a %U:%G" /usr/local/lsws/conf/vhosts/Example /usr/local/lsws/conf/vhosts/Example/vhconf.conf | tr "\n" " "')
  if [ "$before" = "$after" ]; then
    record S02 PASS "httpd_config mode/owner preserved ($after)"
  else
    record S02 FAIL "httpd_config mode changed: before='$before' after='$after'; new vhost='$vh' vs WebAdmin Example='$ref'"
  fi
  stop_ols
}

s03_rollback_on_fatal_test() {
  start_ols
  shim_ols_test
  local before; before=$(sha_main)
  dx 'touch /tmp/FAIL_T'
  olsp add rb.example.test 127.0.0.1:9090 >/dev/null 2>&1
  local rc=$?
  local after; after=$(sha_main)
  local leftovers; leftovers=$(dx 'ls -A /usr/local/lsws/conf/vhosts/ | grep -v Example; find /usr/local/lsws/conf -name "*.olsp.tmp.*"' | tr '\n' ' ')
  if [ $rc -eq 4 ] && [ "$before" = "$after" ] && [ -z "$leftovers" ]; then
    record S03 PASS "exit 4, httpd_config byte-identical, vhost dir cleaned"
  else
    record S03 FAIL "rc=$rc same_sha=$([ "$before" = "$after" ] && echo y || echo n) leftovers='$leftovers'"
  fi
  stop_ols
}

s04_reload_failure_state() {
  start_ols
  shim_reload
  olsp add rl.example.test 127.0.0.1:9090 >/dev/null 2>&1
  dx 'touch /tmp/FAIL_RELOAD'
  olsp rm rl.example.test -y >/tmp/s04.out 2>&1
  local rc=$?
  local in_cfg; in_cfg=$(dx 'grep -c "virtualhost rl.example.test" /usr/local/lsws/conf/httpd_config.conf')
  local stash; stash=$(dx 'ls -A /var/backups/olsp | grep rm_stash || true')
  record S04 "$([ -z "$stash" ] && echo PASS || echo FAIL)" "rm with failing reload: rc=$rc, vhost still in config=$in_cfg, leaked stash='${stash}'"
  stop_ols
}

s05_rm_rollback_cross_fs() {
  start_ols --tmpfs /var/backups/olsp
  shim_ols_test
  olsp add xfs.example.test 127.0.0.1:9090 >/dev/null 2>&1
  dx 'touch /tmp/FAIL_T'
  olsp rm xfs.example.test -y >/dev/null 2>&1
  local rc=$?
  local vhconf; vhconf=$(dx 'test -f /usr/local/lsws/conf/vhosts/xfs.example.test/vhconf.conf && echo present || echo MISSING')
  local ref; ref=$(dx 'grep -c "virtualhost xfs.example.test" /usr/local/lsws/conf/httpd_config.conf')
  if [ "$vhconf" = present ]; then
    record S05 PASS "rm rolled back across filesystems; vhconf restored"
  else
    record S05 FAIL "backup dir on other FS: rm rollback rc=$rc restored httpd_config (refs=$ref) but vhconf is $vhconf -> dangling vhost"
  fi
  stop_ols
}

s06_concurrency() {
  start_ols
  dx 'for i in $(seq 1 15); do (olsp add c$i.example.test 127.0.0.1:9090 >/tmp/c$i.log 2>&1; echo $? > /tmp/c$i.rc) & done; wait'
  local ok; ok=$(dx 'cat /tmp/c*.rc | grep -c "^0$"')
  local mapped; mapped=$(dx 'grep -cE "^\s*map\s+c[0-9]+\.example\.test" /usr/local/lsws/conf/httpd_config.conf')
  local served=0
  for i in $(seq 1 15); do [ "$(curl_host c$i.example.test /)" = "UP_OK:/" ] && served=$((served+1)); done
  dx 'for i in 1 2 3 4 5; do (olsp add same.example.test 127.0.0.1:9090 >/dev/null 2>&1; echo $? > /tmp/s$i.rc) & done; wait'
  local same_ok; same_ok=$(dx 'cat /tmp/s*.rc | grep -c "^0$"')
  if [ "$ok" = 15 ] && [ "$mapped" = 15 ] && [ "$served" = 15 ] && [ "$same_ok" = 1 ]; then
    record S06 PASS "15 parallel adds all persisted+served; 5 racing adds of same domain -> exactly 1 winner"
  else
    record S06 FAIL "ok=$ok mapped=$mapped served=$served same_ok=$same_ok"
  fi
  stop_ols
}

s07_add_rm_roundtrip_bytes() {
  start_ols
  local before; before=$(sha_main)
  olsp add rt.example.test 127.0.0.1:9090 --alias www.rt.example.test >/dev/null 2>&1
  olsp rm rt.example.test -y >/dev/null 2>&1
  local after; after=$(sha_main)
  record S07 "$([ "$before" = "$after" ] && echo PASS || echo FAIL)" "add+rm restores httpd_config byte-for-byte"
  stop_ols
}

s08_update_keeps_loopback_override() {
  start_ols
  olsp add lb.example.test 127.0.0.1:7080 --allow-loopback-ols >/dev/null 2>&1
  local out; out=$(olsp update lb.example.test --timeout 30 2>&1); local rc=$?
  record S08 "$([ $rc -eq 0 ] && echo PASS || echo FAIL)" "update --timeout on vhost created with --allow-loopback-ols: rc=$rc $(echo "$out" | head -1)"
  stop_ols
}

s09_ssl_flow_and_redirect_persistence() {
  start_ols
  shim_certbot
  olsp init --email ops@example.com >/dev/null 2>&1
  olsp add tls.example.test 127.0.0.1:9090 --ssl >/dev/null 2>&1; local rc=$?
  local https; https=$(dx "curl -sk -m 5 --resolve tls.example.test:443:127.0.0.1 https://tls.example.test/s")
  local redir; redir=$(dx "curl -s -m 5 -o /dev/null -w '%{http_code}' -H 'Host: tls.example.test' http://127.0.0.1/x")
  local acme; acme=$(dx "mkdir -p /var/www/olsp-acme/.well-known/acme-challenge && echo tok > /var/www/olsp-acme/.well-known/acme-challenge/t1 && curl -s -m 5 -H 'Host: tls.example.test' http://127.0.0.1/.well-known/acme-challenge/t1")
  olsp update tls.example.test --redirect false >/dev/null 2>&1
  olsp ssl tls.example.test --force-renew >/dev/null 2>&1
  local redir2; redir2=$(dx "curl -s -m 5 -o /dev/null -w '%{http_code}' -H 'Host: tls.example.test' http://127.0.0.1/x")
  if [ $rc -eq 0 ] && [ "$https" = "UP_OK:/s" ] && [ "$redir" = 301 ] && [ "$acme" = tok ]; then
    record S09a PASS "two-stage SSL: HTTPS proxied, HTTP 301, ACME path exempt from redirect"
  else
    record S09a FAIL "rc=$rc https='$https' redir=$redir acme='$acme'"
  fi
  record S09b "$([ "$redir2" != 301 ] && echo PASS || echo FAIL)" "'update --redirect false' then 'ssl --force-renew': HTTP status=$redir2 (301 means redirect silently re-enabled)"
  stop_ols
}

s10_certbot_failure_keeps_http() {
  start_ols
  shim_certbot
  dx 'touch /tmp/FAIL_CERTBOT'
  olsp add cf.example.test 127.0.0.1:9090 --ssl --email ops@example.com >/dev/null 2>&1; local rc=$?
  local body; body=$(curl_host cf.example.test /still)
  record S10 "$([ $rc -eq 5 ] && [ "$body" = "UP_OK:/still" ] && echo PASS || echo FAIL)" "certbot failure -> rc=$rc, HTTP stage-1 still serving='$body'"
  stop_ols
}

s11_bad_https_listener_before_certbot() {
  start_ols
  shim_certbot
  olsp add bl.example.test 127.0.0.1:9090 --ssl --email ops@example.com --https-listener NOPE >/tmp/s11 2>&1; local rc=$?
  local calls; calls=$(dx 'cat /tmp/certbot.calls 2>/dev/null | wc -l')
  record S11 "$([ "$calls" = 0 ] && echo PASS || echo FAIL)" "typo'd --https-listener: rc=$rc, certbot invoked $calls time(s) before failing (real LE rate limit burned)"
  stop_ols
}

s12_update_wipes_manual_vhconf_edits() {
  start_ols
  olsp add me.example.test 127.0.0.1:9090 >/dev/null 2>&1
  dx 'printf "\naccesslog /var/log/me.access.log {\n  useServer 0\n}\n" >> /usr/local/lsws/conf/vhosts/me.example.test/vhconf.conf'
  local out; out=$(olsp update me.example.test --timeout 45 2>&1); local rc=$?
  local kept; kept=$(dx 'grep -c "accesslog" /usr/local/lsws/conf/vhosts/me.example.test/vhconf.conf')
  record S12 "$([ "$kept" -ge 1 ] || [ $rc -ne 0 ] && echo PASS || echo FAIL)" "manual accesslog block after 'update': rc=$rc, kept=$kept (0 = silently deleted)"
  stop_ols
}

s13_init_listener_name_clash() {
  start_ols
  # Operator has a listener literally named HTTP but on 8080, and no :80 listener.
  dx "sed -i 's/^  address                 \*:80$/  address                 *:8080/' /usr/local/lsws/conf/httpd_config.conf"
  olsp init --create-listeners >/tmp/s13 2>&1; local rc=$?
  local names; names=$(dx 'grep -cE "^listener HTTP \{" /usr/local/lsws/conf/httpd_config.conf')
  record S13 "$([ "$names" -le 1 ] && echo PASS || echo FAIL)" "init --create-listeners with existing 'HTTP' on :8080: rc=$rc, 'listener HTTP' blocks=$names"
  stop_ols
}

s14_doctor_and_exit_codes() {
  start_ols
  olsp add dr.example.test 127.0.0.1:9090 >/dev/null 2>&1
  olsp doctor --json >/dev/null 2>&1; local rc_ok=$?
  olsp add dead.example.test 127.0.0.1:9999 >/dev/null 2>&1
  olsp doctor >/dev/null 2>&1; local rc_bad=$?
  olsp add 'bad_domain' 127.0.0.1:9090 >/dev/null 2>&1; local rc_val=$?
  docker exec -u lsadm "$C" olsp ls >/dev/null 2>&1; local rc_perm=$?
  record S14 "$([ $rc_bad -ne 0 ] && [ $rc_val -eq 2 ] && [ $rc_perm -eq 3 ] && echo PASS || echo FAIL)" "doctor healthy rc=$rc_ok, dead upstream rc=$rc_bad, validation rc=$rc_val, non-root rc=$rc_perm"
  stop_ols
}

s15_ws_with_scheme_target() {
  start_ols
  olsp add wss.example.test http://127.0.0.1:9090 --ws --ws-path /ws >/dev/null 2>&1; local rc=$?
  local body; body=$(curl_host wss.example.test /p)
  local errs; errs=$(dx 'grep -iE "websocket|wss.example.test" /usr/local/lsws/logs/error.log | grep -iE "error|invalid|fail" | tail -2')
  record S15 "$([ $rc -eq 0 ] && [ "$body" = "UP_OK:/p" ] && [ -z "$errs" ] && echo PASS || echo FAIL)" "http:// target + --ws: rc=$rc body='$body' log='${errs}'"
  stop_ols
}

s16_hostile_inputs() {
  start_ols
  local before; before=$(sha_main)
  local fails=0
  for d in '../../etc' 'a.b/c' 'x.test;rm' $'evil.test\nlistener X {' 'EXAMPLE' '*.wild.test' 'a..b.test' "$(printf 'a%.0s' {1..64}).test"; do
    olsp add "$d" 127.0.0.1:9090 >/dev/null 2>&1 && fails=$((fails+1))
  done
  for t in '127.0.0.1:80' 'http://127.0.0.1:9090/path' 'ftp://x:1' '127.0.0.1:0' '127.0.0.1:65536' 'host' 'uds://relative.sock' 'uds:///a/../b.sock' $'127.0.0.1:9090\n}'; do
    olsp add hi.example.test "$t" >/dev/null 2>&1 && fails=$((fails+1)) && olsp rm hi.example.test -y >/dev/null 2>&1
  done
  for h in $'X: a\nEND_headers' 'END_headers' $'a\rb'; do
    olsp add hh.example.test 127.0.0.1:9090 --header "$h" >/dev/null 2>&1 && fails=$((fails+1)) && olsp rm hh.example.test -y >/dev/null 2>&1
  done
  local after; after=$(sha_main)
  record S16 "$([ $fails -eq 0 ] && [ "$before" = "$after" ] && echo PASS || echo FAIL)" "hostile domain/target/header inputs: accepted=$fails, config untouched=$([ "$before" = "$after" ] && echo y || echo n)"
  stop_ols
}

s17_unclosed_block_refused() {
  start_ols
  dx 'printf "\nlistener Broken {\n  address *:9\n" >> /usr/local/lsws/conf/httpd_config.conf'
  local before; before=$(sha_main)
  olsp add ub.example.test 127.0.0.1:9090 >/tmp/s17 2>&1; local rc=$?
  local after; after=$(sha_main)
  record S17 "$([ $rc -eq 2 ] && [ "$before" = "$after" ] && echo PASS || echo FAIL)" "httpd_config ending inside an unclosed block: rc=$rc, untouched=$([ "$before" = "$after" ] && echo y || echo n)"
  stop_ols
}

s18_websocket_upgrade() {
  start_ols
  start_ws_upstream
  local results=""
  local failed=0 n=0
  for target in 127.0.0.1:9091 http://127.0.0.1:9091 uds:///tmp/ws.sock; do
    local domain="ws$((++n)).example.test"
    olsp add "$domain" "$target" --ws --ws-path /ws >/dev/null 2>&1
    local got; got=$(ws_probe "$domain" /ws)
    [ "$got" = WS_OK ] || failed=$((failed + 1))
    results+="$target=>$got "
  done
  record S18 "$([ $failed -eq 0 ] && echo PASS || echo FAIL)" "real WebSocket handshake through OLS: $results"
  stop_ols
}

# Real Certbot against Pebble (Let's Encrypt's ACME test CA) on an internal network:
# HTTP-01 validation goes through OpenLiteSpeed's ACME context, the issued certificate
# must be served on :443, `certbot renew` must trigger olsp's deploy hook, and
# `rm --purge-ssl` must delete the certificate. Skipped on images without Certbot.
s19_real_certbot_with_pebble() {
  if ! docker run --rm --entrypoint sh "$IMAGE" -c 'command -v certbot' >/dev/null 2>&1; then
    record S19 SKIP "image has no certbot"
    return
  fi
  local net="olsp-acme-$$-$RANDOM" domain=acme.example.com
  docker network create --internal "$net" >/dev/null
  OLS_NETWORK=$net start_ols
  local ip; ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$C")
  docker run -d --name "$C-dns" --network "$net" --network-alias challtestsrv \
    ghcr.io/letsencrypt/pebble-challtestsrv:latest -defaultIPv4 "$ip" -defaultIPv6 "" \
    -dnsserver :8053 -http01 "" -https01 "" -tlsalpn01 "" -doh "" >/dev/null
  # PEBBLE_WFE_NONCEREJECT=0: Pebble rejects 5% of nonces by default to exercise ACME
  # clients' retry logic. That tests Certbot, not olsp, so it is turned off here.
  docker run -d --name "$C-acme" --network "$net" --network-alias pebble \
    -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 \
    -v "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/pebble-config.json:/test/config/olsp.json:ro" \
    ghcr.io/letsencrypt/pebble:latest -config /test/config/olsp.json -dnsserver challtestsrv:8053 >/dev/null
  docker cp "$C-acme:/test/certs/pebble.minica.pem" - | docker cp - "$C:/tmp/"
  wait_until "curl -s -m 2 --cacert /tmp/pebble.minica.pem https://pebble:14000/dir | grep -q newOrder" "Pebble"

  local acme=(docker exec -e REQUESTS_CA_BUNDLE=/tmp/pebble.minica.pem "$C")
  "${acme[@]}" olsp init --email ops@example.com >/dev/null 2>&1
  "${acme[@]}" olsp add "$domain" 127.0.0.1:9090 --ssl \
    --certbot-arg=--server --certbot-arg=https://pebble:14000/dir >"$(dirname "$RESULTS")/s19.add.$$" 2>&1
  local rc=$?
  local served_cert="echo | openssl s_client -connect 127.0.0.1:443 -servername $domain 2>/dev/null | openssl x509 -noout"
  local issuer; issuer=$(dx "$served_cert -issuer" 2>/dev/null)
  local body; body=$(dx "curl -sk -m 5 --resolve $domain:443:127.0.0.1 https://$domain/tls")
  local serial_before; serial_before=$(dx "$served_cert -serial")

  local renew_log; renew_log="$(dirname "$RESULTS")/s19.renew.$$"
  "${acme[@]}" certbot renew --force-renewal --non-interactive >"$renew_log" 2>&1
  local renew_rc=$?
  local renew_error=""
  [ $renew_rc -ne 0 ] && renew_error=" renew-log='$(grep -iE "error|fail" "$renew_log" | tail -2 | tr '\n' ' ')'"
  wait_until "[ \"\$($served_cert -serial)\" != '$serial_before' ]" "renewed certificate on :443"
  local renewed=$?
  "${acme[@]}" olsp doctor >/dev/null 2>&1
  local doctor_rc=$?
  "${acme[@]}" olsp rm "$domain" --purge-ssl -y >/dev/null 2>&1
  local purged; purged=$(dx "test -e /etc/letsencrypt/live/$domain && echo kept || echo deleted")

  local ok=0
  [ $rc -eq 0 ] && [[ "$issuer" == *Pebble* ]] && [ "$body" = "UP_OK:/tls" ] && [ $renew_rc -eq 0 ] \
    && [ $renewed -eq 0 ] && [ $doctor_rc -eq 0 ] && [ "$purged" = deleted ] && ok=1
  record S19 "$([ $ok -eq 1 ] && echo PASS || echo FAIL)" \
    "real certbot via Pebble: add rc=$rc issuer='${issuer#issuer=}' https='$body' renew rc=$renew_rc reloaded=$([ $renewed -eq 0 ] && echo y || echo n) doctor rc=$doctor_rc purge=$purged$renew_error"
  stop_ols
  docker network rm "$net" >/dev/null 2>&1
}

ALL=(s01_happy_path s02_permissions_preserved s03_rollback_on_fatal_test s04_reload_failure_state
     s05_rm_rollback_cross_fs s06_concurrency s07_add_rm_roundtrip_bytes s08_update_keeps_loopback_override
     s09_ssl_flow_and_redirect_persistence s10_certbot_failure_keeps_http s11_bad_https_listener_before_certbot
     s12_update_wipes_manual_vhconf_edits s13_init_listener_name_clash s14_doctor_and_exit_codes
     s15_ws_with_scheme_target s16_hostile_inputs s17_unclosed_block_refused s18_websocket_upgrade s19_real_certbot_with_pebble)

: > "$RESULTS"
for s in "${@:-${ALL[@]}}"; do echo "== $s"; "$s"; done
! grep -q $'\tFAIL\t' "$RESULTS"
