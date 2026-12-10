#!/usr/bin/env bash
# Build OpenLiteSpeed + Certbot images for each distribution in os-images.txt and run the
# E2E matrix on them (see matrix.sh). Behind an HTTPS proxy, set HTTPS_PROXY and
# EXTRA_CA_FILE (the proxy's CA bundle); builds then use --network host.
#
# Usage: [JOBS=3] bash tests/e2e/os-matrix.sh [label ...]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CONTEXT=$(mktemp -d)
LIST=$(mktemp)
trap 'rm -rf "$CONTEXT" "$LIST"' EXIT

cp "$HERE"/images/Dockerfile.* "$CONTEXT/"
if [ -n "${EXTRA_CA_FILE:-}" ]; then cp "$EXTRA_CA_FILE" "$CONTEXT/extra-ca.crt"; else : >"$CONTEXT/extra-ca.crt"; fi
build_args=()
[ -n "${HTTPS_PROXY:-}" ] && build_args=(--network host --build-arg "https_proxy=${HTTPS_PROXY}")

# One retry: registry rate limits (HTTP 429) are common and short-lived.
build_image() {
  local label=$1 base=$2 flavor=$3 log="$CONTEXT/build-$1.log"
  for attempt in 1 2; do
    docker build "${build_args[@]}" --build-arg "BASE=$base" \
      -f "$CONTEXT/Dockerfile.$flavor" -t "olsp-os:$label" "$CONTEXT" >"$log" 2>&1 && return 0
    [ "$attempt" -eq 1 ] && sleep 30
  done
  tail -20 "$log" >&2
  return 1
}

wanted=" $* "
grep -vE '^\s*(#|$)' "$HERE/os-images.txt" | while read -r label base flavor; do
  [ $# -gt 0 ] && [[ "$wanted" != *" $label "* ]] && continue
  echo "building olsp-os:$label from $base" >&2
  build_image "$label" "$base" "$flavor"
  echo "$label olsp-os:$label native" >>"$LIST"
done

LIST="$LIST" OUT="${OUT:-/tmp/olsp-os-matrix}" JOBS="${JOBS:-3}" bash "$HERE/matrix.sh"
