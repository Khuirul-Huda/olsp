#!/usr/bin/env bash
# OpenLiteSpeed compatibility matrix: runs every scenario in scenarios.sh against each
# official image tag and prints a markdown table (used for README "Compatibility").
#
# Usage: [OLSP_BIN=...] [JOBS=4] bash tests/e2e/matrix.sh [tag ...]
# Default tags: tests/e2e/ols-versions.txt. Per-tag logs go to $OUT (default /tmp/olsp-matrix).
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-/tmp/olsp-matrix}"
JOBS="${JOBS:-4}"
export OLSP_BIN="${OLSP_BIN:-$HERE/../../target/x86_64-unknown-linux-musl/release/olsp}"
mkdir -p "$OUT"

if [ $# -gt 0 ]; then TAGS=("$@"); else mapfile -t TAGS < <(grep -v '^#' "$HERE/ols-versions.txt"); fi

# How `openlitespeed -t` reports a valid vs. a broken config on this version (offline).
probe_config_test() {
  docker run --rm --network none --entrypoint bash "litespeedtech/openlitespeed:$1" -c '
    cd /usr/local/lsws
    bin/openlitespeed -t >/dev/null 2>&1; valid=$?
    printf "\nthis is { garbage {{\n" >> conf/httpd_config.conf
    bin/openlitespeed -t >/dev/null 2>&1; broken=$?
    echo "$valid $broken"'
}

run_tag() {
  local tag=$1
  local start=$SECONDS
  docker pull -q "litespeedtech/openlitespeed:$tag" >/dev/null 2>&1
  OLS_IMAGE="litespeedtech/openlitespeed:$tag" RESULTS="$OUT/$tag.tsv" \
    bash "$HERE/scenarios.sh" >"$OUT/$tag.log" 2>&1
  probe_config_test "$tag" >"$OUT/$tag.t"
  echo "$((SECONDS - start))" >"$OUT/$tag.secs"
  echo "done $tag"
}
export -f run_tag probe_config_test
export HERE OUT

printf '%s\n' "${TAGS[@]}" | xargs -P "$JOBS" -I{} bash -c 'run_tag {}'

SCENARIOS=$(cut -f1 "$OUT/${TAGS[0]}.tsv" | tr '\n' ' ')
echo
echo "| OLS | $(echo "$SCENARIOS" | sed 's/ $//; s/ / | /g') | Result | \`-t\` valid / broken |"
echo "|---|$(for _ in $SCENARIOS; do printf -- '---|'; done)---|---|"
for tag in "${TAGS[@]}"; do
  row="| ${tag%%-*} |"
  failed=0
  for s in $SCENARIOS; do
    status=$(awk -F'\t' -v s="$s" '$1==s {print $2}' "$OUT/$tag.tsv")
    [ "$status" = PASS ] && row+=" ✅ |" || { row+=" ❌ |"; failed=$((failed + 1)); }
  done
  read -r valid broken <"$OUT/$tag.t"
  [ $failed -eq 0 ] && row+=" **pass** |" || row+=" **$failed failed** |"
  echo "$row $valid / $broken |"
done
