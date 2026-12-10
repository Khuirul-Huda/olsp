#!/usr/bin/env bash
# Compatibility matrix: runs every scenario in scenarios.sh against each image of a list
# and prints a markdown table (used for the README "Compatibility" section).
#
# Usage: [OLSP_BIN=...] [JOBS=4] [LIST=file] bash tests/e2e/matrix.sh [label ...]
# LIST lines are "<label> <image> [native|unsupported]" (default: tests/e2e/ols-versions.txt).
# "native" marks a package install that ships only a :8088 listener; it is prepared
# with `olsp init --create-listeners` first. "unsupported" targets are run and shown but
# do not count as failures. Per-label logs go to $OUT.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-/tmp/olsp-matrix}"
JOBS="${JOBS:-4}"
LIST="${LIST:-$HERE/ols-versions.txt}"
export OLSP_BIN="${OLSP_BIN:-$HERE/../../target/x86_64-unknown-linux-musl/release/olsp}"
mkdir -p "$OUT"

mapfile -t ENTRIES < <(grep -vE '^\s*(#|$)' "$LIST")
if [ $# -gt 0 ]; then
  wanted=" $* "
  mapfile -t ENTRIES < <(printf '%s\n' "${ENTRIES[@]}" | while read -r label rest; do
    [[ "$wanted" == *" $label "* ]] && echo "$label $rest"
  done)
fi

# How `openlitespeed -t` reports a valid vs. a broken config on this image (offline).
probe_config_test() {
  docker run --rm --network none --entrypoint bash "$1" -c '
    cd /usr/local/lsws
    bin/openlitespeed -t >/dev/null 2>&1; valid=$?
    printf "\nthis is { garbage {{\n" >> conf/httpd_config.conf
    bin/openlitespeed -t >/dev/null 2>&1; broken=$?
    echo "$valid $broken"'
}

run_entry() {
  local label=$1 image=$2 kind=${3:-}
  docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null 2>&1
  local prepare=()
  [ "$kind" = native ] && prepare=(OLS_PREPARE=init OLS_READY_PORT=8088)
  env "${prepare[@]}" OLS_IMAGE="$image" RESULTS="$OUT/$label.tsv" \
    bash "$HERE/scenarios.sh" >"$OUT/$label.log" 2>&1
  probe_config_test "$image" >"$OUT/$label.t"
  echo "done $label"
}
export -f run_entry probe_config_test
export HERE OUT

printf '%s\n' "${ENTRIES[@]}" | xargs -P "$JOBS" -I{} bash -c 'run_entry {}'

first_label=${ENTRIES[0]%% *}
SCENARIOS=$(cut -f1 "$OUT/$first_label.tsv" | tr '\n' ' ')
echo
echo "| Target | $(echo "$SCENARIOS" | sed 's/ $//; s/ / | /g') | Result | \`-t\` valid / broken |"
echo "|---|$(for _ in $SCENARIOS; do printf -- '---|'; done)---|---|"
for entry in "${ENTRIES[@]}"; do
  read -r label _ kind <<<"$entry"
  row="| $label |"
  failed=0
  for s in $SCENARIOS; do
    case "$(awk -F'\t' -v s="$s" '$1==s {print $2}' "$OUT/$label.tsv")" in
      PASS) row+=" ✅ |" ;;
      SKIP) row+=" ➖ |" ;;
      *) row+=" ❌ |"; failed=$((failed + 1)) ;;
    esac
  done
  read -r valid broken <"$OUT/$label.t"
  if [ "${kind:-}" = unsupported ]; then
    row+=" unsupported |"
  elif [ $failed -eq 0 ]; then
    row+=" **pass** |"
  else
    row+=" **$failed failed** |"
  fi
  echo "$row $valid / $broken |"
done
