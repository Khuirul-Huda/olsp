#!/usr/bin/env bash
# Run the transactional fault-injection tests as root.
#
# Compiles as the current user, then runs only the test binary with sudo, so the Rust
# toolchain never has to work under root (sudo resets HOME, which hides rustup's
# toolchains) and target/ never ends up owned by root.
set -euo pipefail

cd "$(dirname "$0")/.."
binary=$(cargo test --locked --test transactions --no-run --message-format=json \
  | jq -r 'select(.profile.test == true and .target.name == "transactions") | .executable')

if [ -z "${binary}" ]; then
  echo "could not locate the transactions test binary" >&2
  exit 1
fi

if [ "$(id -u)" -eq 0 ]; then
  exec "${binary}" "$@"
fi
exec sudo "${binary}" "$@"
