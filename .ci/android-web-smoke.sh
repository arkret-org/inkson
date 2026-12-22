#!/usr/bin/env bash
set -euo pipefail
work=$(mktemp -d)
unzip -q "$1" 'assets/*' -d "$work"
python3 -m http.server 4727 --bind 127.0.0.1 --directory "$work/assets" &
server=$!
cleanup() {
  kill "$server" 2>/dev/null || true
  wait "$server" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
curl --retry 5 --retry-connrefused --silent --fail http://127.0.0.1:4727/ >/dev/null
kill -0 "$server"
node .ci/android-web-smoke.mjs
