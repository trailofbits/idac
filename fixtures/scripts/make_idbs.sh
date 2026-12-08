#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN_DIR="${FIXTURES_BUILD_DIR:-$ROOT_DIR/fixtures/build}"
IDB_DIR="${FIXTURES_IDB_DIR:-$ROOT_DIR/fixtures/idb}"
IDA_BIN="${IDA_IDAT:-/Applications/IDA Professional 9.4.app/Contents/MacOS/idat}"
fixture="${1:-tiny}"

if ! command -v "$IDA_BIN" >/dev/null 2>&1; then
  echo "idat not found: $IDA_BIN" >&2
  exit 1
fi

# Isolate idat even when the caller has selected a profile containing plugins.
source_profile="${IDAUSR:-$HOME/.idapro}"
source_profile="${source_profile%%:*}"
profile=$(mktemp -d "${TMPDIR:-/tmp}/idac-fixture.XXXXXXXX")
trap 'rm -rf -- "$profile"' EXIT
mkdir "$profile/plugins"
shopt -s nullglob
for config in "$source_profile/ida.reg" "$source_profile/ida-config.json" "$source_profile"/idapro_*.hexlic; do
  if [[ -f "$config" ]]; then
    cp "$config" "$profile/"
  fi
done
export IDAUSR="$profile"

mkdir -p "$IDB_DIR"
for suffix in '' '.stripped'; do
  name="$fixture${suffix/./_}"
  "$IDA_BIN" -A -c "-L$IDB_DIR/$name.log" "-o$IDB_DIR/$name.i64" "$BIN_DIR/$fixture$suffix"
  echo "generated: $IDB_DIR/$name.i64"
done
