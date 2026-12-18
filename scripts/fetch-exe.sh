#!/usr/bin/env bash
# Hash-verified portable PE fetcher using a local Scoop bucket manifest.
# Usage: ./scripts/fetch-exe.sh ~/exe-manifests/scoop-main/bucket/busybox.json /tmp/exe-pool
set -euo pipefail
MANIFEST="$1"
OUT_DIR="${2:-/tmp/exe-pool}"
mkdir -p "$OUT_DIR"

URL=$(jq -r '(.architecture."64bit".url // .url) | if type=="array" then .[0] else . end | split("#")[0]' "$MANIFEST")
HASH=$(jq -r '(.architecture."64bit".hash // .hash) | if type=="array" then .[0] else . end | ascii_downcase | sub("^sha256:"; "")' "$MANIFEST")
FILE="$OUT_DIR/$(basename "$URL")"

curl -fL --retry 3 -o "$FILE" "$URL"
ACTUAL=$(sha256sum "$FILE" | awk '{print $1}')
if [ "$ACTUAL" != "$HASH" ]; then
  echo "HASH MISMATCH: expected $HASH got $ACTUAL" >&2
  rm -f "$FILE"
  exit 1
fi
echo "OK: $FILE (sha256=$ACTUAL)"
