#!/usr/bin/env bash
# Cross-compiles the rdbg agent for Linux/macOS/Windows (amd64+arm64), embeds all of
# them into the host binary, and writes ./rdbg.
set -euo pipefail
cd "$(dirname "$0")"

VER="${VER:-0.1.0}"
LDFLAGS="-s -w -X main.version=${VER}"

# Build agents OUTSIDE dist/ first: dist/ is embedded into the host binary, so it must
# stay empty (just .keep) while the agents themselves are being compiled.
rm -f dist/rdbg-*
touch dist/.keep
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

for goos in linux darwin windows; do
  for goarch in amd64 arm64; do
    ext=""
    [ "$goos" = windows ] && ext=".exe"
    echo "building agent ${goos}/${goarch}"
    GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" \
      -o "$TMP/rdbg-${goos}-${goarch}${ext}" .
  done
done

mkdir -p dist
rm -f dist/rdbg-*
cp "$TMP"/rdbg-* dist/
touch dist/.keep

echo "building ./rdbg (host: linux/amd64, embeds agents)"
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o rdbg .
echo "done: ./rdbg $(du -h ./rdbg | cut -f1)"
