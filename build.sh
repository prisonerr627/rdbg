#!/usr/bin/env bash
# Cross-compiles the rdbg agent for Linux/macOS/Windows (amd64+arm64, plus ARMv7 and
# MIPS for routers like OpenWrt), embeds all of them into the host binary, and writes ./rdbg.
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

# os/arch/goarm (empty goarm unless needed)
builds="linux/amd64/ linux/arm64/ linux/arm/7 linux/mipsle/ linux/mips/ darwin/amd64/ darwin/arm64/ windows/amd64/ windows/arm64/"
for b in $builds; do
  IFS=/ read -r goos goarch goarm <<<"$b"
  ext=""
  [ "$goos" = windows ] && ext=".exe"
  echo "building agent ${goos}/${goarch}${goarm:+ (GOARM=$goarm)}"
  if [ -n "$goarm" ]; then
    GOOS="$goos" GOARCH="$goarch" GOARM="$goarm" CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" \
      -o "$TMP/rdbg-${goos}-${goarch}${ext}" .
  else
    GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" \
      -o "$TMP/rdbg-${goos}-${goarch}${ext}" .
  fi
done

mkdir -p dist
rm -f dist/rdbg-*
cp "$TMP"/rdbg-* dist/
touch dist/.keep

echo "building ./rdbg (host: linux/amd64, embeds agents)"
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o rdbg .
echo "done: ./rdbg $(du -h ./rdbg | cut -f1)"
