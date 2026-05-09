#!/usr/bin/env bash
# Cross-compile static binaries for VPS / desktop deployment.
# Output goes to ./dist/.
set -euo pipefail

cd "$(dirname "$0")/.."

VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
LDFLAGS="-s -w -X main.Version=${VERSION}"

mkdir -p dist
rm -f dist/middleware-*

build() {
  local goos="$1" goarch="$2" ext="${3:-}"
  local out="dist/middleware-${goos}-${goarch}${ext}"
  echo "==> ${out}"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
    go build -trimpath -ldflags "$LDFLAGS" -o "$out" ./cmd/server
}

build linux   amd64
build linux   arm64
build darwin  amd64
build darwin  arm64
build windows amd64 .exe

( cd dist && sha256sum middleware-* > SHA256SUMS )

echo
echo "Built: $VERSION"
ls -lh dist/middleware-*
