#!/bin/sh
# Builds every platform into dist/. Output is reproducible for a given Go version.
set -eu
cd "$(dirname "$0")/.."
./scripts/window.sh
rm -rf dist && mkdir dist
for t in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64; do
  CGO_ENABLED=0 GOOS=${t%/*} GOARCH=${t#*/} go build -trimpath -buildvcs=false -ldflags="-s -w" -o "dist/fob-${t%/*}-${t#*/}" .
done
cd dist && shasum -a 256 fob-* > SHA256SUMS && cat SHA256SUMS
