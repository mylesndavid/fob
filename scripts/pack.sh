#!/bin/sh
# Builds dist/fob.tar.gz, the download that install.sh fetches.
set -eu
cd "$(dirname "$0")/.."
./scripts/build.sh
rm -rf dist/fob && mkdir -p dist/fob/licenses
cp dist/fob-* dist/SHA256SUMS README.md SECURITY.md LICENSE NOTICE dist/fob/
cp "$(go env GOROOT)/LICENSE" dist/fob/licenses/go.txt
go list -m -f '{{if not .Main}}{{.Path}} {{.Dir}}{{end}}' all | while read -r path dir; do
  if [ -n "$dir" ] && [ -f "$dir/LICENSE" ]; then cp "$dir/LICENSE" "dist/fob/licenses/$(echo "$path" | tr / -).txt"; fi
done
chmod -R u+w dist/fob
COPYFILE_DISABLE=1 tar -C dist -czf dist/fob.tar.gz fob
rm -rf dist/fob
cd dist && shasum -a 256 fob.tar.gz > fob.tar.gz.sha256 && cat fob.tar.gz.sha256
