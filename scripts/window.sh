#!/bin/sh
# Builds Fob.app, the macOS windows, into a tar that the Go program embeds.
# Skipped when nothing changed: a rebuilt app makes macOS ask for permission again.
set -eu
cd "$(dirname "$0")/../internal/prompt/window"
if [ "$(uname)" != Darwin ]; then echo "window.sh: needs macOS; Fob will use plain dialogs" >&2; exit 0; fi
if [ -f Fob.app.tar ] && [ Fob.app.tar -nt main.swift ] && [ Fob.app.tar -nt Info.plist ]; then exit 0; fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
A="$T/Fob.app/Contents"; mkdir -p "$A/MacOS" "$A/Resources" "$T/AppIcon.iconset"
for arch in arm64 x86_64; do
  swiftc -swift-version 6 -O -target $arch-apple-macosx14.0 main.swift -o "$T/$arch" &
done
wait
lipo -create "$T/arm64" "$T/x86_64" -output "$A/MacOS/Fob"
strip -x "$A/MacOS/Fob"
"$T/$(uname -m)" icon "$T/icon.png"
for s in 16 32 128 256 512; do
  sips -z $s $s "$T/icon.png" --out "$T/AppIcon.iconset/icon_${s}x$s.png" >/dev/null
  sips -z $((s*2)) $((s*2)) "$T/icon.png" --out "$T/AppIcon.iconset/icon_${s}x$s@2x.png" >/dev/null
done
iconutil -c icns "$T/AppIcon.iconset" -o "$A/Resources/AppIcon.icns"
cp Info.plist "$A/Info.plist"
codesign --force --sign - --identifier local.fob "$T/Fob.app"
codesign --verify --strict "$T/Fob.app"
COPYFILE_DISABLE=1 tar -C "$T" --format ustar -cf Fob.app.tar Fob.app
