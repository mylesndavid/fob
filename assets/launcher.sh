#!/bin/sh
# Runs the right Fob program for this computer.
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || exit 1
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case $(uname -m) in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) arch=$(uname -m) ;;
esac
bin="$here/bin/fob-$os-$arch"
if [ ! -f "$bin" ]; then
  echo "fob: this drive has no program for $os-$arch" >&2
  exit 1
fi
# Some Linux systems refuse to run programs straight from a USB drive.
if [ ! -x "$bin" ]; then
  dir="$HOME/.fob/run"
  (umask 077 && mkdir -p "$dir") && cp "$bin" "$dir/fob-client.$$" && chmod 700 "$dir/fob-client.$$" &&
    mv "$dir/fob-client.$$" "$dir/fob-client" || exit 1
  bin="$dir/fob-client"
fi
FOB_ROOT="$here" exec "$bin" "$@"
