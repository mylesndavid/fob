#!/bin/sh
# Downloads Fob, checks it, and helps you pick a USB drive.
#
#   curl -fsSL https://raw.githubusercontent.com/mylesndavid/fob/main/install.sh | sh
#
# Run it again to update a Fob you already have. To name the drive yourself:
#
#   curl -fsSL https://raw.githubusercontent.com/mylesndavid/fob/main/install.sh | sh -s -- /Volumes/USB
set -eu

fail() { echo "fob: $*" >&2; exit 1; }

# Everything is inside main, so a download that is cut off does nothing.
main() {
  from=${FOB_DOWNLOAD:-https://github.com/mylesndavid/fob/releases/latest/download}
  os=$(uname -s | tr '[:upper:]' '[:lower:]')
  case $os in darwin|linux) ;; *) fail "Fob runs on macOS and Linux, not $os" ;; esac
  case $(uname -m) in
    x86_64|amd64) arch=amd64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) fail "there is no Fob for $(uname -m) computers" ;;
  esac
  command -v curl >/dev/null || fail "please install curl first"

  umask 077
  mkdir -p "$HOME/.fob"
  tmp=$(mktemp -d "$HOME/.fob/download.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 130' INT TERM

  echo "Downloading Fob…"
  for f in fob.tar.gz fob.tar.gz.sha256; do
    curl -fsSL --proto '=https,file' --proto-redir '=https' --retry 3 -o "$tmp/$f" "$from/$f" || fail "could not download $f"
  done
  if command -v sha256sum >/dev/null; then sum=$(sha256sum "$tmp/fob.tar.gz"); else sum=$(shasum -a 256 "$tmp/fob.tar.gz"); fi
  [ "${sum%% *}" = "$(cut -d' ' -f1 "$tmp/fob.tar.gz.sha256")" ] || fail "the download is damaged; please try again"

  # The checksum catches damage. This also proves GitHub built the file from the
  # public code, for people who have the GitHub command line tool.
  if [ -z "${FOB_DOWNLOAD:-}" ] && gh attestation verify --help >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    gh attestation verify "$tmp/fob.tar.gz" --repo mylesndavid/fob >/dev/null 2>&1 ||
      fail "GitHub could not confirm it built this download, so nothing was installed"
    echo "Checked: GitHub built this from the public code."
  fi

  tar -xzf "$tmp/fob.tar.gz" -C "$tmp"
  "$tmp/fob/fob-$os-$arch" setup "$@"
}

main "$@"
