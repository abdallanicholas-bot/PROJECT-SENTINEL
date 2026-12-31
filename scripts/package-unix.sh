#!/usr/bin/env bash
# Builds the downloads for this system and puts them into the project folder.
set -euo pipefail
cd "$(dirname "$0")/.."
log="$(mktemp)"
build() {
  npm run tauri -- build "$@" 2>&1 | tee "$log" || {
    echo "::error title=Build failed::$(grep -vE '^\s+Compiling' "$log" | tail -40 | sed 's/%/%25/g' | awk -v ORS='%0A' 1)"
    exit 1
  }
}
if [ "$(uname)" = Darwin ]; then
  rustup target add aarch64-apple-darwin x86_64-apple-darwin
  # One program for Macs with Apple and with Intel processors.
  build --target universal-apple-darwin
  cp target/universal-apple-darwin/release/bundle/dmg/*.dmg Project-Sentinel-Mac.dmg
else
  build
  cp target/release/bundle/deb/*.deb Project-Sentinel-Linux.deb
  cp target/release/bundle/appimage/*.AppImage Project-Sentinel-Linux.AppImage
fi
ls -l Project-Sentinel-*
