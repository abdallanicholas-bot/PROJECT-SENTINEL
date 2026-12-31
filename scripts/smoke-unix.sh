#!/usr/bin/env bash
# Installs the finished download on a throwaway computer, starts it, reads its window from a screenshot and looks at what it recorded.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -n "${CI:-}" ] || { echo "This installs a program, so it runs only on test computers."; exit 1; }
work="$(mktemp -d)"
trap 'echo "::error title=Smoke test::Line $LINENO failed: $BASH_COMMAND"' ERR
note() { sed -e 's/%/%25/g' | awk -v ORS='%0A' 1; }

check() { # name, program
  local data="$work/$1" shot="$work/$1.png" text="" pid
  mkdir -p "$data"
  SENTINEL_DATA_DIR="$data" "$2" >"$work/$1.log" 2>&1 &
  pid=$!
  for _ in $(seq 1 30); do
    sleep 3
    kill -0 "$pid" 2>/dev/null || break
    if [ "$(uname)" = Darwin ]; then screencapture -x "$shot" || true; else import -window root "$shot" || true; fi
    # The dark theme is hard to read for the text recognition, so it gets a large black-on-white picture.
    "$(command -v magick || echo convert)" "$shot" -colorspace Gray -resize 250% -negate -normalize "$shot.big.png" || true
    text="$(tesseract "$shot.big.png" - --psm 11 2>/dev/null || true)"
    if grep -q "Action Center" <<<"$text" && grep -q "Processes" <<<"$text" && [ "$(sqlite3 "$data/sentinel.db" 'SELECT count(*) FROM system_samples' 2>/dev/null || echo 0)" -gt 3 ]; then
      local tables
      tables="$(for t in system_samples process_samples apps events findings; do echo "$t: $(sqlite3 "$data/sentinel.db" "SELECT count(*) FROM $t" 2>/dev/null || echo '-')"; done)"
      kill -TERM "$pid" || true
      wait "$pid" 2>/dev/null || true
      if [ -e "$data/sentinel.log" ]; then echo "::error title=$1::A failure was logged: $(note <"$data/sentinel.log")"; exit 1; fi
      echo "::notice title=$1 works::$(printf '%s\n---\n%s' "$tables" "$(grep -v '^\s*$' <<<"$text" | head -60)" | note)"
      return
    fi
  done
  echo "::error title=$1 did not show its window::$(printf '%s\n--- output\n%s\n--- log\n%s' "$text" "$(tail -30 "$work/$1.log")" "$(cat "$data/sentinel.log" 2>/dev/null)" | note)"
  exit 1
}

if [ "$(uname)" = Darwin ]; then
  mkdir "$work/dmg"
  hdiutil attach -nobrowse -quiet -mountpoint "$work/dmg" Project-Sentinel-Mac.dmg
  cp -R "$work/dmg/Project Sentinel.app" /Applications/
  hdiutil detach -quiet "$work/dmg"
  codesign --verify --deep --strict "/Applications/Project Sentinel.app"
  lipo -archs "/Applications/Project Sentinel.app/Contents/MacOS/project-sentinel"
  check Mac "/Applications/Project Sentinel.app/Contents/MacOS/project-sentinel"
else
  export DISPLAY=:97 APPIMAGE_EXTRACT_AND_RUN=1
  Xvfb :97 -screen 0 1400x900x24 >/dev/null 2>&1 &
  sleep 2
  eval "$(dbus-launch --sh-syntax)"
  sudo apt-get install -qy ./Project-Sentinel-Linux.deb sqlite3
  dpkg -s project-sentinel | grep -E '^(Version|Depends)'
  check Installed-package /usr/bin/project-sentinel
  chmod +x Project-Sentinel-Linux.AppImage
  check AppImage ./Project-Sentinel-Linux.AppImage
fi
