#!/bin/sh
# Build a development Outpost.app around the Swift menu bar app.
#
# Bundle layout (Revision 2.0): SwiftUI/AppKit UI + Rust daemon/CLI binaries
# in Contents/MacOS, LaunchAgent plist in Contents/Library/LaunchAgents for
# SMAppService registration. The superseded Rune desktop is NOT bundled.
#
# Env:
#   OUTPOST_APP_DIR   output bundle path (default: <repo>/dist/dev/Outpost.app)
#   SIGN_IDENTITY     Developer ID identity for signing (default: ad-hoc "-")
#   SHORT_VERSION     CFBundleShortVersionString (default root Cargo package version)
#   BUNDLE_VERSION    CFBundleVersion (default BUILD_NUMBER)
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../../.." && pwd)
cd "$REPO_ROOT"

SHORT_VERSION=${SHORT_VERSION:-$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml","rb"))["package"]["version"])')}
BUNDLE_VERSION=${BUNDLE_VERSION:-$(cat BUILD_NUMBER)}
APP_DIR=${OUTPOST_APP_DIR:-"$REPO_ROOT/dist/dev/Outpost.app"}
SIGN_IDENTITY=${SIGN_IDENTITY:--}

echo "== Swift menu bar app (release) =="
swift build -c release --package-path apps/menubar

echo "== Rust daemon/CLI (release) =="
cargo build --release --locked -p outpost-daemon -p outpost-cli

echo "== Assembling $APP_DIR =="
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Library/LaunchAgents" "$APP_DIR/Contents/Resources"

# The Swift binary is named OutpostMenubar inside the bundle: APFS is
# case-insensitive by default, so "Outpost" would collide with the CLI's
# "outpost" filename and one would overwrite the other.
cp apps/menubar/.build/release/Outpost "$APP_DIR/Contents/MacOS/OutpostMenubar"
cp target/release/outpost-daemon "$APP_DIR/Contents/MacOS/outpost-daemon"
cp target/release/outpost "$APP_DIR/Contents/MacOS/outpost"

# Optional bundled osqueryi: reuse the R4 pinned copy when present locally.
if [ -f "$REPO_ROOT/dist/osquery/osqueryi" ]; then
  cp "$REPO_ROOT/dist/osquery/osqueryi" "$APP_DIR/Contents/MacOS/osqueryi"
  echo "bundled pinned osqueryi from dist/osquery/osqueryi"
else
  echo "note: no dist/osquery/osqueryi found; sys.* osquery collectors will report unsupported (partial coverage, by design)"
fi

sed -e "s/__SHORT_VERSION__/$SHORT_VERSION/g" -e "s/__BUNDLE_VERSION__/$BUNDLE_VERSION/g" \
  apps/menubar/Outpost-Info.plist > "$APP_DIR/Contents/Info.plist"
"$REPO_ROOT/scripts/bundle-menubar-assets.sh" "$APP_DIR"

# SMAppService reads the plist from the bundle; ProgramArguments must be an
# absolute path (same convention as scripts/package-macos.sh).
sed "s#__INSTALL_PATH__#$APP_DIR#g" \
  packaging/macos/co.boringinfra.outpost.daemon.plist \
  > "$APP_DIR/Contents/Library/LaunchAgents/co.boringinfra.outpost.daemon.plist"

echo "== Signing (identity: $SIGN_IDENTITY) =="
for bin in OutpostMenubar outpost-daemon outpost osqueryi; do
  if [ -f "$APP_DIR/Contents/MacOS/$bin" ]; then
    if [ "$SIGN_IDENTITY" = "-" ]; then
      codesign --force --sign - "$APP_DIR/Contents/MacOS/$bin"
    else
      codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$APP_DIR/Contents/MacOS/$bin"
    fi
  fi
done
if [ "$SIGN_IDENTITY" = "-" ]; then
  codesign --force --sign - "$APP_DIR"
else
  codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$APP_DIR"
fi

echo "built: $APP_DIR"
codesign -dv "$APP_DIR" 2>&1 | head -5 || true
