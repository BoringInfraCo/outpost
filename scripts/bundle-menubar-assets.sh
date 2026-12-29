#!/usr/bin/env bash
# Copy Outpost tower-identity resources into an assembled .app.
# Generates ICNS from the supplied pink iconset under an isolated staging dir.
set -euo pipefail

APP="${1:?usage: bundle-menubar-assets.sh /path/to/Outpost.app}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KIT_RES="$ROOT/apps/menubar/Sources/OutpostKit/Resources"
ICONSET_SRC="$KIT_RES/Assets.xcassets/OutpostAppIcon.appiconset"
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/outpost-iconset.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$APP/Contents/Resources"
ICONSET="$STAGE/Outpost.iconset"
mkdir -p "$ICONSET"
for name in \
  icon_16x16.png icon_16x16@2x.png \
  icon_32x32.png icon_32x32@2x.png \
  icon_128x128.png icon_128x128@2x.png \
  icon_256x256.png icon_256x256@2x.png \
  icon_512x512.png icon_512x512@2x.png
do
  cp "$ICONSET_SRC/$name" "$ICONSET/$name"
done
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/Outpost.icns"

# Keep the catalog and SwiftPM resource bundle available for runtime lookup.
cp -R "$KIT_RES/Assets.xcassets" "$APP/Contents/Resources/Assets.xcassets"
cp -R "$KIT_RES/Iconsets" "$APP/Contents/Resources/Iconsets"

# Prefer a compiled catalog when actool is available; keep PNG fallback either way.
if xcrun --find actool >/dev/null 2>&1; then
  ACTOOL_OUT="$STAGE/actool"
  mkdir -p "$ACTOOL_OUT"
  xcrun actool "$KIT_RES/Assets.xcassets" \
    --compile "$ACTOOL_OUT" \
    --platform macosx \
    --minimum-deployment-target 14.0 \
    --app-icon OutpostAppIcon \
    --output-partial-info-plist "$STAGE/assetcatalog_generated_info.plist" \
    >/dev/null || true
  if [ -f "$ACTOOL_OUT/Assets.car" ]; then
    cp "$ACTOOL_OUT/Assets.car" "$APP/Contents/Resources/Assets.car"
  fi
  if [ -f "$ACTOOL_OUT/OutpostAppIcon.icns" ]; then
    cp "$ACTOOL_OUT/OutpostAppIcon.icns" "$APP/Contents/Resources/Outpost.icns"
  fi
fi

# Copy the SwiftPM resource bundle if the release build produced one.
for candidate in \
  "$ROOT/apps/menubar/.build/release/Outpost_OutpostKit.bundle" \
  "$ROOT/apps/menubar/.build/arm64-apple-macosx/release/Outpost_OutpostKit.bundle" \
  "$ROOT/apps/menubar/.build/apple/Products/Release/Outpost_OutpostKit.bundle"
do
  if [ -d "$candidate" ]; then
    rm -rf "$APP/Contents/Resources/Outpost_OutpostKit.bundle"
    cp -R "$candidate" "$APP/Contents/Resources/Outpost_OutpostKit.bundle"
    break
  fi
done

python3 - "$APP/Contents/Resources/Outpost.icns" <<'PY'
import pathlib, subprocess, sys
icns = pathlib.Path(sys.argv[1])
if not icns.is_file() or icns.stat().st_size < 100:
    raise SystemExit(f"invalid icns: {icns}")
print(f"icns bytes: {icns.stat().st_size}")
PY
