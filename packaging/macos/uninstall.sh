#!/usr/bin/env bash
# Uninstall Outpost: unregister the SMAppService LaunchAgent, stop the
# daemon, and (only with --clear-data) remove local data. The app
# bundle itself is removed by dragging it to Trash; this script never
# deletes the bundle or anything outside the Outpost data directory.
#
# Usage:
#   packaging/macos/uninstall.sh [--clear-data] [--dry-run]
#
# --clear-data deletes ~/Library/Application Support/Outpost
# (database, socket, logs). SQLite deletion is logical cleanup, not
# secure erase (APFS snapshots/backups may retain copies), per
# SECURITY_AND_PRIVACY.md. Without --clear-data your findings history
# is preserved for a reinstall.
set -euo pipefail

LABEL="co.boringinfra.outpost.daemon"
DATA_DIR="${HOME}/Library/Application Support/Outpost"
CLEAR_DATA=0
DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --clear-data) CLEAR_DATA=1 ;;
    --dry-run) DRY_RUN=1 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

run() {
  if [ "$DRY_RUN" = 1 ]; then
    echo "dry-run: $*"
  else
    echo "+ $*"
    "$@" || true
  fi
}

UID_NUM="$(id -u)"
echo "==> unregistering LaunchAgent $LABEL (gui/$UID_NUM)"
run launchctl bootout "gui/${UID_NUM}/${LABEL}"
run launchctl remove "$LABEL"

if [ "$CLEAR_DATA" = 1 ]; then
  echo "==> --clear-data: removing $DATA_DIR"
  run rm -rf "$DATA_DIR"
else
  echo "==> keeping local data at $DATA_DIR (pass --clear-data to remove it)"
fi

cat <<'EOF'
Done. Remaining manual steps:
1. Quit Outpost (menu-bar icon -> Quit, or Cmd-Q in the window).
2. Drag Outpost.app to Trash and empty Trash.
3. If the LaunchAgent still appears under System Settings >
   General > Login Items, toggle it off there.
EOF
