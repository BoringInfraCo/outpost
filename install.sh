#!/bin/sh
# POSIX shell bootstrap for macOS. Only the final complete group starts installation.
fail() { printf 'Outpost: %s\n' "$*" >&2; exit 1; }

check_directory() {
  [ ! -L "$1" ] || fail "Refusing to follow a symlink at $1"
  if [ -e "$1" ]; then
    [ -d "$1" ] && [ -x "$1" ] && [ "$(/usr/bin/stat -f '%u' "$1")" = "$uid" ] ||
      fail "Expected an accessible, user-owned directory at $1"
    mode=$(/usr/bin/stat -f '%Lp' "$1")
    case "$mode" in ''|*[!0-7]*) fail "Invalid permissions at $1" ;; esac
    [ "$((0$mode & 022))" -eq 0 ] || fail "Another user can write to $1"
  fi
}

verify_app() (
  app=$1
  cli=$app/Contents/MacOS/outpost
  plist=$app/Contents/Info.plist
  [ -d "$app" ] && [ ! -L "$app" ] && [ ! -L "$app/Contents" ] &&
    [ ! -L "$app/Contents/MacOS" ] && [ -f "$cli" ] && [ -x "$cli" ] &&
    [ ! -L "$cli" ] && [ -f "$plist" ] && [ ! -L "$plist" ] || exit 1
  [ "$(/usr/bin/plutil -extract CFBundleShortVersionString raw "$plist")" = "$version" ] &&
    [ "$(/usr/bin/plutil -extract CFBundleVersion raw "$plist")" = "$build" ] || exit 1
  /usr/bin/codesign --verify --deep --strict -R \
    '=anchor apple generic and certificate leaf[subject.OU] = "H276YF94AC" and identifier "co.boringinfra.outpost"' "$app" || exit 1
  /usr/sbin/spctl --assess --type execute "$app" || exit 1
  reported=$("$cli" --version --verbose) || exit 1
  [ "$reported" = "Outpost $version (build $build)" ]
)

install_private() {
  for parent in "$HOME/.local/share" "$store" "$release"; do check_directory "$parent"; done
  if [ -e "$release" ]; then
    verify_app "$private" || fail "Existing release failed verification. Leaving $release untouched."
    return
  fi

  /bin/mkdir -p "$store"
  stage=$(/usr/bin/mktemp -d "$store/.install.XXXXXXXX")
  trap '/bin/rm -rf "$stage"' 0
  trap 'exit 1' HUP INT TERM
  printf 'Downloading Outpost %s for macOS…\n' "$version"
  curl -q --proto '=https' --proto-redir '=https' --fail --silent --show-error --location \
    --retry 2 --connect-timeout 15 --max-time 300 --output "$stage/outpost.zip" "$url"
  digest=$(/usr/bin/shasum -a 256 < "$stage/outpost.zip")
  [ "${digest%% *}" = "$sha256" ] || fail 'ZIP checksum mismatch.'
  /usr/bin/ditto -x -k "$stage/outpost.zip" "$stage/extracted"
  verify_app "$stage/extracted/Outpost.app" || fail 'Downloaded application failed verification.'
  # Claim the destination exclusively before moving the app into it.
  /bin/mkdir "$release"
  /bin/mv "$stage/extracted/Outpost.app" "$private"
}

main() {
  set -eu
  umask 077
  version=0.1.3
  build=11
  url=https://github.com/BoringInfraCo/outpost/releases/download/v0.1.3/Outpost-0.1.3-macOS.zip
  sha256=004f76b613784d742ed7a1ceafa8a760dd465d10e2322c8bf5999ced27f454a9
  usage='Usage: sh install.sh [--uninstall]'
  [ "$#" -le 1 ] || { echo "$usage" >&2; exit 2; }
  case "${1-}" in
    ''|--uninstall) ;;
    --help|-h) echo "$usage"; return ;;
    *) echo "$usage" >&2; exit 2 ;;
  esac
  [ "$(/usr/bin/uname -s)" = Darwin ] || fail 'macOS is required.'
  uid=$(/usr/bin/id -u)
  [ "$uid" -gt 0 ] || fail 'Run as your own user without sudo.'
  case "${HOME-}" in
    /?*) ;;
    *) fail 'Expected an absolute, user-owned home directory.' ;;
  esac
  [ -d "$HOME" ] && [ ! -L "$HOME" ] && [ "$(/usr/bin/stat -f '%u' "$HOME")" = "$uid" ] ||
    fail 'Expected an absolute, user-owned home directory.'
  system=/Applications/Outpost.app
  store="$HOME/.local/share/outpost-cli"
  bin="$HOME/.local/bin"
  release="$store/$version-$build"
  link="$bin/outpost"
  private="$release/Outpost.app"
  suffix=/Contents/MacOS/outpost
  current=''
  check_directory "$HOME/.local"
  check_directory "$bin"
  if [ -L "$link" ]; then
    # The sentinel preserves trailing newlines during command substitution.
    current=$(/usr/bin/readlink -n "$link" && printf .)
    [ "$current" = "$system$suffix." ] || [ "$current" = "$private$suffix." ] ||
      fail "Leaving unrelated symlink at $link untouched."
  elif [ -e "$link" ]; then
    fail "Leaving existing file or directory at $link untouched."
  fi

  if [ "${1-}" = --uninstall ]; then
    if [ -n "$current" ]; then /bin/rm "$link"; fi
    echo 'CLI link absent. Application copies and data are preserved.'
    return
  fi

  os=$(/usr/bin/sw_vers -productVersion)
  case "${os%%.*}" in ''|*[!0-9]*) fail 'Invalid macOS version.' ;; esac
  [ "${os%%.*}" -ge 14 ] || fail 'macOS 14 or later is required.'
  if [ "$current" != "$private$suffix." ] && verify_app "$system"; then
    target="$system$suffix"
  else
    [ "$current" != "$system$suffix." ] ||
      fail 'The linked application is a different build or failed verification. Update the app or remove its CLI link first.'
    install_private
    target="$private$suffix"
  fi
  if [ -z "$current" ]; then
    /bin/mkdir -p "$bin"
    /bin/ln -sh "$target" "$link"
  fi
  "$link" --version
  echo 'CLI installed at ~/.local/bin/outpost. Monitoring controls remain in the desktop app.'
  if [ "$(command -v outpost || true)" != "$link" ]; then
    echo 'To use outpost in this shell, run the following command.'
    echo 'export PATH="$HOME/.local/bin:$PATH"'
  fi
}

{ main "$@"; }
