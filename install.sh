#!/bin/bash
# Outpost CLI bootstrap for macOS. Keep all mutations inside main so an
# interrupted download of this script cannot run a partial installation.

fail() { printf 'Outpost: %s\n' "$*" >&2; exit 1; }

check_directory() {
  local path="$1" mode
  [[ ! -L "$path" ]] || fail "Refusing to follow a symlink at $path"
  if [[ -e "$path" ]]; then
    [[ -d "$path" && -O "$path" && -x "$path" ]] ||
      fail "Expected an accessible, user-owned directory at $path"
    mode=$(/usr/bin/stat -f '%Lp' "$path")
    (( (8#$mode & 0022) == 0 )) || fail "Another user can write to $path"
  fi
}

verify_app() {
  local app="$1" cli="$1/Contents/MacOS/outpost" plist="$1/Contents/Info.plist"
  [[ -d "$app" && ! -L "$app" && ! -L "$app/Contents" && ! -L "$app/Contents/MacOS" &&
     -f "$cli" && -x "$cli" && ! -L "$cli" && -f "$plist" && ! -L "$plist" ]] || return 1
  [[ "$(/usr/bin/plutil -extract CFBundleShortVersionString raw "$plist")" == "$version" &&
     "$(/usr/bin/plutil -extract CFBundleVersion raw "$plist")" == "$build" ]] || return 1
  /usr/bin/codesign --verify --deep --strict -R \
    '=anchor apple generic and certificate leaf[subject.OU] = "H276YF94AC" and identifier "co.boringinfra.outpost"' "$app" || return 1
  /usr/sbin/spctl --assess --type execute "$app" || return 1
  [[ "$("$cli" --version --verbose)" == "Outpost $version (build $build)" ]]
}

install_private() {
  local parent digest
  for parent in "$HOME/.local/share" "$store" "$release"; do check_directory "$parent"; done
  if [[ -e "$release" ]]; then
    verify_app "$private" || fail "Existing release failed verification. Leaving $release untouched."
    return
  fi

  /bin/mkdir -p "$store"
  stage=$(/usr/bin/mktemp -d "$store/.install.XXXXXXXX")
  trap '/bin/rm -rf "$stage"' EXIT
  trap 'exit 1' HUP INT TERM
  printf 'Downloading Outpost %s for macOS…\n' "$version"
  curl -q --proto '=https' --proto-redir '=https' --fail --silent --show-error --location \
    --retry 2 --connect-timeout 15 --max-time 300 --output "$stage/outpost.zip" "$url"
  digest=$(/usr/bin/shasum -a 256 < "$stage/outpost.zip")
  [[ "${digest%% *}" == "$sha256" ]] || fail 'ZIP checksum mismatch.'
  /usr/bin/ditto -x -k "$stage/outpost.zip" "$stage/extracted"
  verify_app "$stage/extracted/Outpost.app" || fail 'Downloaded application failed verification.'
  # Claim the destination exclusively. A concurrent installer must never
  # cause mv to merge an app into an existing directory.
  /bin/mkdir "$release"
  /bin/mv "$stage/extracted/Outpost.app" "$private"
}

main() {
  set -euo pipefail
  umask 077
  local version=0.1.3 build=11
  local url=https://github.com/BoringInfraCo/outpost/releases/download/v0.1.3/Outpost-0.1.3-macOS.zip
  local sha256=004f76b613784d742ed7a1ceafa8a760dd465d10e2322c8bf5999ced27f454a9
  local usage='Usage: bash install.sh [--uninstall]'
  (( $# <= 1 )) || { echo "$usage" >&2; exit 2; }
  case "${1-}" in
    ''|--uninstall) ;;
    --help|-h) echo "$usage"; return ;;
    *) echo "$usage" >&2; exit 2 ;;
  esac
  [[ "$(/usr/bin/uname -s)" == Darwin ]] || fail 'macOS is required.'
  [[ $EUID != 0 ]] || fail 'Run as your own user without sudo.'
  [[ "${HOME-}" == /* && -d "$HOME" && -O "$HOME" && ! -L "$HOME" && "$HOME" != / ]] ||
    fail 'Expected an absolute, user-owned home directory.'
  local system=/Applications/Outpost.app
  local store="$HOME/.local/share/outpost-cli" bin="$HOME/.local/bin"
  local release="$store/$version-$build" link="$bin/outpost"
  local private="$release/Outpost.app" suffix=/Contents/MacOS/outpost
  local current='' target os
  check_directory "$HOME/.local"
  check_directory "$bin"
  if [[ -L "$link" ]]; then
    current=$(/usr/bin/readlink -n "$link" && printf .)
    [[ "$current" == "$system$suffix." || "$current" == "$private$suffix." ]] ||
      fail "Leaving unrelated symlink at $link untouched."
  elif [[ -e "$link" ]]; then
    fail "Leaving existing file or directory at $link untouched."
  fi

  if [[ "${1-}" == --uninstall ]]; then
    if [[ -n "$current" ]]; then /bin/rm "$link"; fi
    echo 'CLI link absent. Application copies and data are preserved.'
    return
  fi

  os=$(/usr/bin/sw_vers -productVersion)
  [[ "${os%%.*}" =~ ^[0-9]+$ && "${os%%.*}" -ge 14 ]] || fail 'macOS 14 or later is required.'
  if [[ "$current" != "$private$suffix." ]] && verify_app "$system"; then
    target="$system$suffix"
  else
    [[ "$current" != "$system$suffix." ]] ||
      fail 'The linked application is a different build or failed verification. Update the app or remove its CLI link first.'
    install_private
    target="$private$suffix"
  fi
  if [[ -z "$current" ]]; then
    /bin/mkdir -p "$bin"
    /bin/ln -sh "$target" "$link"
  fi
  "$link" --version
  echo 'CLI installed at ~/.local/bin/outpost. Monitoring controls remain in the desktop app.'
  if [[ "$(type -P outpost || true)" != "$link" ]]; then
    echo 'To use outpost in this shell, run the following command.'
    echo 'export PATH="$HOME/.local/bin:$PATH"'
  fi
}

main "$@"
