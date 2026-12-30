#!/bin/bash
# Install only a per-user link. The binary stays inside the signed app.
set -eu
umask 077
target=/Applications/Outpost.app/Contents/MacOS/outpost

fail() { echo "$1" >&2; exit 1; }
usage() { echo "Usage: install-cli.sh [--uninstall]"; }
if (( $# > 1 )); then usage >&2; exit 2; fi
case "${1-}" in
  "") action=install ;;
  --uninstall) action=remove ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac

[[ $EUID != 0 ]] || fail 'Run as your own user without sudo.'
[[ ${HOME-} == /* && -d "$HOME" && -O "$HOME" && "$HOME" != / ]] ||
  fail 'An absolute, user-owned home directory is required.'
bin="$HOME/.local/bin"
link="$bin/outpost"
for parent in "$HOME/.local" "$bin"; do
  [[ ! -L "$parent" ]] || fail 'Refusing to follow a symlink in ~/.local/bin.'
  if [[ -e "$parent" ]]; then
    [[ -d "$parent" && -O "$parent" && -x "$parent" ]] ||
      fail 'Expected accessible, user-owned directories at ~/.local and ~/.local/bin.'
  fi
done

if [[ -L "$link" ]]; then
  # Preserve trailing newlines in the link target for an exact comparison.
  actual=$(/usr/bin/readlink -n "$link" && printf .)
  [[ "$actual" == "$target." ]] || fail 'Leaving an unrelated ~/.local/bin/outpost link unchanged.'
elif [[ -e "$link" ]]; then
  fail 'Leaving the existing ~/.local/bin/outpost unchanged.'
fi

if [[ "$action" == remove ]]; then
  if [[ -L "$link" ]]; then
    /bin/rm "$link"
    echo 'Removed the Outpost CLI link.'
  else
    echo 'No Outpost CLI link to remove.'
  fi
  exit 0
fi

[[ -f "$target" && -x "$target" && ! -L "$target" ]] ||
  fail 'Install Outpost.app in /Applications before installing the CLI.'
if [[ ! -L "$link" ]]; then
  /bin/mkdir -p "$bin"
  /bin/ln -sh "$target" "$link"
fi
echo 'Outpost CLI is available at ~/.local/bin/outpost.'
if [[ "$(type -P outpost || true)" != "$link" ]]; then
  echo 'To use it in this shell, run the following command. Add it to your shell profile to keep the change.'
  echo 'export PATH="$HOME/.local/bin:$PATH"'
fi
