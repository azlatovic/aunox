#!/usr/bin/env bash
# Installs or updates Aurum NOX on a Debian or Ubuntu machine, straight from GitHub:
#   sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/azlatovic/aunox/main/install.sh)"
# It asks whether to install a new Graylog as well. To answer beforehand:
#   curl -fsSL https://raw.githubusercontent.com/azlatovic/aunox/main/install.sh | sudo bash -s -- --with-graylog      (or --without-graylog)
# Options are those of deploy/install.sh. AUNOX_REF=<branch or tag> picks another version than main.
set -euo pipefail

main() {      # everything in a function: a download cut short runs nothing
  local repo=azlatovic/aunox ref=${AUNOX_REF:-main} here tmp
  [ "$(id -u)" = 0 ] || { echo "  ERROR: run it with sudo" >&2; exit 1; }
  here=$(cd "$(dirname "${BASH_SOURCE[0]:-.}")" 2>/dev/null && pwd || true)
  if [ -f "${BASH_SOURCE[0]:-}" ] && [ -f "$here/deploy/install.sh" ]; then
    exec bash "$here/deploy/install.sh" "$@"
  fi
  command -v curl >/dev/null || { echo "  ERROR: curl is missing: apt-get install curl" >&2; exit 1; }
  tmp=$(mktemp -d)
  trap "rm -rf '$tmp'" EXIT
  echo "== Download $repo ($ref)"
  curl -fsSL "https://codeload.github.com/$repo/tar.gz/$ref" | tar xz --strip-components=1 -C "$tmp" \
    || { echo "  ERROR: download failed" >&2; exit 1; }
  bash "$tmp/deploy/install.sh" "$@" </dev/null
}

main "$@"
