#!/usr/bin/env bash
# Rebuild the teeVM guests from their committed lockfiles and fail if the rebuild changes the tree.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

"$root/charms-spell-checker/build-guests.sh"

dirty=$(git status --porcelain --untracked-files=all)
if [[ -n "$dirty" ]]; then
  printf '%s\n' "$dirty" >&2
  echo "guest rebuild changed the tree" >&2
  exit 1
fi
