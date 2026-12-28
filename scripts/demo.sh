#!/usr/bin/env bash
# Shows what Rekey does, on three made-up servers with made-up credentials: demo-1 and demo-2 are a web farm, demo-3 is on its own. It starts everything,
# opens the desktop viewer, shows the links of the web viewer and the log viewer, builds a gatherer and scans all three at once. Then it makes new values
# and a remediation script for each server, runs those, and scans again. It asks before each of the last steps.
# The findings go in this deployment, so it stops when there are findings of other computers already.
# Usage: scripts/demo.sh                 REKEY_DIR=<folder> before it for a deployment in a folder
#        scripts/demo.sh --no-approve    wait until you allow the demo's servers in a viewer
#        scripts/demo.sh --yes           don't ask, do the whole round
#        scripts/demo.sh --no-desktop    without the desktop viewer
#        Other options go to 'rekey demo'.
set -euo pipefail
cd "$(dirname "$0")/.."
source="$PWD"
desktop=true; args=()
for a in "$@"; do case "$a" in --no-desktop) desktop=false ;; *) args+=("$a") ;; esac; done

export REKEY_HOST_USER="${REKEY_HOST_USER:-$(id -un)}"
export REKEY_HOST_NAME="${REKEY_HOST_NAME:-$(hostname -f 2>/dev/null || hostname)}"
bash scripts/docker-up.sh --no-links
. scripts/volume.sh
use_my_ids
echo "Building the demo..."
docker compose build -q demo
if [ -n "${REKEY_DIR:-}" ]; then cd "$REKEY_DIR"; fi

if $desktop; then
  if [ -n "$(docker compose --profile desktop ps -q --status running desktop)" ]; then echo "The desktop viewer is open already."
  else
    echo "Building and opening the desktop viewer..."
    bash "$source/scripts/desktop-wsl.sh" < /dev/null || echo "The desktop viewer didn't open; the reason is above. The web viewer shows the same." >&2
  fi
fi
echo
docker compose exec -T intake get-viewer < /dev/null || true
echo
tty=(); [ -t 0 ] || tty=(-T)
# Stopped containers would keep 'docker compose down -v' from deleting the volume.
trap 'docker compose --profile demo rm -fsv demo-1 demo-2 demo-3 >/dev/null 2>&1 || true' EXIT
docker compose run --rm ${tty[@]+"${tty[@]}"} demo ${args[@]+"${args[@]}"}
