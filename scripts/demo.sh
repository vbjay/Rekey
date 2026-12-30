#!/usr/bin/env bash
# Shows what Rekey does, on three made-up servers with made-up credentials: demo-1 and demo-2 are a web farm, demo-3 is on its own. It starts everything,
# opens the desktop viewer, shows the links of the web viewer and the log viewer, builds a gatherer and scans all three at once. Then it makes new values
# and a remediation script for each server, runs those, and scans again. It asks before each of the last steps. At the end it shows the links once more, to look around.
# The findings go in this deployment, so it stops when there are findings of other computers already.
# Usage: scripts/demo.sh                 REKEY_DIR=<folder> before it for a deployment in a folder
#        scripts/demo.sh --no-approve    wait until you allow the demo's servers in a viewer
#        scripts/demo.sh --yes           don't ask, do the whole round
#        scripts/demo.sh --no-desktop    without the desktop viewer
#        scripts/demo.sh --analyzers     also build the analyzers in src/Analyzers/3rdParty, and use them: only those find what is in sync/nightly.acmelogin and in the cloud folder
#        scripts/demo.sh --azure, --aws  also start the containers that look into vaults there
#        scripts/demo.sh --full          everything: the same as --analyzers --azure --aws. It still asks before each step; add --yes for no questions
#        Other options go to 'rekey demo'.
set -euo pipefail
cd "$(dirname "$0")/.."
source="$PWD"
desktop=true; analyzers=false; azure=false; aws=false; up=(); args=()
for a in "$@"; do
  case "$a" in
    --no-desktop) desktop=false ;;
    --analyzers) analyzers=true ;;
    --azure) azure=true ;;
    --aws) aws=true ;;
    --full) analyzers=true; azure=true; aws=true ;;
    *) args+=("$a") ;;
  esac
done
if $analyzers; then up+=(--analyzers); args+=(--analyzers); fi
if $azure; then up+=(--azure); fi
if $aws; then up+=(--aws); fi

export REKEY_HOST_USER="${REKEY_HOST_USER:-$(id -un)}"
export REKEY_HOST_NAME="${REKEY_HOST_NAME:-$(hostname -f 2>/dev/null || hostname)}"
bash scripts/docker-up.sh --no-links ${up[@]+"${up[@]}"}
. scripts/volume.sh
use_my_ids
echo "Building the demo..."
docker build -q --target demo -t rekey/demo:latest . >/dev/null
bash scripts/sbom.sh rekey/demo:latest || true
if [ -n "${REKEY_DIR:-}" ]; then cd "$REKEY_DIR"; fi

if $desktop; then
  if [ -n "$(docker compose ps -q --status running desktop)" ]; then echo "The desktop viewer is open already."
  else
    echo "Building and opening the desktop viewer..."
    bash "$source/scripts/desktop-wsl.sh" < /dev/null || echo "The desktop viewer didn't open; the reason is above. The web viewer shows the same." >&2
  fi
fi
echo
docker compose exec -T intake get-viewer < /dev/null || true
echo
tty=(); [ -t 0 ] || tty=(-T)
# Nothing of the demo stays in Docker but its findings. The next one builds the image again from Docker's build cache.
trap 'docker compose rm -fsv demo-1 demo-2 demo-3 >/dev/null 2>&1 || true; docker image rm rekey/demo:latest >/dev/null 2>&1 || true' EXIT
export DEMO_SERVERS=1
docker compose run --rm ${tty[@]+"${tty[@]}"} demo ${args[@]+"${args[@]}"}
echo
echo "The demo's servers and its image are deleted. Its findings stay in the viewers, and the next demo adds to them. To delete ALL data of this deployment (findings, keys and"
echo "logs, with everything that still runs), so that the next start has an empty database:"
if [ -n "${REKEY_DIR:-}" ]; then echo "  REKEY_DIR=$REKEY_DIR $source/scripts/docker-reset.sh"; else echo "  cd $source && docker compose down -v"; fi
echo
echo "Look around in what it found:"
docker compose exec -T intake get-viewer < /dev/null || echo "The links can't be shown; the reason is above." >&2 # asked again: the link to the web viewer from the start may be used up
