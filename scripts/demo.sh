#!/usr/bin/env bash
# Shows what Rekey does, on three made-up servers with made-up credentials: demo-1 and demo-2 are a web farm, demo-3 is on its own. It starts everything,
# opens the desktop viewer, shows the links of the web viewer and the log viewer, builds a gatherer and scans all three at once. Then it makes new values
# and a remediation script for each server, runs those, and scans again. It asks before each of the last steps. At the end it shows the links once more, to look around.
# While the three servers run, it adds a diagram of all containers to demo-diagram.md.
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
given="$*"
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
diagram="$source/demo-diagram.md"; drawn="$(mktemp)"; drawing=
# Nothing of the demo stays in Docker but its findings. The next one builds the image again from Docker's build cache.
trap '[ -z "$drawing" ] || kill "$drawing" 2>/dev/null || true; rm -f "$drawn" "$drawn.new"; docker compose rm -fsv demo-1 demo-2 demo-3 >/dev/null 2>&1 || true; docker image rm rekey/demo:latest >/dev/null 2>&1 || true' EXIT
export DEMO_SERVERS=1

# The servers are gone as soon as the demo ends, so this draws them beside it, once all run. The demo doesn't wait for it, and goes on without a diagram when it fails.
draw() {
  local project tries=0
  project="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$(docker compose ps -q intake)")"
  until [ "$(docker ps -q --filter "label=com.docker.compose.project=$project" | xargs -r docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' | grep -cE '^demo(-[123])?$')" -ge 4 ]; do
    tries=$((tries + 1)); [ "$tries" -lt 150 ] || return 1
    sleep 2
  done
  python3 "$source/scripts/docker-mermaid.py" --project "$project" > "$drawn.new" && {
    echo "## Rekey demo, $(date '+%Y-%m-%d %H:%M')"
    echo
    echo "What ran in Docker during \`scripts/demo.sh${given:+ $given}\`: Rekey itself, and three made-up servers with made-up credentials."
    echo
    echo "* \`demo-1\` and \`demo-2\` are a web farm with the same sites. \`demo-3\` is on its own."
    echo "* \`demo\` leads: it writes the sample files, builds the gatherer, and has the servers scan and later change their credentials."
    echo "* The servers send what they find to the intake, in encrypted bundles. The viewers get it from the API."
    echo "* The servers and \`demo\` were deleted when the demo ended. The rest still ran."
    echo
    echo "How to read the diagram: \"Draw what runs now\" in docs/docker.md. It has names and private addresses of this computer, so look at it before you share it."
    echo
    cat "$drawn.new"
    echo
  } >> "$diagram" && echo yes > "$drawn"
  rm -f "$drawn.new"
}
if command -v python3 >/dev/null; then
  echo "While the demo's servers run, this also draws a diagram of all containers, with their networks, ports, volumes and images, and adds it to $diagram."
  echo
  draw < /dev/null >/dev/null 2>&1 & drawing=$!
else echo "No diagram of the containers: that needs python3." >&2
fi
docker compose run --rm ${tty[@]+"${tty[@]}"} demo ${args[@]+"${args[@]}"}
echo
if [ -s "$drawn" ]; then echo "A diagram of all containers, with the demo's servers, was added to $diagram."; echo; fi
echo "The demo's servers and its image are deleted. Its findings stay in the viewers, and the next demo adds to them. To delete ALL data of this deployment (findings, keys and"
echo "logs, with everything that still runs), so that the next start has an empty database:"
if [ -n "${REKEY_DIR:-}" ]; then echo "  REKEY_DIR=$REKEY_DIR $source/scripts/docker-reset.sh"; else echo "  cd $source && docker compose down -v"; fi
echo
echo "Look around in what it found:"
docker compose exec -T intake get-viewer < /dev/null || echo "The links can't be shown; the reason is above." >&2 # asked again: the link to the web viewer from the start may be used up
