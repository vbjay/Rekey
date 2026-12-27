#!/usr/bin/env bash
# Rebuilds the image if the source changed, gets the newest Seq, starts everything in the background and shows the links of the web viewer and the log viewer.
# The first time it also sets up ~/credrem with defaults (CREDREM_DIR=<folder> for another one). Extra options go to 'docker compose up'.
# Usage: scripts/docker-up.sh            start and show the links
#        scripts/docker-up.sh --open     then open them all: web viewer and log viewer in the browser, and the desktop viewer
set -euo pipefail
cd "$(dirname "$0")/.."
source="$PWD"
open=false; args=()
for a in "$@"; do if [ "$a" = --open ]; then open=true; else args+=("$a"); fi; done

browse() { # name, address
  if grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null; then # WSL: the browser is in Windows
    local win; win="$(command -v rundll32.exe || echo /mnt/c/Windows/System32/rundll32.exe)"
    if (cd / && "$win" url.dll,FileProtocolHandler "$2") >/dev/null 2>&1; then echo "Opened the $1."; return; fi
  elif command -v xdg-open >/dev/null && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
    xdg-open "$2" >/dev/null 2>&1 & echo "Opened the $1."; return
  fi
  echo "Couldn't open a browser for the $1. Its link is above." >&2
}
export CREDREM_DIR="${CREDREM_DIR:-$HOME/credrem}"
case "$CREDREM_DIR" in /*) ;; *) echo "error: CREDREM_DIR must be a full path" >&2; exit 1 ;; esac

# Recorded with the deployment, new gatherers and received bundles. Inside a container only made-up names are known.
export CREDREM_HOST_USER="${CREDREM_HOST_USER:-$(id -un)}"
export CREDREM_HOST_NAME="${CREDREM_HOST_NAME:-$(hostname -f 2>/dev/null || hostname)}"

docker compose build intake
# An existing deployment has its own ports and database settings in .env, which Compose reads from the folder it runs in.
if [ -f "$CREDREM_DIR/docker-compose.yml" ] && [ -f "$CREDREM_DIR/.env" ]; then
  cd "$CREDREM_DIR"
  docker compose run --rm setup # brings an older deployment up to date first, so 'up' below reads its new files
elif [ ! -e "$CREDREM_DIR/config/deployment.json" ] && [ ! -e "$CREDREM_DIR/secrets" ]; then
  # A new setup gets a new password, which a database from an earlier one doesn't take. Its findings can't be decrypted without the earlier keys anyway.
  pgdata="${COMPOSE_PROJECT_NAME:-credrem}_pgdata"
  if docker volume inspect "$pgdata" >/dev/null 2>&1 && [ -n "$(docker run --rm --user 0 --network none -v "$pgdata:/v:ro" --entrypoint ls credrem/intake:latest -A /v)" ]; then
    echo "error: there is no deployment in $CREDREM_DIR, but Docker still has the database of an earlier one (volume $pgdata). Put that folder back, or delete the rest too with scripts/docker-reset.sh." >&2
    exit 1
  fi
fi
# The newest Seq. Nothing is lost without it, so being offline doesn't stop the start.
if ! grep -qs '^SEQ_REPLICAS=0' .env; then docker compose pull seq || echo "Couldn't get the newest Seq; using the one that is here." >&2; fi
docker compose up -d ${args[@]+"${args[@]}"}
echo
if ! $open; then exec docker compose exec -T intake get-viewer; fi

# One viewer that is off or can't open doesn't keep the others from opening.
rc=0
links="$(docker compose exec -T intake get-viewer)" || rc=$?
links="${links//$'\r'/}"
printf '%s\n\n' "$links"
address() { printf '%s\n' "$links" | sed -n "/^$1/{n;s/^ *//p;}"; }
web="$(address 'Web viewer')"; logs="$(address 'Log viewer')"
if [ -n "$web" ]; then browse "web viewer" "$web"; fi
if [ -n "$logs" ]; then browse "log viewer" "$logs"; fi
echo "Building and opening the desktop viewer..."
bash "$source/scripts/desktop-wsl.sh" || { echo "The desktop viewer didn't open; the reason is above." >&2; rc=1; }
exit "$rc"
