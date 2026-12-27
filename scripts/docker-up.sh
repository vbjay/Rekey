#!/usr/bin/env bash
# Rebuilds the image if the source changed, starts everything in the background, and shows the links of the web viewer and the log viewer.
# The first time it also sets everything up with defaults and new keys, in the Docker volume credrem_config. CREDREM_DIR=<folder> before it uses a folder instead.
# Extra options go to 'docker compose up'. Compose looks for a newer Seq and PostgreSQL once a day.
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
. scripts/volume.sh
folder="${CREDREM_DIR:-}"
case "$folder" in "" | /*) ;; *) echo "error: CREDREM_DIR must be a full path" >&2; exit 1 ;; esac

# Recorded with the deployment, new gatherers and received bundles. Inside a container only made-up names are known.
export CREDREM_HOST_USER="${CREDREM_HOST_USER:-$(id -un)}"
export CREDREM_HOST_NAME="${CREDREM_HOST_NAME:-$(hostname -f 2>/dev/null || hostname)}"

docker compose build intake
# New keys can't read an earlier database, and its password is another one.
old_database() { has_volume "$pgdata" && [ -n "$(docker run --rm --user 0 --network none -v "$pgdata:/v:ro" --entrypoint ls credrem/intake:latest -A /v)" ]; }
earlier=""
if [ -n "$folder" ]; then
  if [ ! -e "$folder/config/deployment.json" ]; then
    if old_database; then
      echo "error: there is no deployment in $folder, but Docker still has the database of another one (volume $pgdata). Put that one's keys back, or delete the rest of it too with scripts/docker-reset.sh." >&2
      exit 1
    fi
    bash scripts/setup.sh "$folder" --public-host "${CREDREM_PUBLIC_HOST:-localhost}" ${INTAKE_PORT:+--port "$INTAKE_PORT"} ${GUI_PORT:+--gui-port "$GUI_PORT"} ${SEQ_PORT:+--seq-port "$SEQ_PORT"} ${API_PORT:+--api-port "$API_PORT"} < /dev/null
  fi
  cd "$folder" # its own ports and database settings are in .env there
  docker compose run --rm setup # brings an older deployment up to date first, so 'up' below reads its new files
  if grep -q '^DB_REPLICAS=1' .env && ! has_volume "$pgdata"; then
    echo "WARNING: this deployment's database (volume $pgdata) was gone, so it starts with an empty one. Keys, settings and gatherers stay. To load a backup, see 'Backup and restore' in docs/docker.md." >&2
  fi
  keep_database
else
  used_before=false; if grep -qs '^# Settings of the deployment' .env; then used_before=true; fi
  if ! has_volume "$configvol" && old_database && { $used_before || [ ! -f "$HOME/credrem/config/deployment.json" ]; }; then
    echo "error: the volume $configvol with the keys is gone, but the findings of that deployment are still in the volume $pgdata. Nobody can read them without those keys, so nothing was changed." >&2
    echo "  With a backup of the keys:  see 'Backup and restore' in docs/docker.md" >&2
    echo "  To start over:              scripts/docker-reset.sh" >&2
    exit 1
  fi
  if ! has_volume "$configvol" && ! $used_before && [ -f "$HOME/credrem/config/deployment.json" ]; then
    if old_database; then
      echo "error: Docker's database (volume $pgdata) belongs to the deployment in $HOME/credrem. Go on using that one with CREDREM_DIR=$HOME/credrem before this command, or delete it with CREDREM_DIR=$HOME/credrem scripts/docker-reset.sh." >&2
      exit 1
    fi
    earlier="NOTE: this is a new deployment, in the Docker volume $configvol. The one in $HOME/credrem is not used any more, and its gatherers don't work with this one. To use it instead: CREDREM_DIR=$HOME/credrem scripts/docker-up.sh"
  fi
  if [ ! -f .env ] && has_volume "$configvol"; then save_env; fi # another copy of the source set it up
  use_my_ids
fi
# Compose looks for a newer Seq and PostgreSQL once a day. It stops when that fails, though nothing is lost without them.
docker compose up -d ${args[@]+"${args[@]}"} || {
  echo "That didn't work. Trying again with the images that are here, in case only the look for newer ones failed (offline?)." >&2
  docker compose up -d --pull missing ${args[@]+"${args[@]}"}
}
if [ -z "$folder" ] && ! grep -qs '^CREDREM_UID=' .env; then save_env; fi
if [ -n "$earlier" ]; then echo; echo "$earlier"; fi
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
CREDREM_DIR="$folder" bash "$source/scripts/desktop-wsl.sh" || { echo "The desktop viewer didn't open; the reason is above." >&2; rc=1; }
exit "$rc"
