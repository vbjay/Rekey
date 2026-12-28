#!/usr/bin/env bash
# Runs 'rekey setup' from the intake image, so this computer needs only Docker. Again later, it changes what you give and keeps the rest.
# Usage: scripts/setup.sh [rekey setup options...]                 for the deployment in the Docker volume
#        scripts/setup.sh <folder> [rekey setup options...]        for one in a folder
#   e.g. scripts/setup.sh --public-host intake.example.com
set -euo pipefail
. "$(dirname "$0")/volume.sh"
if [ $# -eq 0 ] || [ "${1#-}" != "$1" ]; then
  cd "$(dirname "$0")/.."
  if [ ! -f .env ] && has_volume "$configvol"; then save_env; fi
  use_my_ids
  docker compose run --rm --no-deps setup setup "$@"
  save_env
  echo "Then, in $PWD: docker compose up -d --force-recreate && docker compose exec intake get-viewer"
  exit 0
fi
DIR="$1"; shift
mkdir -p "$DIR"
DIR="$(cd "$DIR" && pwd)"
tty=(); if [ -t 0 ]; then tty=(-it); fi
docker run --rm ${tty[@]+"${tty[@]}"} --user "$(id -u):$(id -g)" -e REKEY_UID="$(id -u)" -e REKEY_GID="$(id -g)" -e REKEY_HOST_USER -e REKEY_HOST_NAME \
  -v "$DIR:/deploy" rekey/intake:latest setup --dir /deploy --mode docker "$@"
cd "$DIR"
keep_database
echo "Then: cd $DIR && docker compose up -d && docker compose exec intake get-viewer"
