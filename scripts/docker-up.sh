#!/usr/bin/env bash
# Rebuilds the image if the source changed, gets the newest Seq, starts everything in the background and shows the links of the web viewer and the log viewer.
# The first time it also sets up ~/credrem with defaults (CREDREM_DIR=<folder> for another one). Extra options go to 'docker compose up'.
# Usage: scripts/docker-up.sh
set -euo pipefail
cd "$(dirname "$0")/.."
export CREDREM_DIR="${CREDREM_DIR:-$HOME/credrem}"
case "$CREDREM_DIR" in /*) ;; *) echo "error: CREDREM_DIR must be a full path" >&2; exit 1 ;; esac

docker compose build intake
# An existing deployment has its own ports and database settings in .env, which Compose reads from the folder it runs in.
if [ -f "$CREDREM_DIR/docker-compose.yml" ] && [ -f "$CREDREM_DIR/.env" ]; then
  cd "$CREDREM_DIR"
  docker compose run --rm setup # brings an older deployment up to date first, so 'up' below reads its new files
fi
# The newest Seq. Nothing is lost without it, so being offline doesn't stop the start.
if ! grep -qs '^SEQ_REPLICAS=0' .env; then docker compose pull seq || echo "Couldn't get the newest Seq; using the one that is here." >&2; fi
docker compose up -d "$@"
echo
docker compose exec -T intake get-viewer
