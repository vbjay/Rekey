#!/usr/bin/env sh
# Runs 'credrem setup' from the intake image, so the deployment machine needs only Docker.
# Usage: scripts/setup.sh [deploy-dir] [credrem setup options...]
#   e.g. scripts/setup.sh /opt/credrem --provider Sqlite --public-host intake.example.com
set -eu
DIR="${1:-.}"; [ $# -gt 0 ] && shift
mkdir -p "$DIR"
DIR="$(cd "$DIR" && pwd)"
docker run --rm -it --user "$(id -u):$(id -g)" -v "$DIR:/deploy" credrem/intake:latest setup --dir /deploy --mode docker "$@"
# The container cannot see host user ids; write them for compose.
grep -q '^CREDREM_UID=' "$DIR/.env" 2>/dev/null || printf 'CREDREM_UID=%s\nCREDREM_GID=%s\n' "$(id -u)" "$(id -g)" >> "$DIR/.env"
if grep -q '^DB_REPLICAS=1' "$DIR/.env"; then
  pgdata="${COMPOSE_PROJECT_NAME:-credrem}_pgdata"
  docker volume inspect "$pgdata" >/dev/null 2>&1 || docker volume create "$pgdata" >/dev/null
fi
echo "Then: cd $DIR && docker compose up -d && docker compose exec intake get-viewer"
