#!/usr/bin/env bash
# Stops all of Rekey in Docker: your system and the demo's (scripts/demo.sh), which is a second one beside it. 'docker compose down' knows only the first.
# Usage: scripts/docker-down.sh          stops both and deletes their containers and networks. The data stays; scripts/docker-up.sh starts yours again
#        scripts/docker-down.sh -v       also DELETES THE DATA of both, for good: keys, secrets, config, findings and logs. The encrypted disks stay, empty
#        scripts/docker-down.sh --demo   only the demo's system; also with -v
# REKEY_DIR=<folder> before it for a deployment in a folder: its keys and findings stay, also with -v. To delete images, settings and encrypted disks too: scripts/docker-reset.sh
set -euo pipefail
die() { echo "error: $*" >&2; exit 1; }
live=true; wipe=()
for a in "$@"; do case "$a" in -v | --volumes) wipe=(-v) ;; --demo) live=false ;; *) die "unknown option $a. There are -v and --demo." ;; esac; done
cd "$(dirname "$0")/.."
docker info >/dev/null 2>&1 || die "Docker isn't running, or you may not use it."
live_name="${COMPOSE_PROJECT_NAME:-rekey}"; live_name="${live_name%-demo}"

there() { # whether Docker has anything of it that this deletes
  local label="label=com.docker.compose.project=$1" left
  left="$(docker ps -aq --filter "$label")$(docker network ls -q --filter "$label")"
  if [ ${#wipe[@]} -gt 0 ]; then left="$left$(docker volume ls -q --filter "$label")"; fi
  [ -n "$left" ]
}
down() { # <project> <what it is>
  echo "Stopping $2 ($1)$([ ${#wipe[@]} = 0 ] || echo " and deleting its data")..."
  docker compose down --remove-orphans ${wipe[@]+"${wipe[@]}"} || true # what it leaves is looked at below
  local label="label=com.docker.compose.project=$1" x
  # Compose leaves what isn't in its files any more, such as from an earlier version.
  for x in $(docker network ls -q --filter "$label"); do docker network rm "$x" >/dev/null || true; done
  if [ ${#wipe[@]} -gt 0 ]; then for x in $(docker volume ls -q --filter "$label"); do docker volume rm "$x" >/dev/null || true; done; fi
  if there "$1"; then echo "error: something of $1 is still there; the reason is above." >&2; return 1; fi
}

rc=0
if ! there "$live_name-demo"; then echo "The demo's system isn't there."
else (export COMPOSE_PROJECT_NAME="$live_name"; . scripts/demo-project.sh; down "$COMPOSE_PROJECT_NAME" "the demo's system") || rc=1; fi
if $live; then
  if ! there "$live_name"; then echo "Your system isn't there."
  else (export COMPOSE_PROJECT_NAME="$live_name"; if [ -n "${REKEY_DIR:-}" ]; then cd "$REKEY_DIR"; fi; down "$live_name" "your system") || rc=1; fi
fi
if [ ${#wipe[@]} = 0 ]; then echo "The data stays. To delete that too: scripts/docker-down.sh -v"; fi
exit "$rc"
