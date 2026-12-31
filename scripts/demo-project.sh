# For the other scripts, which read this in from the source folder for --demo: from here on everything is about the demo's own system, and not about yours. That is a second Compose
# project beside it (rekey-demo), from the same docker-compose.yml, with its own containers, networks, ports, keys, database and encrypted disk. Its settings are in .env.demo.
case "${COMPOSE_PROJECT_NAME:=rekey}" in *-demo) ;; *) COMPOSE_PROJECT_NAME="$COMPOSE_PROJECT_NAME-demo" ;; esac
demo_source="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REKEY_ENV_FILE="$demo_source/.env.demo"
export COMPOSE_PROJECT_NAME REKEY_ENV_FILE COMPOSE_ENV_FILES="$REKEY_ENV_FILE" # Compose reads this one instead of .env
export COMPOSE_FILE="docker-compose.yml:docker-compose.demo.yml" COMPOSE_PATH_SEPARATOR=":" # the second one closes the demo's intake to everything but its own servers
unset REKEY_DIR REKEY_UNLOCK REKEY_LOCK_NEW DB_VOLUME_EXTERNAL INTAKE_PORT GUI_PORT SEQ_PORT API_PORT # those are about your system

port_is_free() { ! grep -qs "_PORT=$1\$" "$demo_source/.env" && ! (exec 3<> "/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

# Four ports in a row that nothing uses, 8553 to 8556 if possible. REKEY_DEMO_PORT=<first port> chooses others. What you set for memory, encryption, feeds and files counts here too.
# So do your vaults: the demo's files then name secrets in the first one. For others than your own system has: REKEY_DEMO_AZURE_VAULTS and REKEY_DEMO_AWS_REGIONS, in .env or before the command.
# REKEY_DEMO_AZURE_SECRETS and REKEY_DEMO_AWS_SECRETS are names of secrets that exist there, for the demo to use.
value_in() { { sed -n "s/^$2=//p" "$1" 2>/dev/null || true; } | tail -n 1 | tr -d "\r\"'"; } # nothing when there is no such file yet
mine() { value_in "$demo_source/.env" "$1"; }
demo_vaults() { # AZURE_VAULTS or AWS_REGIONS
  local v="REKEY_DEMO_$1"; v="${!v:-$(mine "REKEY_DEMO_$1")}"
  printf '%s' "${v:-$(mine "REKEY_$1")}"
}
# What .env.demo has already stays when it is written again, unless something else is given before the command.
kept() { value_in "$REKEY_ENV_FILE" "$1"; }
new_demo_settings() {
  local first name vaults regions secrets
  vaults="${REKEY_DEMO_AZURE_VAULTS:-$(kept REKEY_AZURE_VAULTS)}"; vaults="${vaults:-$(demo_vaults AZURE_VAULTS)}"
  regions="${REKEY_DEMO_AWS_REGIONS:-$(kept REKEY_AWS_REGIONS)}"; regions="${regions:-$(demo_vaults AWS_REGIONS)}"
  secrets="$(for name in REKEY_DEMO_AZURE_SECRETS REKEY_DEMO_AWS_SECRETS REKEY_AWS_START_URL REKEY_AWS_SSO_REGION; do
    value="${!name:-$(kept "$name")}"; printf '%s=%s\n' "$name" "${value:-$(mine "$name")}"
  done)" # read before the file is emptied
  for first in ${REKEY_DEMO_PORT:-8553 8563 8573 8583 8593}; do
    if port_is_free "$first" && port_is_free $((first + 1)) && port_is_free $((first + 2)) && port_is_free $((first + 3)); then
      { grep -sE '^(REKEY_LOCK|REKEY_DISK_SIZE|REKEY_DESKTOP_FILES|REKEY_ANALYZERS|REKEY_NUGET_HOSTS|REKEY_([A-Z]+_)?MEMORY)=' "$demo_source/.env" || true
        # So 'docker compose --env-file .env.demo' is all it takes to give the demo a command.
        printf 'COMPOSE_PROJECT_NAME=%s\nCOMPOSE_FILE=%s\nCOMPOSE_PATH_SEPARATOR=:\n' "$COMPOSE_PROJECT_NAME" "$COMPOSE_FILE"
        printf 'REKEY_AZURE_VAULTS=%s\nREKEY_AWS_REGIONS=%s\n' "$vaults" "$regions"
        printf '%s\n' "$secrets"
        printf 'REKEY_DEMO=1\nINTAKE_PORT=%s\nGUI_PORT=%s\nSEQ_PORT=%s\nAPI_PORT=%s\n' "$first" $((first + 1)) $((first + 2)) $((first + 3))
      } > "$REKEY_ENV_FILE"
      return
    fi
  done
  echo "error: the demo needs four free ports in a row. Give the first one: REKEY_DEMO_PORT=<port>" >&2; exit 1
}
if ! grep -qs '^INTAKE_PORT=' "$REKEY_ENV_FILE"; then new_demo_settings; fi

# Vaults that were filled in later, in .env or before the command, count for the next demo too. What .env.demo says itself stays.
for name in REKEY_AZURE_VAULTS REKEY_AWS_REGIONS REKEY_DEMO_AZURE_SECRETS REKEY_DEMO_AWS_SECRETS REKEY_AWS_START_URL REKEY_AWS_SSO_REGION; do
  if grep -q "^$name=." "$REKEY_ENV_FILE"; then continue; fi
  case "$name" in REKEY_DEMO_* | REKEY_AWS_S*) value="${!name:-$(mine "$name")}" ;; *) value="$(demo_vaults "${name#REKEY_}")" ;; esac
  if [ -z "$value" ]; then continue; fi
  settings="$(grep -v "^$name=" "$REKEY_ENV_FILE")"
  printf '%s\n%s=%s\n' "$settings" "$name" "$value" > "$REKEY_ENV_FILE"
done
unset name value settings

# Deletes the last demo with its data, which is all made up. The encrypted disk stays, empty, so the next demo doesn't need sudo.
remove_demo() {
  local label="label=com.docker.compose.project=$COMPOSE_PROJECT_NAME" left
  if [ -z "$(docker ps -aq --filter "$label")$(docker volume ls -q --filter "$label")$(docker network ls -q --filter "$label")" ]; then return 0; fi
  echo "Deleting the last demo and what it found..."
  (cd "$demo_source" && docker compose down -v --remove-orphans --timeout 5) >/dev/null 2>&1 || true
  for left in $(docker network ls -q --filter "$label"); do docker network rm "$left" >/dev/null 2>&1 || true; done # from an earlier version of the Compose files
  left="$(docker ps -aq --filter "$label")$(docker volume ls -q --filter "$label")"
  if [ -n "$left" ]; then echo "error: the last demo can't be deleted. 'scripts/docker-down.sh --demo -v' says why." >&2; return 1; fi
}
