#!/bin/sh
# Runs before the intake on every 'docker compose up' (service 'setup'). Creates the deployment with defaults when there is none, and otherwise only checks it.
# With 'setup <options>' it runs 'rekey setup' with those options instead (scripts/setup.sh does that).
# It is root without network access, because Docker makes volumes and missing folders as root; everything it makes is handed to REKEY_UID.
set -eu
d=/deploy
info=$d/config/deployment.json
uid="${REKEY_UID:-1000}"; gid="${REKEY_GID:-1000}"
if [ "${REKEY_IN_VOLUME:-}" = 1 ]; then
  here="the Docker volume"; fix="Put its settings in .env beside docker-compose.yml; scripts/docker-up.sh does that when .env is missing."
else
  here="${REKEY_DIR:-the deployment folder}"; [ "$here" != . ] || here="the deployment folder"
  fix="Run docker compose in that folder, where .env has its settings."
fi
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

hand_over() {
  if [ -d "$d/data" ]; then mkdir -p "$d/data/demo/demo-1" "$d/data/demo/demo-2" "$d/data/demo/demo-3"; fi # what the demo's servers see (scripts/demo.sh); Docker can't make these
  if [ -d "$d/secrets" ]; then mkdir -p "$d/secrets/postgres" "$d/secrets/seq"; fi # 'open-keys' looks there, also when PostgreSQL or Seq is turned off
  for x in secrets keys tls config inbox data gatherers viewers run docker-compose.yml docker-compose.yml.old .env; do
    if [ -e "$d/$x" ]; then chown -R "$uid:$gid" "$d/$x"; fi
  done
  if [ "$(stat -c %u "$d")" = 0 ]; then chown "$uid:$gid" "$d"; fi
}
# With the unlock key from scripts/docker-up.sh. Without one it only checks that nothing is locked.
lock() { dotnet /app/rekey.dll lock --dir "$d" ${REKEY_LOCK_NEW:+--new} "$@"; hand_over; }
setup() { dotnet /app/rekey.dll setup --dir "$d" --mode docker "$@"; }

if [ -d /seqdata ] && [ "$(stat -c %u /seqdata)" != "$uid" ]; then chown -R "$uid:$gid" /seqdata; fi # Seq isn't root and owns its data
if [ -f "$info" ] && [ "${DB_REPLICAS:-0}" = 1 ] && [ ! -f "$d/secrets/postgres/api_password.txt" ]; then
  die "the database in Docker was set up by an earlier version of Rekey, without a login for each container. Start over: 'docker compose down -v' deletes the deployment, then run scripts/docker-up.sh."
fi
if [ -d /pgdata ] && [ "$(stat -c %u /pgdata)" != 70 ]; then chown -R 70:70 /pgdata; fi # nor is PostgreSQL

# New keys can't read an earlier database, and its password is another one. Never touch it: say so.
if [ ! -f "$info" ] && [ ! -f "$d/secrets/postgres/password.txt" ] && [ "${DB_REPLICAS:-1}" = 1 ] && [ -d /pgdata ] && [ -n "$(ls -A /pgdata)" ]; then
  die "there is a database from an earlier setup, but its keys are gone from $here, so its findings can't be read. Nothing was changed. Restore the keys from a backup, or delete that database as well with scripts/docker-reset.sh (without the scripts: docker compose down, then docker volume rm ${PGDATA_NAME:-rekey_pgdata})."
fi

if [ "${1:-}" = setup ]; then
  shift
  trap hand_over EXIT
  setup "$@"
  lock
  exit 0
fi

if [ -f "$info" ]; then
  owner="$(stat -c %u "$info")"
  if [ "$owner" = 0 ] && [ "$uid" != 0 ]; then hand_over; owner="$uid"; fi # an earlier first run was interrupted
  [ "$owner" = "$uid" ] || die "$here belongs to user $owner, not $uid. Set REKEY_UID and REKEY_GID. $fix"
  port="$(sed -n 's/^ *"port": *\([0-9][0-9]*\).*/\1/p' "$info")"
  [ "$port" = "$INTAKE_PORT" ] || die "$here was set up for port $port, not $INTAKE_PORT. $fix"
  # A folder has its own compose file, which can be from an earlier version.
  if ! grep -q '^ *"seq": *"' "$info" || [ "${REKEY_IN_VOLUME:-}" != 1 ] && ! grep -qs '^ *- \./secrets:/run/secrets:ro' "$d/docker-compose.yml" || [ ! -d "$d/secrets/seq-admin" ] || [ ! -d "$d/secrets/services" ] || [ ! -f "$d/secrets/api_db_connection.txt" ] || [ ! -f "$d/secrets/receipt_key.txt" ]; then
    echo "Bringing the deployment in $here up to date. Its ports, database, addresses and tokens stay."
    trap hand_over EXIT
    setup --no-gatherer
    lock
    if [ "${REKEY_IN_VOLUME:-}" != 1 ]; then echo "If you ran 'docker compose up' yourself, run it once more: only then is the new docker-compose.yml used."; fi
    exit 0
  fi
  if [ "${SEQ_REPLICAS:-0}" = 1 ]; then # not set by a compose file from before Seq
    grep -q '^ *"seq": *"docker"' "$info" || die "$here was set up without the bundled Seq. $fix"
    grep -q "\"seqLocalUrl\": *\"http://localhost:$SEQ_PORT\"" "$d/config/intake.json" || die "$here was set up with another port for Seq than $SEQ_PORT. $fix"
  fi
  grep -q "^ *\"apiLocalPort\": *$API_PORT,*\$" "$d/config/intake.json" || die "$here was set up with another port for the API than $API_PORT. $fix"
  if [ "${DB_REPLICAS:-0}" = 1 ]; then lock --own-database || die "$here can't be used as it is; the reason is above. $fix"; else lock; fi
  echo "Already set up in $here."
  exit 0
fi

# Permissions set in here don't reach a Windows drive, where other accounts could then read the keys.
case "$(stat -f -c %T "$d")" in
  v9fs|9p|fuseblk|drvfs) die "$here is on a Windows drive, where this can't protect the keys. Leave REKEY_DIR out to use a Docker volume, set it to a folder inside WSL, or use scripts/setup.ps1." ;;
esac

echo "No deployment in $here yet: setting it up with defaults."
trap hand_over EXIT
set -- --public-host "$REKEY_PUBLIC_HOST" --port "$INTAKE_PORT" --gui-port "$GUI_PORT" --api-port "$API_PORT"
if [ "${SEQ_REPLICAS:-1}" = 0 ]; then set -- "$@" --no-seq; else set -- "$@" --seq-port "$SEQ_PORT"; fi
if [ "${DB_REPLICAS:-1}" = 0 ]; then set -- "$@" --provider Sqlite; fi
setup "$@"
lock
echo
echo "Set up in $here. 'docker compose exec intake get-viewer' shows the viewer's link. Gatherers send to '$REKEY_PUBLIC_HOST'."
if [ "$REKEY_PUBLIC_HOST" = localhost ]; then echo "Only this computer can reach that. For other servers: scripts/setup.sh --public-host <this computer's name>"; fi
