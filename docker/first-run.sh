#!/bin/sh
# Runs before the intake on every 'docker compose up' (service 'setup'). Creates the deployment with defaults when there is none, and otherwise only checks it.
# It is root without network access, because Docker creates missing folders as root; everything it makes is handed to CREDREM_UID.
set -eu
d=/deploy
info=$d/config/deployment.json
uid="${CREDREM_UID:-1000}"; gid="${CREDREM_GID:-1000}"
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

hand_over() {
  for x in secrets keys tls config inbox data gatherers docker-compose.yml docker-compose.yml.old .env; do
    if [ -e "$d/$x" ]; then chown -R "$uid:$gid" "$d/$x"; fi
  done
  if [ "$(stat -c %u "$d")" = 0 ]; then chown "$uid:$gid" "$d"; fi
}

if [ -d /seqdata ] && [ "$(stat -c %u /seqdata)" != "$uid" ]; then chown -R "$uid:$gid" /seqdata; fi # Seq isn't root and owns its data

if [ -f "$info" ]; then
  owner="$(stat -c %u "$info")"
  if [ "$owner" = 0 ] && [ "$uid" != 0 ]; then hand_over; owner="$uid"; fi # an earlier first run was interrupted
  [ "$owner" = "$uid" ] || die "$CREDREM_DIR belongs to user $owner, not $uid. Run docker compose in that folder, or set CREDREM_UID and CREDREM_GID."
  port="$(sed -n 's/^ *"port": *\([0-9][0-9]*\).*/\1/p' "$info")"
  [ "$port" = "$INTAKE_PORT" ] || die "$CREDREM_DIR was set up for port $port, not $INTAKE_PORT. Run docker compose in that folder, where .env has its ports."
  if ! grep -q '^ *"seq": *"' "$info" || ! grep -qs 'pull_policy: daily' "$d/docker-compose.yml"; then
    echo "Bringing docker-compose.yml in $CREDREM_DIR up to date. Its ports, database, addresses and tokens stay."
    trap hand_over EXIT
    dotnet /app/credrem.dll setup --dir "$d" --mode docker --no-gatherer
    echo "If you ran 'docker compose up' yourself, run it once more: only then is the new docker-compose.yml used."
    exit 0
  fi
  if [ "${SEQ_REPLICAS:-0}" = 1 ]; then # not set by a compose file from before Seq
    grep -q '^ *"seq": *"docker"' "$info" || die "$CREDREM_DIR was set up without the bundled Seq. Run docker compose in that folder, where .env says so."
    grep -q "\"seqLocalUrl\": *\"http://localhost:$SEQ_PORT\"" "$d/config/intake.json" || die "$CREDREM_DIR was set up with another port for Seq than $SEQ_PORT. Run docker compose in that folder, where .env has its ports."
  fi
  if [ "${DB_REPLICAS:-0}" = 1 ]; then # not set by a compose file from before PostgreSQL was the default
    grep -q "^ *\"databaseLocalPort\": *$DB_PORT,*\$" "$d/config/intake.json" || die "$CREDREM_DIR was set up with another database, or another port for it than $DB_PORT. Run docker compose in that folder, where .env says so."
  fi
  echo "Already set up in $CREDREM_DIR."
  exit 0
fi

# Permissions set in here don't reach a Windows drive, where other accounts could then read the keys.
case "$(stat -f -c %T "$d")" in
  v9fs|9p|fuseblk|drvfs) die "$CREDREM_DIR is on a Windows drive, where this can't protect the keys. Set CREDREM_DIR to a folder inside WSL, or use scripts/setup.ps1." ;;
esac

echo "No deployment in $CREDREM_DIR yet: setting it up with defaults."
trap hand_over EXIT
dotnet /app/credrem.dll setup --dir "$d" --mode docker --public-host "$CREDREM_PUBLIC_HOST" --port "$INTAKE_PORT" --gui-port "$GUI_PORT" --seq-port "$SEQ_PORT" --db-port "$DB_PORT"
echo
echo "Set up in $CREDREM_DIR. Run docker compose there from now on; 'docker compose exec intake get-viewer' shows the viewer's link. Gatherers send to '$CREDREM_PUBLIC_HOST'."
if [ "$CREDREM_PUBLIC_HOST" = localhost ]; then echo "Only this computer can reach that. For other servers: scripts/setup.sh $CREDREM_DIR --public-host <this computer's name>"; fi
