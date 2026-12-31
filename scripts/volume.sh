# For the other scripts, which read this in from the source folder: where a deployment in a Docker volume keeps its settings on this computer.
# The volume holds keys, secrets and config. Compose needs the ports and the user before it starts, so those are also in .env beside docker-compose.yml.
project="${COMPOSE_PROJECT_NAME:-rekey}"
env_file="${REKEY_ENV_FILE:-.env}" # the demo has its own (demo-project.sh)
compose="docker compose"; if [ -n "${REKEY_ENV_FILE:-}" ]; then compose="docker compose --env-file $(basename "$env_file")"; fi # as you would type it, in the source folder
configvol="${project}_config"; pgdata="${project}_pgdata"

env_value() { sed -n "s/^$1=//p" "$env_file" 2>/dev/null | tail -n 1; }
has_volume() { docker volume inspect "$1" >/dev/null 2>&1; }

# Once a day, gets the newest .NET images that the Dockerfile builds on, and Syft, which lists what is in an image: a build otherwise keeps using the ones that are here. (Compose does this for Seq and PostgreSQL.)
newest_dotnet() { newest .NET "$(sed -n 's/^FROM \([^ ]*:[^ ]*\).*/\1/p' Dockerfile docker/sbom.Dockerfile | grep -v '[-]cli:' | sort -u)"; }
# Microsoft's or Amazon's command line tool. Only for who uses it: they are large.
newest_cloud() { newest "$1" "$(sed -n "s/^FROM \([^ ]*:[^ ]*\) AS $1\$/\1/p" "$2/Dockerfile")"; }

newest() { # name, images
  local stamp images="$2" image
  stamp="${XDG_STATE_HOME:-$HOME/.local/state}/rekey/$(tr -dc a-z <<< "${1,,}")-checked"
  # shellcheck disable=SC2086
  if [ -n "$(find "$stamp" -mmin -1440 2>/dev/null)" ] && docker image inspect $images >/dev/null 2>&1; then return 0; fi
  echo "Looking for newer $1 images (once a day)..."
  for image in $images; do
    docker pull -q "$image" >/dev/null || { echo "That didn't work (offline?). Going on with the images that are here; the next start tries again." >&2; return 0; }
  done
  mkdir -p "$(dirname "$stamp")" && touch "$stamp" || true
}

# Who the containers run as, when neither .env nor the caller says: you.
use_my_ids() {
  if [ -z "${REKEY_UID:-}" ] && [ -z "$(env_value REKEY_UID)" ]; then REKEY_UID="$(id -u)"; REKEY_GID="$(id -g)"; export REKEY_UID REKEY_GID; fi
}

# So 'docker compose down' also stops what 'docker compose run' started: an open desktop viewer or a demo would keep the volumes from being deleted.
stop_all_with_down() {
  if [ -z "$(env_value COMPOSE_REMOVE_ORPHANS)" ]; then echo "COMPOSE_REMOVE_ORPHANS=1" >> "$env_file"; fi
}

# Only for a deployment in a folder, whose keys outlive 'docker compose down -v': that deletes a volume Compose made, but not this one. Made only when it is missing.
keep_database() {
  local on="${DB_REPLICAS:-$(env_value DB_REPLICAS)}"
  [ "${on:-1}" = 1 ] || return 0
  has_volume "$pgdata" || docker volume create "$pgdata" >/dev/null
  export DB_VOLUME_EXTERNAL=true
}

# Copies the settings that setup chose from the volume to .env. Lines you added stay, and so does whether the web viewer is on.
save_env() {
  local new; new="$(docker compose run --rm -T --no-deps --entrypoint cat setup /deploy/.env)" || return 0 # not set up yet
  new="${new//$'\r'/}"
  if grep -q '^INTAKE_GUI=' "$env_file" 2>/dev/null; then new="$(grep -v '^INTAKE_GUI=' <<< "$new")"; fi
  { echo "# Settings of the deployment in the Docker volume $configvol, written by scripts/docker-up.sh and scripts/setup.sh. No secrets."
    printf '%s\n' "$new"
    if [ -f "$env_file" ]; then awk -F= 'NR == FNR { seen[$1]; next } !/^# Settings of the deployment/ && !($1 in seen)' <(printf '%s\n' "$new") "$env_file"; fi
  } > "$env_file.new"
  mv "$env_file.new" "$env_file"
  offer_vaults
}

# Where to fill in your own vaults. Empty lines, so nothing changes until you do.
offer_vaults() {
  if [ -n "${REKEY_ENV_FILE:-}" ] || grep -qE '^#? ?REKEY_(AZURE_VAULTS|AWS_REGIONS)=' "$env_file" 2>/dev/null; then return 0; fi # the demo takes them from .env
  { echo '# Your own cloud vaults, which you can sign in to: names of Azure Key Vaults, and AWS regions, with commas between. Only these can then be looked into, and the demo names secrets in the first one.'
    echo '# Empty: any, and the demo uses made-up ones. See "Your own vaults" in docs/docker.md.'
    printf 'REKEY_AZURE_VAULTS=\nREKEY_AWS_REGIONS=\n'
    echo '# To sign in to AWS: the start URL of your access portal, such as https://d-0123456789.awsapps.com/start, and the region of IAM Identity Center. Empty: sign-in asks.'
    printf 'REKEY_AWS_START_URL=\nREKEY_AWS_SSO_REGION=\n'
    echo '# Names of secrets that exist there, never their values: the demo uses the first two, to show how a change is noticed. Empty: names of its own.'
    printf 'REKEY_DEMO_AZURE_SECRETS=\nREKEY_DEMO_AWS_SECRETS=\n'
  } >> "$env_file"
}

# The links, logins and commands to look around. Which system it is, live or demo, comes from the environment file, as in every docker compose command.
show_viewers() {
  docker compose exec -T intake get-viewer < /dev/null
}
