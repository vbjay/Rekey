#!/usr/bin/env bash
# Rebuilds the image if the source changed, starts everything in the background, and shows the links of the web viewer and the log viewer.
# The first time it also sets everything up with defaults and new keys, in the Docker volume rekey_config. REKEY_DIR=<folder> before it uses a folder instead.
# Extra options go to 'docker compose up'. Once a day it looks for newer versions of Seq, PostgreSQL and the .NET images, and of the Azure and AWS tools when you use those.
# The sbom folder gets a list of every package in each image (scripts/sbom.sh).
# Usage: scripts/docker-up.sh            start and show the links
#        scripts/docker-up.sh --open     open them all: web viewer and log viewer in the browser, and the desktop viewer. Then show the links, with a new one for the web viewer
#        scripts/docker-up.sh --prepare  only make the encrypted volumes, to put a backup in them ('Backup and restore' in docs/docker.md)
#        scripts/docker-up.sh -i         (--interactive) then stay in this terminal, like 'rekey serve': shows what happens and takes commands; ? lists them
#        scripts/docker-up.sh --analyzers  also start the container that builds analyzers of your own, from src/Analyzers/3rdParty or NuGet. Everything else starts first and doesn't wait for it
#        scripts/docker-up.sh --azure, --aws  also start the container that looks up when secrets in Azure Key Vault, or AWS Secrets Manager and Parameter Store, changed. It lists names, versions and dates, never values
set -euo pipefail
cd "$(dirname "$0")/.."
source="$PWD"
open=false; interactive=false; links_later=false; analyzers=false; clouds=(); prepare=""; args=()
for a in "$@"; do
  case "$a" in
    --open) open=true ;;
    --prepare) prepare=prepare ;;
    --no-links) links_later=true ;; # for scripts/demo.sh, which shows them itself
    -i | --interactive) interactive=true ;;
    --analyzers) analyzers=true ;;
    --azure | --aws) clouds+=("${a#--}") ;;
    *) args+=("$a") ;;
  esac
done
if $interactive && [ ! -t 0 ]; then echo "error: --interactive needs a terminal to type in" >&2; exit 1; fi

browse() { # name, address. Fails when no browser opened.
  if grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null; then # WSL: the browser is in Windows
    local win; win="$(command -v rundll32.exe || echo /mnt/c/Windows/System32/rundll32.exe)"
    if (cd / && "$win" url.dll,FileProtocolHandler "$2") >/dev/null 2>&1; then echo "Opened the $1."; return; fi
  elif command -v xdg-open >/dev/null && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
    xdg-open "$2" >/dev/null 2>&1 & echo "Opened the $1."; return
  fi
  echo "Couldn't open a browser for the $1. Open its link yourself." >&2; return 1
}
engine="$(docker version --format '{{.Server.Version}}')"
if [ "${engine%%.*}" -lt 28 ]; then echo "error: this needs Docker 28 or newer, and here it is $engine. Older ones can't close the containers' networks to this computer." >&2; exit 1; fi
. scripts/volume.sh
. scripts/unlock.sh
folder="${REKEY_DIR:-}"
case "$folder" in "" | /*) ;; *) echo "error: REKEY_DIR must be a full path" >&2; exit 1 ;; esac

# Recorded with the deployment, new gatherers and received bundles. Inside a container only made-up names are known.
export REKEY_HOST_USER="${REKEY_HOST_USER:-$(id -un)}"
export REKEY_HOST_NAME="${REKEY_HOST_NAME:-$(hostname -f 2>/dev/null || hostname)}"

newest_dotnet
docker compose build intake builder
# New keys can't read an earlier database, and its password is another one.
old_database() { has_volume "$pgdata" && [ -n "$(docker run --rm --user 0 --network none -v "$pgdata:/v:ro" --entrypoint ls rekey/intake:latest -A /v)" ]; }
earlier=""
if [ -n "$folder" ]; then
  if [ ! -e "$folder/config/deployment.json" ]; then
    if old_database; then
      echo "error: there is no deployment in $folder, but Docker still has the database of another one (volume $pgdata). Put that one's keys back, or delete the rest of it too with scripts/docker-reset.sh." >&2
      exit 1
    fi
    bash scripts/setup.sh "$folder" --public-host "${REKEY_PUBLIC_HOST:-localhost}" ${INTAKE_PORT:+--port "$INTAKE_PORT"} ${GUI_PORT:+--gui-port "$GUI_PORT"} ${SEQ_PORT:+--seq-port "$SEQ_PORT"} ${API_PORT:+--api-port "$API_PORT"} < /dev/null
  fi
  cd "$folder" # its own ports and database settings are in .env there
  docker compose run --rm setup # brings an older deployment up to date first, so 'up' below reads its new files
  if grep -q '^DB_REPLICAS=1' .env && ! has_volume "$pgdata"; then
    echo "WARNING: this deployment's database (volume $pgdata) was gone, so it starts with an empty one. Keys, settings and gatherers stay. To load a backup, see 'Backup and restore' in docs/docker.md." >&2
  fi
  keep_database
else
  used_before=false; if grep -qs '^# Settings of the deployment' .env; then used_before=true; fi
  if ! has_volume "$configvol" && old_database && { $used_before || [ ! -f "$HOME/rekey/config/deployment.json" ]; }; then
    echo "error: the volume $configvol with the keys is gone, but the findings of that deployment are still in the volume $pgdata. Nobody can read them without those keys, so nothing was changed." >&2
    echo "  With a backup of the keys:  see 'Backup and restore' in docs/docker.md" >&2
    echo "  To start over:              scripts/docker-reset.sh" >&2
    exit 1
  fi
  if ! has_volume "$configvol" && ! $used_before && [ -f "$HOME/rekey/config/deployment.json" ]; then
    if old_database; then
      echo "error: Docker's database (volume $pgdata) belongs to the deployment in $HOME/rekey. Go on using that one with REKEY_DIR=$HOME/rekey before this command, or delete it with REKEY_DIR=$HOME/rekey scripts/docker-reset.sh." >&2
      exit 1
    fi
    earlier="NOTE: this is a new deployment, in the Docker volume $configvol. The one in $HOME/rekey is not used any more, and its gatherers don't work with this one. To use it instead: REKEY_DIR=$HOME/rekey scripts/docker-up.sh"
  fi
  if [ ! -f .env ] && has_volume "$configvol"; then save_env; fi # another copy of the source set it up
  use_my_ids
  if [ -n "$prepare" ] && has_volume "$configvol"; then echo "error: there is a deployment already (volume $configvol)." >&2; exit 1; fi
  prepare_unlock $prepare
  if [ -n "$prepare" ]; then keep_unlock; echo "The volumes are ready."; exit 0; fi
fi
REKEY_ANALYZERS="${REKEY_ANALYZERS:-$(env_value REKEY_ANALYZERS)}"; export REKEY_ANALYZERS="${REKEY_ANALYZERS:-$source/src/Analyzers/3rdParty}"
export REKEY_FIREWALL="$source/docker/firewall"
if [ -n "$(docker ps -q --filter "name=^$project-demo-1$")" ]; then export DEMO_SERVERS=1; fi # a demo is running: 'up' would stop its servers
started="$(date +%s)"
# Compose looks for a newer Seq and PostgreSQL once a day. It stops when that fails, though nothing is lost without them.
docker compose up -d ${args[@]+"${args[@]}"} || {
  echo "That didn't work. Trying again with the images that are here, in case only the look for newer ones failed (offline?)." >&2
  docker compose up -d --pull never ${args[@]+"${args[@]}"}
}
if [ -z "$folder" ] && ! grep -qs '^REKEY_UID=' .env; then save_env; fi
keep_unlock
stop_all_with_down
nuget_logins() { # 'feed=login' for each variable that NuGet would read. They are not saved anywhere
  local n; for n in $(compgen -e NuGetPackageSourceCredentials_ || true); do printf '%s=%s\n' "${n#NuGetPackageSourceCredentials_}" "${!n}"; done
}
nuget_hosts() { # the servers of the feeds in nuget.config, and those in REKEY_NUGET_HOSTS. 'none' there stays none
  local f feeds="" more="${REKEY_NUGET_HOSTS:-$(env_value REKEY_NUGET_HOSTS)}"
  if [ "$more" = none ]; then echo none; return; fi
  for f in "$REKEY_ANALYZERS"/[Nn]u[Gg]et.[Cc]onfig; do
    if [ ! -f "$f" ]; then continue; fi
    feeds="$(docker run --rm -i --network none --read-only --tmpfs /tmp rekey/intake:latest nuget-feeds --hosts < "$f")" || echo "The feeds in $f can't be used, so the firewall doesn't let them through." >&2
    break
  done
  printf '%s,%s' "$feeds" "$more" | tr ',' '\n' | awk 'NF && !seen[$0]++' | paste -sd, -
}
start_optional() ( # its variable, then its name. Starts the firewall with it. Offline, when it is time to look for a newer one, it uses the one that is here
  export REKEY_FIREWALL_ON=1 REKEY_FIREWALL_PULL=daily "$1=1"; shift
  REKEY_NUGET_HOSTS="$(nuget_hosts)"; export REKEY_NUGET_HOSTS # always, or the firewall would start again with other rules
  docker compose up -d --no-deps --wait firewall "$1" || docker compose up -d --no-deps --wait --pull never firewall "$1" || exit 1
  bash "$source/scripts/squid-versions.sh" --daily || true # the image gets updates by itself, but a new version has another tag
  local seq="${SEQ_REPLICAS:-$(env_value SEQ_REPLICAS)}"
  if [ "$seq" != 0 ]; then # nothing waits for it: without it these logs are only in 'docker compose logs <name>'
    export REKEY_LOG_SENDER_ON=1
    docker compose up -d --no-deps log-sender || docker compose up -d --no-deps --pull never log-sender || echo "The logs of the firewall and $1 don't go to Seq; the reason is above." >&2
  fi
  # shellcheck disable=SC2046
  bash "$source/scripts/sbom.sh" $(docker compose config --images firewall log-sender "$1" | sort -u) || true
)
start_analyzers() { # nothing waits for it. It runs until the next 'docker compose up' without --analyzers
  echo "Starting the container that builds analyzers, for the projects in $REKEY_ANALYZERS..."
  REKEY_NUGET_LOGINS="${REKEY_NUGET_LOGINS:-$(nuget_logins)}"; export REKEY_NUGET_LOGINS
  local hosts; hosts="$(nuget_hosts)"; echo "NuGet servers that the firewall lets it reach: ${hosts:-api.nuget.org}"
  if docker build -q --target analyzers -t rekey/analyzers:latest "$source" >/dev/null && start_optional REKEY_ANALYZERS_ON analyzers; then
    echo "It is ready. Add analyzers in a viewer: 'Get gatherer' > 'Extra analyzers'. Or add every project here:"
    echo "  docker compose exec api rekey analyzers add --all --dir /"
    return
  fi
  echo "The analyzers container didn't start; the reason is above. Everything else goes on." >&2; return 1
}
start_cloud() { # azure or aws. Like the analyzers, nothing waits for it
  local on="REKEY_${1^^}_ON"
  echo "Starting the container that looks into vaults in $1..."
  newest_cloud "$1" "$source"
  if docker build -q --target "$1" -t "rekey/$1:latest" "$source" >/dev/null \
    && start_optional "$on" "$1"; then
    echo "It is ready. Sign in there; you approve it in your own browser, and only that container has the login, until it stops:"
    echo "  docker compose exec $1 sign-in"
    return
  fi
  echo "The $1 container didn't start; the reason is above. Everything else goes on." >&2; return 1
}
start_clouds() { local c; for c in ${clouds[@]+"${clouds[@]}"}; do start_cloud "$c" < /dev/null || true; done; }
add_analyzers() { docker compose exec -T api rekey analyzers add --all --dir / < /dev/null; }
# shellcheck disable=SC2046
bash "$source/scripts/sbom.sh" $(docker compose config --images | sort -u) mcr.microsoft.com/dotnet/sdk:10.0 mcr.microsoft.com/dotnet/aspnet:10.0 || true # only what is new; never keeps Rekey from starting
if [ -n "$earlier" ]; then echo; echo "$earlier"; fi
echo
if $links_later; then
  if $analyzers; then start_analyzers < /dev/null; fi # the demo needs it
  start_clouds
  exit 0
fi
if { $analyzers || [ "${#clouds[@]}" -gt 0 ]; } && ! $interactive; then
  docker compose exec -T intake get-viewer || true # these work already
  echo
  start_clouds
  if $analyzers; then start_analyzers < /dev/null; fi
  if ! $open; then exit 0; fi
fi
if ! $open && ! $interactive; then exec docker compose exec -T intake get-viewer; fi

# One viewer that is off or can't open doesn't keep the others from opening.
rc=0
links="$(docker compose exec -T intake get-viewer)" || rc=$?
links="${links//$'\r'/}"
if ! $open; then printf '%s\n\n' "$links"; fi
address() { printf '%s\n' "$links" | sed -n "/^$1/{n;s/^ *//p;}"; }
open_desktop() {
  echo "Building and opening the desktop viewer..."
  REKEY_DIR="$folder" bash "$source/scripts/desktop-wsl.sh" < /dev/null || { echo "The desktop viewer didn't open; the reason is above." >&2; return 1; }
}
if $open; then
  web="$(address 'Web viewer')"; logs="$(address 'Log viewer')"
  used=false
  if [ -n "$web" ] && browse "web viewer" "$web"; then used=true; fi
  if [ -n "$logs" ]; then browse "log viewer" "$logs" || true; fi
  open_desktop || rc=1
  # The browser uses up the link it opened. There is a new one as soon as it has, so the link shown here still works.
  if $used; then
    for _ in $(seq 20); do
      links="$(docker compose exec -T intake get-viewer < /dev/null)" || true
      links="${links//$'\r'/}"
      if [ "$(address 'Web viewer')" != "$web" ]; then break; fi
      sleep 1
    done
  fi
  printf '\n%s\n\n' "$links"
fi
if ! $interactive; then exit "$rc"; fi

# ---------------------------------------------------------------- --interactive: what 'rekey serve' does in its window, for the containers
commands() {
  cat <<'HELP'
Commands:
  gui           open the web viewer in your browser
  gui desktop   open the desktop viewer
  logs          open the log viewer in your browser
  analyzers     start the container that builds analyzers of your own
  analyzers add test and build the projects in src/Analyzers/3rdParty, for the gatherers built from now on. They run on every scanned computer: add only code you trust
  azure, aws    start the container that looks into vaults there: names, versions and dates, never values
  azure sign-in sign in to it, in your own browser. Also: aws sign-in, azure sign-out, aws sign-out
  api help      open a page about the API to try its calls, for developers
  ?             show this list
  exit          leave this window; everything goes on in the background
  Ctrl+C        stop everything (keys and findings stay)
HELP
}
open_link() { # name, heading in get-viewer's answer
  links="$(docker compose exec -T intake get-viewer < /dev/null)" || true # asked again: each link to the web viewer works once
  links="${links//$'\r'/}"
  local url; url="$(address "$2")"
  if [ -z "$url" ]; then echo "The $1 is off."; return; fi
  echo "  $url"; browse "$1" "$url" || true
}
helper=""
open_api_help() { # in a container of its own that has only the web viewer's config, and only while this window is open
  if [ -z "$helper" ] || [ "$(docker inspect --format '{{.State.Running}}' "$helper" 2>/dev/null)" != true ]; then
    helper="$(docker compose run -d --rm --no-deps -p 127.0.0.1::8446 web api-help --config /viewers/web.json --bind 0.0.0.0 --port 8446 < /dev/null 2>/dev/null | tail -n 1)" || helper=""
  fi
  local url="" port
  for _ in $(seq 40); do
    url="$(docker logs "$helper" 2>/dev/null | tr -d '\r' | sed -n 's|^ *http://[^/]*/|/|p')" || true
    if [ -n "$url" ]; then break; fi
    sleep 0.5
  done
  port="$(docker port "$helper" 8446 2>/dev/null | head -n 1)" || true
  if [ -z "$url" ] || [ -z "$port" ]; then
    echo "The API help didn't start." >&2; docker logs "$helper" >&2 || true
    return
  fi
  echo "API help, on this computer only. Trying a call needs the token of a viewer config ('docker compose exec intake rekey viewer-config --name <you>'):"
  echo "  http://$port$url"; browse "API help" "http://$port$url" || true
}

shown=""
leave() {
  trap - EXIT INT TERM HUP
  if [ -n "$shown" ]; then kill "$shown" 2>/dev/null || true; fi
  if [ -n "$helper" ]; then docker stop -t 2 "$helper" >/dev/null 2>&1 || true; fi
}
trap leave EXIT
trap 'exit 1' TERM HUP
trap 'echo; echo "Stopping..."; leave; docker compose stop; echo "Stopped. Start it again with scripts/docker-up.sh."; exit 0' INT
docker compose logs -f --since "$started" receiver intake api builder web < /dev/null &
shown=$!
if $analyzers; then start_analyzers < /dev/null & fi
if [ "${#clouds[@]}" -gt 0 ]; then start_clouds & fi
echo "Type ? for commands, such as 'gui' to open the viewer."
while IFS= read -r line; do
  read -r -a words <<< "${line,,}" || true
  case "${words[*]-}" in
    "") ;;
    "?" | help) commands ;;
    gui | "gui web") open_link "web viewer" "Web viewer" ;;
    "gui desktop") open_desktop || true ;;
    logs) open_link "log viewer" "Log viewer" ;;
    api | "api help") open_api_help ;;
    analyzers) start_analyzers < /dev/null & ;;
    azure | aws) start_cloud "${words[0]}" < /dev/null & ;;
    "azure sign-in" | "azure sign-out" | "aws sign-in" | "aws sign-out") docker compose exec "${words[@]}" || true ;;
    "analyzers add") add_analyzers || true ;;
    exit | quit) break ;;
    *) printf 'Unknown command: %q. Type ? for the list.\n' "$line" ;;
  esac
done
leave
echo "It goes on in the background. Stop it with 'docker compose stop', or come back with scripts/docker-up.sh -i."
