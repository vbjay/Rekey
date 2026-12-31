#!/usr/bin/env bash
# Deletes the Docker setup completely, so the next scripts/docker-up.sh runs as if it were the first time: the containers, their networks and volumes
# (keys, secrets and config, the findings in PostgreSQL, Seq's logs), the images, the settings in .env, and with REKEY_DIR that deployment folder.
# There is no way back. It shows what it found and asks first. Other Docker projects are left alone.
# Usage: scripts/docker-reset.sh          for the deployment in Docker volumes; REKEY_DIR=<folder> before it for one in a folder
#        scripts/docker-reset.sh --yes    without asking
#        scripts/docker-reset.sh --demo   only the demo's system, with its encrypted disk. Yours stays, and so do the images
set -euo pipefail
die() { echo "error: $*" >&2; exit 1; }
yes=false; demo=false
for a in "$@"; do case "$a" in --yes | -y) yes=true ;; --demo) demo=true ;; *) die "unknown option $a. There are --yes and --demo." ;; esac; done

source="$(realpath "$(dirname "$0")/..")"
if $demo; then . "$source/scripts/demo-project.sh"; fi
. "$source/scripts/volume.sh"
. "$source/scripts/unlock.sh"
sealer="$source/scripts/seal.sh"
dir="${REKEY_DIR:-}"
case "$dir" in "" | /*) ;; *) die "REKEY_DIR must be a full path" ;; esac
cd / # away from any compose file or .env, and out of the folder that goes

if [ -n "$dir" ]; then
  dir="$(realpath -m "$dir")"
  # Only a folder that setup made, or an empty one, is ever deleted.
  [ "$dir" != / ] || die "REKEY_DIR can't be the whole disk."
  case "$source/" in "$dir"/*) die "$dir holds this source code, not a deployment." ;; esac
  case "$(realpath "$HOME")/" in "$dir"/*) die "$dir is your home folder or above it, not a deployment." ;; esac
  if [ -e "$dir" ] && [ ! -e "$dir/config/deployment.json" ] && ! grep -qs '^# Rekey stack' "$dir/docker-compose.yml" && [ -n "$(ls -A "$dir" 2>/dev/null || echo unreadable)" ]; then
    # A first run that was interrupted leaves some of these and nothing else.
    other="$(find "$dir" -mindepth 1 -maxdepth 1 ! -name secrets ! -name keys ! -name tls ! -name config ! -name inbox ! -name data ! -name gatherers ! -name viewers ! -name run -print -quit 2>/dev/null || echo unreadable)"
    [ -z "$other" ] || die "$dir doesn't look like a deployment, so nothing was deleted."
  fi
fi

docker info >/dev/null 2>&1 || die "Docker isn't running, or you may not use it. Nothing was deleted."
if [ -n "$dir" ] && has_volume "$configvol"; then
  die "Docker also has a deployment in the volume $configvol, which uses the same names. Nothing was deleted. To delete that one, run this without REKEY_DIR; to delete only $dir, delete that folder."
fi
containers="$(docker ps -aq --filter "label=com.docker.compose.project=$project")"
# Every deployment uses the same project name, so these could belong to another folder.
for c in $containers; do
  for from in $(docker inspect --format '{{range .Mounts}}{{if and (eq .Type "bind") (or (eq .Destination "/deploy") (eq .Destination "/config") (eq .Destination "/data"))}}{{.Destination}}={{.Source}}{{"\n"}}{{end}}{{end}}' "$c"); do
    to="${from%%=*}"; from="${from#*=}"; [ "$to" = /deploy ] || from="${from%"$to"}"
    [ -n "$dir" ] && [ "$(realpath -m "$from")" = "$dir" ] || die "the containers belong to the deployment in $from${dir:+, not $dir}. Nothing was deleted. Use REKEY_DIR=$from."
  done
done
networks="$(docker network ls -q --filter "label=com.docker.compose.project=$project")"
volumes="$(docker volume ls -q --filter "label=com.docker.compose.project=$project")"
if ! grep -qx "$pgdata" <<< "$volumes" && has_volume "$pgdata"; then volumes="$volumes${volumes:+ }$pgdata"; fi # made without Compose's label
images=""
for i in rekey/demo:latest rekey/desktop:latest rekey/intake:latest rekey/builder:latest rekey/analyzers:latest rekey/azure:latest rekey/aws:latest rekey/gatherer:latest datalust/seq:latest ubuntu/squid:7.2-26.04 timberio/vector:latest-distroless-static; do
  if ! $demo && docker image inspect "$i" >/dev/null 2>&1; then images="$images${images:+ }$i"; fi
done
viewer="${XDG_DATA_HOME:-$HOME/.local/share}/rekey" # the desktop viewer's log, or an earlier version of it
if $demo; then viewer=/nonexistent; fi # shared with yours
settings=""; if [ -z "$dir" ] && grep -qs '^# Settings of the deployment' "$source/.env"; then settings="$source/.env"; fi
if $demo; then settings="$REKEY_ENV_FILE"; fi

sealed=""; if [ -z "$dir" ] && { [ -e "/etc/systemd/system/$unlock_unit.service" ] || [ -e "$unlock_disk" ]; }; then sealed="$unlock_unit"; fi

if [ -z "$containers$networks$volumes$images$settings$sealed" ] && [ ! -e "$dir" ] && [ ! -e "$viewer" ]; then echo "Nothing to delete: scripts/docker-up.sh already starts from scratch."; exit 0; fi
echo "This deletes, for good:"
if [ -e "$dir" ]; then echo "  Folder:         $dir  (keys, secrets, findings, received bundles, gatherers)"; fi
if [ -n "$containers" ]; then echo "  Containers:     $(docker inspect --format '{{slice .Name 1}}' $containers | paste -sd' ')"; fi
if [ -n "$volumes" ]; then echo "  Docker volumes: "$volumes"  (${dir:+findings, logs}$([ -n "$dir" ] || echo "keys, secrets, findings, received bundles, gatherers, logs"))"; fi
if [ -n "$settings" ]; then echo "  Settings:       $settings"; fi
if [ -n "$sealed" ]; then echo "  Encryption:     service $sealed, its key and encrypted disk  (needs sudo)"; fi
if [ -n "$images" ]; then echo "  Images:         "$images; fi
if [ -e "$viewer" ]; then echo "  Desktop viewer: $viewer"; fi
$demo || echo "Bundles made for this deployment can never be opened again, and gatherers made by it stop working."
if ! $yes; then
  [ -t 0 ] || die "nobody to ask. Add --yes to delete without asking. Nothing was deleted."
  read -r -p "Type reset to delete all of it: " answer || answer=""
  [ "$answer" = reset ] || { echo "Nothing was deleted."; exit 1; }
fi

for c in $(docker ps -aq --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.service=desktop"); do docker rm -f "$c" >/dev/null || true; done # open desktop viewers use the volumes
if [ -n "$containers$networks" ]; then docker compose -p "$project" down -v --remove-orphans; fi
rc=0
for v in $volumes; do
  if docker volume inspect "$v" >/dev/null 2>&1; then docker volume rm "$v" >/dev/null || rc=1; fi
done
for i in $images; do docker image rm "$i" >/dev/null || echo "Kept the image $i: something else uses it." >&2; done

if [ -n "$sealed" ]; then
  why_sudo "to delete its encrypted disk and the key for it, which belong to root." "it deletes $unlock_disk, the sealed key, and the services $unlock_unit and $unlock_unit-wipe. Nothing else." "only when a new encrypted disk is made."
  forget_key || rc=1
fi
if [ -n "$settings" ]; then rm -f -- "$settings"; fi
if [ -e "$viewer" ]; then
  rm -rf -- "$viewer"
fi
if [ -e "$dir" ]; then
  rm -rf -- "$dir" 2>/dev/null || true
  if [ -e "$dir" ]; then # an interrupted first run leaves files that belong to root
    why_sudo "some files in the deployment's folder belong to root, because its first run was interrupted." "it deletes $dir and everything in it. Nothing else." "no."
    sudo rm -rf -- "$dir" || rc=1
  fi
fi
[ "$rc" = 0 ] || die "not everything could be deleted; the reason is above."
if $demo; then echo "Done. The demo's system is gone."; exit 0; fi
if [ -z "$dir" ] && [ -f "$HOME/rekey/config/deployment.json" ]; then echo "An earlier deployment in $HOME/rekey is still there. To delete it too: REKEY_DIR=$HOME/rekey scripts/docker-reset.sh"; fi
echo "Done. scripts/docker-up.sh now starts as if it were the first time."
