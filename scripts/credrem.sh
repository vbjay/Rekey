#!/usr/bin/env bash
# Runs any credrem command from the intake image against the deployment in the Docker volume, or in a folder: CREDREM_DIR=<folder> before it, or run it in that folder.
#   scripts/credrem.sh token list
#   scripts/credrem.sh gatherer-config --name batch1 --url https://intake.example.com:8543
set -euo pipefail
here="$PWD"
cd "$(dirname "$0")/.."
. scripts/volume.sh
[ $# -gt 0 ] || { echo "error: which command? For example: scripts/credrem.sh token list" >&2; exit 1; }
dir="${CREDREM_DIR:-${CREDREM_DEPLOY:-}}"
if [ -z "$dir" ] && [ -f "$here/config/deployment.json" ]; then dir="$here"; fi
if [ -n "$dir" ]; then
  from="$(cd "$here" && realpath "$dir")"; user="$(id -u):$(id -g)"
else
  has_volume "$configvol" || { echo "error: there is no deployment yet. Run scripts/docker-up.sh first." >&2; exit 1; }
  uid="${CREDREM_UID:-$(env_value CREDREM_UID)}"; gid="${CREDREM_GID:-$(env_value CREDREM_GID)}"
  from="$configvol"; user="${uid:-1000}:${gid:-1000}"
fi
exec docker run --rm -i --user "$user" -v "$from:/deploy" credrem/intake:latest "$@"
