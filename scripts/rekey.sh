#!/usr/bin/env bash
# Runs any rekey command from the intake image against the deployment in the Docker volume, or in a folder: REKEY_DIR=<folder> before it, or run it in that folder.
#   scripts/rekey.sh token list
#   scripts/rekey.sh gatherer-config --name batch1 --url https://intake.example.com:8543
set -euo pipefail
here="$PWD"
cd "$(dirname "$0")/.."
. scripts/volume.sh
[ $# -gt 0 ] || { echo "error: which command? For example: scripts/rekey.sh token list" >&2; exit 1; }
dir="${REKEY_DIR:-${REKEY_DEPLOY:-}}"
if [ -z "$dir" ] && [ -f "$here/config/deployment.json" ]; then dir="$here"; fi
if [ -n "$dir" ]; then
  from="$(cd "$here" && realpath "$dir")"; user="$(id -u):$(id -g)"
else
  has_volume "$configvol" || { echo "error: there is no deployment yet. Run scripts/docker-up.sh first." >&2; exit 1; }
  uid="${REKEY_UID:-$(env_value REKEY_UID)}"; gid="${REKEY_GID:-$(env_value REKEY_GID)}"
  from="$configvol"; user="${uid:-1000}:${gid:-1000}"
fi
exec docker run --rm -i --user "$user" -v "$from:/deploy" rekey/intake:latest "$@"
