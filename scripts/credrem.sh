#!/usr/bin/env sh
# Runs any credrem command from the intake image against the deployment folder (default: current folder), as you.
#   scripts/credrem.sh gatherer-config --name batch1 --url https://intake.example.com:8443
#   scripts/credrem.sh token list
set -eu
DIR="${CREDREM_DEPLOY:-$(pwd)}"
cmd="$1"; shift
docker run --rm -i --user "$(id -u):$(id -g)" -v "$DIR:/deploy" credrem/intake:latest "$cmd" --dir /deploy "$@"
