#!/usr/bin/env bash
# desktop-wsl.sh installs this as 'credrem' beside the desktop viewer, whose "Get gatherer" runs: credrem build-gatherer --current --dir <deployment> ...
# It does that in the intake image, which has the .NET SDK and the gatherer's source, and shows the paths as they are out here.
set -euo pipefail
dir=""; args=()
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) dir="$2"; shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
fail() { echo "error: $*" >&2; exit 1; }
[ -n "$dir" ] || fail "--dir is missing."
command -v docker >/dev/null || fail "Docker isn't installed here. It builds the gatherer."
docker image inspect "${CREDREM_IMAGE:=credrem/intake:latest}" >/dev/null 2>&1 || fail "Docker isn't running, or there is no intake image yet. Run scripts/docker-up.sh in the source folder."
docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges -v "$dir:/deploy" "$CREDREM_IMAGE" "${args[@]}" --dir /deploy |
  while IFS= read -r line; do printf '%s\n' "${line//\/deploy\//$dir/}"; done
