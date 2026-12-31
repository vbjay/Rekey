#!/usr/bin/env bash
# Writes an SBOM (list of every package inside, as CycloneDX JSON) of each Docker image to the sbom folder: Rekey's own, and the ones it uses.
# docker-up.sh, desktop-wsl.sh and demo.sh do this for the images they use. An image that has its SBOM already is skipped.
# And of the interactive diagram (docker-diagram.py --html), which has one library in it.
# sbom/images.log keeps which version (digest) of each image from others was used from when.
# Usage: scripts/sbom.sh              every image of Rekey that is on this computer
#        scripts/sbom.sh <image>...   only these
#        scripts/sbom.sh --check      look the packages in all the SBOMs up in the list of known vulnerabilities. That list is downloaded; nothing is sent out
set -euo pipefail
cd "$(dirname "$0")/.."
check() {
  local grype=anchore/grype:latest known="${XDG_CACHE_HOME:-$HOME/.cache}/rekey/grype" f fixable=0 rc=0
  compgen -G 'sbom/*.cdx.json' >/dev/null || { echo "error: there are no SBOMs in the sbom folder. scripts/sbom.sh makes them." >&2; exit 1; }
  mkdir -p "$known"
  run_grype() { docker run --rm --read-only --tmpfs /tmp:mode=1777 --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" -e HOME=/tmp -e TMPDIR=/known -e GRYPE_CHECK_FOR_APP_UPDATE=false -e GRYPE_DB_CACHE_DIR=/known "$@"; }
  docker pull -q "$grype" >/dev/null || echo "Couldn't look for a newer $grype. Going on with the one that is here." >&2
  echo "Getting the list of known vulnerabilities (large the first time)..."
  # The part with internet access doesn't see the SBOMs, and the part that reads them has no network.
  run_grype -v "$known:/known" "$grype" db update -q || echo "That didn't work (offline?). Going on with the list of last time." >&2
  for f in sbom/*.cdx.json; do
    echo; echo "== $(basename "$f" .cdx.json)"
    run_grype --network none -e GRYPE_DB_AUTO_UPDATE=false -e GRYPE_DB_VALIDATE_AGE=false -v "$known:/known" -v "$PWD/sbom:/sbom:ro" "$grype" "sbom:/$f" --only-fixed --fail-on high -q || {
      rc=$?; if [ "$rc" != 2 ]; then echo "error: this one couldn't be checked." >&2; exit 1; fi; fixable=$((fixable + 1)); }
  done
  echo
  if [ "$fixable" = 0 ]; then echo "Nothing serious that a newer version would fix."; return; fi
  echo "$fixable of these have a high or critical one that a newer version fixes. For images from others: scripts/docker-up.sh gets the newest. For a NuGet package: raise its version, then scripts/packages.sh."
  exit 2
}
if [ "${1:-}" = --check ]; then check; exit; fi
if [ $# = 0 ]; then
  # shellcheck disable=SC2046
  set -- $(docker compose --profile '*' config --images | sort -u) $(sed -n 's/^FROM \([^ ]*:[^ ]*\).*/\1/p' Dockerfile | sort -u)
fi
mkdir -p sbom
cp scripts/diagram/cytoscape.cdx.json sbom/docker-map.cdx.json
new="$(mktemp -d)"; trap 'rm -rf "$new"' EXIT
rc=0
for image; do
  id="$(docker image inspect --format '{{.Id}}' "$image" 2>/dev/null)" || continue # not on this computer
  # Seq and PostgreSQL are fetched as the latest: their digest in the registry says which one this is.
  digest="$(docker image inspect --format '{{join .RepoDigests "\n"}}' "$image" | sed -n 's/^[^@]*@//p' | head -n 1)"
  file="sbom/$(sed 's/:latest$//; s/[^A-Za-z0-9.-]/-/g' <<< "$image").cdx.json"
  if grep -qsF "\"${digest:-$id}\"" "$file"; then continue; fi
  echo "Writing $file..."
  if docker build -q --build-arg "IMAGE=$image" --build-arg "NAME=$image" --build-arg "ID=${digest:-$id}" --output "$new" - < docker/sbom.Dockerfile >/dev/null; then
    mv "$new/sbom.cdx.json" "$file"
    case "$image" in rekey/*) ;; *) echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $image ${digest:-$id}" >> sbom/images.log ;; esac
  else
    echo "No new SBOM of $image; the reason is above. Everything else goes on." >&2; rc=1
  fi
done
exit "$rc"
