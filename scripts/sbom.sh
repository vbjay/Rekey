#!/usr/bin/env bash
# Writes an SBOM (list of every package inside, as CycloneDX JSON) of each Docker image to the sbom folder: Rekey's own, and the ones it uses.
# docker-up.sh, desktop-wsl.sh and demo.sh do this for the images they use. An image that has its SBOM already is skipped.
# Usage: scripts/sbom.sh              every image of Rekey that is on this computer
#        scripts/sbom.sh <image>...   only these
set -euo pipefail
cd "$(dirname "$0")/.."
if [ $# = 0 ]; then
  # shellcheck disable=SC2046
  set -- $(docker compose --profile '*' config --images | sort -u) $(sed -n 's/^FROM \([^ ]*:[^ ]*\).*/\1/p' Dockerfile | sort -u)
fi
mkdir -p sbom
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
  else
    echo "No new SBOM of $image; the reason is above. Everything else goes on." >&2; rc=1
  fi
done
exit "$rc"
