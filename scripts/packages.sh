#!/usr/bin/env bash
# Writes docker/packages.txt again: the name, version and SHA-512 of every NuGet package that goes into the images. Run it after you change a package or its version.
# The build of an image compares what it downloads with that list, and stops when something is different. So look at 'git diff docker/packages.txt' before you commit it:
# only what you changed, and what that needs, should be in there.
set -euo pipefail
cd "$(dirname "$0")/.."
new="$(mktemp -d)"; trap 'rm -rf "$new"' EXIT
docker build --target package-list --build-arg PACKAGES=list --output "$new" .
[ -s "$new/packages.txt" ] || { echo "error: the build found no packages. The list is as it was." >&2; exit 1; }
cp "$new/packages.txt" docker/packages.txt
echo "Wrote docker/packages.txt: $(grep -c . docker/packages.txt) packages. See what changed:  git diff docker/packages.txt"
