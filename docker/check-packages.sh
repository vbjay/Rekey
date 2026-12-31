#!/bin/sh
# Runs in the Dockerfile after each 'dotnet restore', before anything in the packages can run: compares what NuGet downloaded with docker/packages.txt.
# That file has the name, version and SHA-512 of every package, so a package that was swapped on the way or at NuGet, or a new one that came along unnoticed, stops the build.
# The packages that belong to the .NET SDK get a new version whenever the SDK image does, so they can't be in the list. They are shown. NuGet itself checks their signatures.
# Usage: check-packages.sh <folder with the packages>       With PACKAGES=list it checks nothing: it only collects, for scripts/packages.sh
set -eu
known=/packages.txt; found=/packages.found
of_sdk() { case "$1" in microsoft.netcore.app.* | microsoft.aspnetcore.app.* | microsoft.windowsdesktop.app.* | microsoft.net.illink.* | runtime.*.microsoft.dotnet.ilcompiler) return 0 ;; esac; return 1; }
bad=0; count=0; sdk=""
for f in "$1"/*/*/*.nupkg.sha512; do
  [ -f "$f" ] || { echo "error: there are no packages in $1." >&2; exit 1; }
  version="$(dirname "$f")"; name="$(basename "$(dirname "$version")")"; version="$(basename "$version")"
  if of_sdk "$name"; then sdk="$sdk $name/$version"; continue; fi
  count=$((count + 1)); line="$name $version $(cat "$f")"
  printf '%s\n' "$line" >> "$found"
  if [ "${PACKAGES:-}" = list ] || grep -qxF "$line" "$known"; then continue; fi
  bad=$((bad + 1))
  if grep -qF "$name $version " "$known"; then echo "error: $name $version is NOT the file that is in docker/packages.txt. Someone may have replaced it: don't use it before you know why." >&2
  else echo "error: $name $version isn't in docker/packages.txt." >&2; fi
done
if [ -n "$sdk" ]; then echo "Of the .NET SDK, not in the list:$sdk"; fi
if [ "$bad" != 0 ]; then echo "If you changed the packages yourself: scripts/packages.sh writes the list again. Look at what 'git diff' shows then." >&2; exit 1; fi
echo "$count packages checked."
