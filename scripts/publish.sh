#!/usr/bin/env sh
# Builds self-contained single-file programs: each has .NET, its DLLs and other files inside, and needs nothing beside it.
# Always compiles everything again. Once all three programs are built, the dist folder is emptied, other platforms too, and they go in.
# A folder elsewhere is not emptied: only the programs in it are replaced.
# Usage: scripts/publish.sh [win-x64|linux-x64|osx-arm64] [outdir]
#   -> outdir/credgather(.exe), outdir/credrem(.exe) and outdir/credrem-desktop(.exe)
set -eu
export AVALONIA_TELEMETRY_OPTOUT=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
cd "$(dirname "$0")/.."
RID="${1:-win-x64}"; OUT="${2:-dist/$RID}"
fresh=src/CredRemediation.Tool/obj/publish-all; rm -rf src/CredRemediation.Tool/obj/publish-all
for p in Gatherer Tool Desktop; do
  dotnet restore "src/CredRemediation.$p" -r "$RID" -v quiet
  dotnet clean "src/CredRemediation.$p" -c Release -r "$RID" -v quiet --nologo
  dotnet publish "src/CredRemediation.$p" -c Release -r "$RID" --self-contained \
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=none -o "$fresh"
done
case "$OUT" in
  *..*) ;;
  dist | dist/* | ./dist | ./dist/* | "$PWD"/dist | "$PWD"/dist/*)
    # Moved out first, and back if one is in use (Windows): never half of it gone. The folder itself stays, since a window may have it open.
    old=src/CredRemediation.Tool/obj/old-dist
    rm -rf src/CredRemediation.Tool/obj/old-dist; mkdir -p "$old" dist
    for f in dist/* dist/.[!.]*; do
      [ -e "$f" ] || continue
      mv "$f" "$old/" && continue
      for b in "$old"/* "$old"/.[!.]*; do [ ! -e "$b" ] || mv "$b" dist/; done
      echo "dist can't be emptied, so it is unchanged: something in it is open or running. Close it and publish again." >&2
      exit 1
    done
    rm -rf src/CredRemediation.Tool/obj/old-dist ;;
esac
mkdir -p "$OUT"
case "$RID" in win-*) x=.exe ;; *) x= ;; esac
set -- "credgather$x" "credrem$x" "credrem-desktop$x"
for f; do cp -f "$fresh/$f" "$OUT/$f"; done
rm -rf src/CredRemediation.Tool/obj/publish-all
(cd "$OUT" && sha256sum "$@")
