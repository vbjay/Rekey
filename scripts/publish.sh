#!/usr/bin/env sh
# Builds self-contained single-file programs: each has .NET, its DLLs and other files inside, and needs nothing beside it.
# Always compiles everything again. Once all three programs are built, the dist folder is emptied, other platforms too, and they go in.
# A folder elsewhere is not emptied: only the programs in it are replaced.
# Beside each program goes its SBOM, the list of every package inside: rekey-scan.cdx.json and so on (CycloneDX).
# Usage: scripts/publish.sh [win-x64|linux-x64|osx-arm64] [outdir]
#   -> outdir/rekey-scan(.exe), outdir/rekey(.exe) and outdir/rekey-desktop(.exe)
set -eu
export AVALONIA_TELEMETRY_OPTOUT=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
cd "$(dirname "$0")/.."
RID="${1:-win-x64}"; OUT="${2:-dist/$RID}"
fresh=src/Rekey.Tool/obj/publish-all; rm -rf src/Rekey.Tool/obj/publish-all
for p in Gatherer Tool Desktop; do
  dotnet restore "src/Rekey.$p" -r "$RID" -v quiet
  dotnet clean "src/Rekey.$p" -c Release -r "$RID" -v quiet --nologo
  dotnet publish "src/Rekey.$p" -c Release -r "$RID" --self-contained \
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=none -o "$fresh"
done
case "$RID" in win-*) x=.exe ;; *) x= ;; esac
sbom() { dotnet run scripts/sbom.cs -- "src/Rekey.$1/obj/Release/net10.0/$RID/$2.deps.json" "$fresh/$2$x" "$fresh/$2.cdx.json"; }
sbom Gatherer rekey-scan; sbom Tool rekey; sbom Desktop rekey-desktop
case "$OUT" in
  *..*) ;;
  dist | dist/* | ./dist | ./dist/* | "$PWD"/dist | "$PWD"/dist/*)
    # Moved out first, and back if one is in use (Windows): never half of it gone. The folder itself stays, since a window may have it open.
    old=src/Rekey.Tool/obj/old-dist
    rm -rf src/Rekey.Tool/obj/old-dist; mkdir -p "$old" dist
    for f in dist/* dist/.[!.]*; do
      [ -e "$f" ] || continue
      mv "$f" "$old/" && continue
      for b in "$old"/* "$old"/.[!.]*; do [ ! -e "$b" ] || mv "$b" dist/; done
      echo "dist can't be emptied, so it is unchanged: something in it is open or running. Close it and publish again." >&2
      exit 1
    done
    rm -rf src/Rekey.Tool/obj/old-dist ;;
esac
mkdir -p "$OUT"
set -- "rekey-scan$x" "rekey$x" "rekey-desktop$x"
for f in "$@" rekey-scan.cdx.json rekey.cdx.json rekey-desktop.cdx.json; do cp -f "$fresh/$f" "$OUT/$f"; done
rm -rf src/Rekey.Tool/obj/publish-all
(cd "$OUT" && sha256sum "$@")
