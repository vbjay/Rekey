#!/usr/bin/env sh
# Builds self-contained single-file programs: each has .NET, its DLLs and other files inside, and needs nothing beside it.
# Usage: scripts/publish.sh [win-x64|linux-x64|osx-arm64] [outdir]
#   -> outdir/credgather(.exe), outdir/credrem(.exe) and outdir/credrem-desktop(.exe)
set -eu
export AVALONIA_TELEMETRY_OPTOUT=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
cd "$(dirname "$0")/.."
RID="${1:-win-x64}"; OUT="${2:-dist/$RID}"
for p in Gatherer Tool Desktop; do
  dotnet publish "src/CredRemediation.$p" -c Release -r "$RID" --self-contained \
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=none -o "$OUT"
done
sha256sum "$OUT"/credgather* "$OUT"/credrem* 2>/dev/null | grep -v "\.pdb" || true
