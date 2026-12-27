# Builds self-contained single-file programs: each has .NET, its DLLs and other files inside, and needs nothing beside it.
# Usage: scripts\publish.ps1 [-Runtime win-x64] [-Out dist\win-x64]   -> credgather.exe, credrem.exe and credrem-desktop.exe
param([string]$Runtime = 'win-x64', [string]$Out = "dist\$Runtime")
$env:AVALONIA_TELEMETRY_OPTOUT = '1'; $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
foreach ($p in 'Gatherer', 'Tool', 'Desktop') {
  dotnet publish "src/CredRemediation.$p" -c Release -r $Runtime --self-contained `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=none -o $Out
}
Get-ChildItem $Out -Filter 'cred*' | ForEach-Object { '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name }
Write-Host "Copy credgather.exe and a gatherer config to each server; check the exe's hash there before running it."
