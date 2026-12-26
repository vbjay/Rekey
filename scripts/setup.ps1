# Runs 'credrem setup' from the intake image, so the deployment machine needs only Docker.
# Usage: scripts\setup.ps1 -Dir C:\credrem -- --provider Postgres --public-host intake.example.com
param([string]$Dir = '.', [Parameter(ValueFromRemainingArguments = $true)] [string[]]$SetupArgs)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
$full = (Resolve-Path $Dir).Path
docker run --rm -it -v "${full}:/deploy" credrem/intake:latest setup --dir /deploy --mode docker @SetupArgs
if (Select-String -Path (Join-Path $full '.env') -Pattern 'COMPOSE_PROFILES=postgres' -Quiet) {
  docker volume inspect credrem_pgdata *> $null
  if ($LASTEXITCODE -ne 0) { docker volume create credrem_pgdata | Out-Null }
}
# Only you, Administrators (S-1-5-32-544) and SYSTEM (S-1-5-18) can open the deployment's folders.
foreach ($d in 'secrets','keys','tls','config','inbox','data','gatherers') {
  icacls (Join-Path $full $d) /inheritance:r /grant:r "$($env:USERDOMAIN)\$($env:USERNAME):(OI)(CI)F" '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Could not lock $d. Run this again as administrator." }
}
Write-Host "Then: cd $full; docker compose up -d; docker compose exec intake get-viewer"
