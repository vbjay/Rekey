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
# Lock the secrets and keys folders to the current user.
foreach ($d in 'secrets','keys','tls') { icacls (Join-Path $full $d) /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" | Out-Null }
Write-Host "Then: cd $full; docker compose up -d"
