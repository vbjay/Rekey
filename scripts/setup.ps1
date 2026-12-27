# Runs 'credrem setup' from the intake image, so this computer needs only Docker. Again later, it changes what you give and keeps the rest.
# Usage: scripts\setup.ps1 --public-host intake.example.com                       for the deployment in the Docker volume
#        scripts\setup.ps1 -Dir C:\credrem --public-host intake.example.com       for one in a folder
param([string]$Dir, [Parameter(ValueFromRemainingArguments = $true)] [string[]]$SetupArgs)
$ErrorActionPreference = 'Stop'
if ($Dir -like '--*') { $SetupArgs = @($Dir) + @($SetupArgs | Where-Object { $_ }); $Dir = '' }
$project = if ($env:COMPOSE_PROJECT_NAME) { $env:COMPOSE_PROJECT_NAME } else { 'credrem' }

function Add-DatabaseVolume { # for a folder, whose keys outlive 'docker compose down -v': that doesn't delete this one
  docker volume inspect "${project}_pgdata" *> $null
  if ($LASTEXITCODE -ne 0) { docker volume create "${project}_pgdata" | Out-Null }
}

if (-not $Dir) {
  Push-Location (Split-Path $PSScriptRoot)
  try {
    docker compose run --rm --no-deps setup setup @SetupArgs
    if ($LASTEXITCODE -ne 0) { throw 'Setup failed; the reason is above.' }
    # Compose needs the ports before it starts, so they are also in .env here. Lines you added stay.
    $new = @(docker compose run --rm -T --no-deps --entrypoint cat setup /deploy/.env | Where-Object { $_ -match '=' })
    $old = if (Test-Path .env) { @(Get-Content .env | Where-Object { $_ -match '=' }) } else { @() }
    if ($old -match '^INTAKE_GUI=') { $new = @($new | Where-Object { $_ -notmatch '^INTAKE_GUI=' }) }
    $names = $new | ForEach-Object { ($_ -split '=')[0] }
    $lines = @("# Settings of the deployment in the Docker volume ${project}_config, written by scripts/docker-up.sh and scripts/setup.sh. No secrets.") + $new + @($old | Where-Object { ($_ -split '=')[0] -notin $names })
    [IO.File]::WriteAllText((Join-Path $PWD '.env'), ($lines -join "`n") + "`n")
    Write-Host "Then, in ${PWD}: docker compose up -d --force-recreate; docker compose exec intake get-viewer"
  } finally { Pop-Location }
  return
}

New-Item -ItemType Directory -Force -Path $Dir | Out-Null
$full = (Resolve-Path $Dir).Path
docker run --rm -it -v "${full}:/deploy" credrem/intake:latest setup --dir /deploy --mode docker @SetupArgs
if ($LASTEXITCODE -ne 0) { throw 'Setup failed; the reason is above.' }
if (Select-String -Path (Join-Path $full '.env') -Pattern '^DB_REPLICAS=1' -Quiet) { Add-DatabaseVolume }
# Only you, Administrators (S-1-5-32-544) and SYSTEM (S-1-5-18) can open the deployment's folders.
foreach ($d in 'secrets','keys','tls','config','inbox','data','gatherers','viewers','run') {
  icacls (Join-Path $full $d) /inheritance:r /grant:r "$($env:USERDOMAIN)\$($env:USERNAME):(OI)(CI)F" '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Could not lock $d. Run this again as administrator." }
}
Write-Host "Then: cd $full; docker compose up -d; docker compose exec intake get-viewer"
