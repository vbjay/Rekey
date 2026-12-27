# Runs any credrem command from the intake image against the deployment in the Docker volume, or in a folder: set $env:CREDREM_DIR, or run it in that folder.
#   scripts\credrem.ps1 token list
#   scripts\credrem.ps1 gatherer-config --name batch1 --url https://intake.example.com:8543
param([Parameter(Mandatory = $true)][string]$Command, [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest)
$from = if ($env:CREDREM_DIR) { $env:CREDREM_DIR } elseif ($env:CREDREM_DEPLOY) { $env:CREDREM_DEPLOY } elseif (Test-Path config/deployment.json) { (Get-Location).Path }
$user = @()
if (-not $from) {
  $from = "$(if ($env:COMPOSE_PROJECT_NAME) { $env:COMPOSE_PROJECT_NAME } else { 'credrem' })_config"
  docker volume inspect $from *> $null
  if ($LASTEXITCODE -ne 0) { throw 'There is no deployment yet. Run scripts\setup.ps1 first.' }
  $user = '--user', '1000:1000'
}
docker run --rm -i @user -v "${from}:/deploy" credrem/intake:latest $Command @Rest
