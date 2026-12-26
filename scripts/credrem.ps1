# Runs any credrem command from the intake image against the deployment folder (default: current folder).
#   scripts\credrem.ps1 gatherer-config --name batch1 --url https://intake.example.com:8443
param([Parameter(Mandatory = $true)][string]$Command, [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest)
$dir = if ($env:CREDREM_DEPLOY) { $env:CREDREM_DEPLOY } else { (Get-Location).Path }
docker run --rm -i -v "${dir}:/deploy" credrem/intake:latest $Command --dir /deploy @Rest
