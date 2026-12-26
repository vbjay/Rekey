# Builds a credgather with a signed config inside, so no gatherer.json has to be copied along and its settings can't be edited.
# Usage: scripts\build-gatherer.ps1 -Dir C:\credrem -Name batch1 [-Runtime win-x64] [-Out <folder>]
# The same as 'credrem build-gatherer', run from this source code. First make the config: credrem gatherer-config --dir C:\credrem --name batch1
param([Parameter(Mandatory)][string]$Dir, [string]$Name = 'default', [string]$Runtime = 'win-x64', [string]$Out)
$ErrorActionPreference = 'Stop'
$source = (Resolve-Path (Join-Path $PSScriptRoot '..')).ProviderPath
$a = 'build-gatherer', '--dir', (Resolve-Path -LiteralPath $Dir).ProviderPath, '--name', $Name, '--runtime', $Runtime, '--source', $source
if ($Out) { $a += '--out', $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out) }
dotnet run --project (Join-Path $source 'src/CredRemediation.Tool') -c Release -- @a
exit $LASTEXITCODE
