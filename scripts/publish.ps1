# Builds self-contained single-file programs: each has .NET, its DLLs and other files inside, and needs nothing beside it.
# Always compiles everything again. Once all three programs are built, the dist folder is emptied, other platforms too, and they go in.
# A folder elsewhere is not emptied: only the programs in it are replaced.
# Usage: scripts\publish.ps1 [-Runtime win-x64] [-Out dist\win-x64]   -> credgather.exe, credrem.exe and credrem-desktop.exe
param([string]$Runtime = 'win-x64', [string]$Out = "dist\$Runtime")
$env:AVALONIA_TELEMETRY_OPTOUT = '1'; $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
$fresh = 'src\CredRemediation.Tool\obj\publish-all'
if (Test-Path $fresh) { Remove-Item $fresh -Recurse -Force }
foreach ($p in 'Gatherer', 'Tool', 'Desktop') {
  dotnet restore "src/CredRemediation.$p" -r $Runtime -v quiet
  if ($LASTEXITCODE) { throw "Restoring $p failed. $Out is unchanged." }
  dotnet clean "src/CredRemediation.$p" -c Release -r $Runtime -v quiet --nologo
  if ($LASTEXITCODE) { throw "Cleaning $p failed. $Out is unchanged." }
  dotnet publish "src/CredRemediation.$p" -c Release -r $Runtime --self-contained `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=none -o $fresh
  if ($LASTEXITCODE) { throw "Building $p failed. $Out is unchanged." }
}
$dist = Join-Path $PWD.ProviderPath 'dist'
if ((Test-Path $dist) -and ("$([IO.Path]::GetFullPath($Out, $PWD.ProviderPath))\").StartsWith("$dist\", 'OrdinalIgnoreCase')) {
  # Moved out first, and back if one is in use, such as a running program: never half of it gone. The folder itself stays, since a window may have it open.
  $old = Join-Path $PWD.ProviderPath 'src\CredRemediation.Tool\obj\old-dist'
  if (Test-Path $old) { Remove-Item $old -Recurse -Force }
  New-Item -ItemType Directory $old | Out-Null
  try { Get-ChildItem $dist -Force | ForEach-Object { $_.MoveTo((Join-Path $old $_.Name)) } }
  catch {
    $why = $_.Exception.InnerException.Message
    Get-ChildItem $old -Force | ForEach-Object { $_.MoveTo((Join-Path $dist $_.Name)) }
    throw "dist can't be emptied, so it is unchanged: something in it is open or running. Close it and publish again. $why"
  }
  Remove-Item $old -Recurse -Force
}
New-Item -ItemType Directory -Force $Out | Out-Null
Copy-Item "$fresh\cred*" $Out -Include 'credgather', 'credrem', 'credrem-desktop', '*.exe' -Force
Remove-Item $fresh -Recurse -Force
Get-ChildItem $Out -File | Where-Object Name -Match '^cred(gather|rem|rem-desktop)(\.exe)?$' | ForEach-Object { '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name }
Write-Host "Copy credgather.exe and a gatherer config to each server; check the exe's hash there before running it."
