$ErrorActionPreference = 'Stop'

$source = Join-Path $PSScriptRoot 'portdog.exe'
$destination = Join-Path $env:LOCALAPPDATA 'Programs\Portdog'
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
    throw 'portdog.exe must be beside install.ps1.'
}

New-Item -ItemType Directory -Force -Path $destination | Out-Null
Copy-Item -LiteralPath $source -Destination (Join-Path $destination 'portdog.exe') -Force

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$entries = @($userPath -split ';' | Where-Object { $_ })
$present = $entries | Where-Object { $_.TrimEnd('\') -ieq $destination.TrimEnd('\') }
if (-not $present) {
    [Environment]::SetEnvironmentVariable('Path', (($entries + $destination) -join ';'), 'User')
}
if (-not (($env:Path -split ';') | Where-Object { $_.TrimEnd('\') -ieq $destination.TrimEnd('\') })) {
    $env:Path = "$env:Path;$destination"
}
Write-Host 'Portdog installed. Run portdog in this terminal.'
