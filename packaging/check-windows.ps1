# CI only: checks a copy of privr that Scoop or WinGet installed, including that
# `privr update` from this commit refuses to replace it.
param(
    [Parameter(Mandatory)][ValidateSet('Scoop', 'WinGet')][string]$Manager,
    [Parameter(Mandatory)][IO.FileInfo]$Installed
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$command = (Get-Command privr).Source
Write-Output "PATH has $command; installed at $($Installed.FullName)"
$version = (Get-Content bucket/privr.json -Raw | ConvertFrom-Json).version
$reported = privr --version
if ($reported -ne "privr $version") { throw "Reported '$reported', expected 'privr $version'" }
privr check
Write-Output "privr check exited $LASTEXITCODE"
if ($LASTEXITCODE -notin 0, 1, 3) { throw 'privr check failed' }

# The published release may predate this commit, so put this build in its place.
$built = 'target/debug/privr.exe'
$backup = Join-Path $env:RUNNER_TEMP 'published-privr.exe'
Copy-Item $Installed.FullName $backup -Force
Copy-Item $built $Installed.FullName -Force
$message = (privr update --yes 2>&1) -join "`n"
$code = $LASTEXITCODE
Write-Output $message
if ($code -ne 5) { throw "privr update exited $code, expected 5" }
if (!$message.Contains("$Manager installed this copy")) { throw 'The refusal does not name the package manager' }
if ((Get-FileHash $built).Hash -ne (Get-FileHash $Installed.FullName).Hash) { throw 'privr update changed the installed file' }
Copy-Item $backup $Installed.FullName -Force
exit 0
