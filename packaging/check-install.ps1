# CI only: runs the one-line installer that README.md documents, with this
# commit's script, then looks for privr from new shells of each kind.
param([Parameter(Mandatory)][string]$Latest)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$older = '0.18.0'
$oneLiner = (Get-Content README.md | Where-Object { $_ -match '^irm .*install\.ps1' } | Select-Object -First 1).Replace('/main/', "/$env:COMMIT/")
if (!$oneLiner.Contains("/$env:COMMIT/install.ps1")) { throw 'README.md has no one-line installer' }
Write-Output "one-liner: $oneLiner"
$directory = "$env:LOCALAPPDATA\Programs\privr"
$env:PRIVR_NO_ATTESTATION = '1'

function Get-UserPath { (Get-Item HKCU:\Environment).GetValue('Path', '', 'DoNotExpandEnvironmentNames') }
function Install([string]$Shell) {
    & $Shell -NoProfile -Command $oneLiner
}
# A new terminal takes PATH from the registry, not from this process.
function Invoke-Terminal([string]$Shell, [string]$Command) {
    $saved = $env:Path
    $shellPath = (Get-Command $Shell).Source
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
    try {
        if ($Shell -eq 'cmd') { & $shellPath /d /c $Command } else { & $shellPath -NoProfile -Command $Command }
    } finally { $env:Path = $saved }
}
function Assert-Version([string]$Version) {
    foreach ($shell in 'cmd', 'powershell', 'pwsh') {
        $reported = Invoke-Terminal $shell 'privr --version'
        if ($reported -ne "privr $Version") { throw "$shell reported '$reported', expected 'privr $Version'" }
        Write-Output "$shell finds $reported"
    }
}

$before = Get-UserPath
$env:PRIVR_DRY_RUN = '1'
Install pwsh
$env:PRIVR_DRY_RUN = ''
$env:PRIVR_NO_MODIFY_PATH = '1'
if (Test-Path $directory) { throw 'The dry run installed something' }
Install pwsh
$env:PRIVR_NO_MODIFY_PATH = ''
if ((Get-UserPath) -ne $before) { throw 'PRIVR_NO_MODIFY_PATH=1 was ignored' }

# The same terminal finds privr at once; later ones do too; once is enough.
$here = & powershell -NoProfile -Command "$oneLiner; privr --version"
if ($here[-1] -ne "privr $Latest") { throw "The installing terminal reported '$($here[-1])'" }
Assert-Version $Latest
$first = Get-UserPath
Install pwsh
if ((Get-UserPath) -ne $first) { throw 'The second run changed the user PATH' }
if (@($first -split ';' | Where-Object { $_ -eq $directory }).Count -ne 1) { throw 'The directory is not on the user PATH once' }

$env:PRIVR_VERSION = $older
Install powershell
$env:PRIVR_VERSION = ''
Assert-Version $older
# Test this commit's updater, not the published one.
Copy-Item $env:OLDER_BUILD "$directory\privr.exe" -Force
Assert-Version $older
Invoke-Terminal pwsh 'privr update --yes'
Assert-Version $Latest

# Uninstall as docs/INSTALL.md says.
Remove-Item "$env:LOCALAPPDATA\Programs\privr" -Recurse
Set-ItemProperty HKCU:\Environment -Name Path -Value $before -Type ExpandString
Invoke-Terminal cmd 'where privr'
if ($LASTEXITCODE -eq 0) { throw 'privr is still found' }
exit 0
