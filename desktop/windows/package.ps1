# Build the Windows desktop preview and zip it with the CLI it drives.
#
#   package.ps1 -Cli <privr.exe> -Version <x.y.z> -Output <folder>
#
# The archive is unsigned and needs the .NET 11 Desktop Runtime.
param(
    [Parameter(Mandatory)][string]$Cli,
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$Output
)
$ErrorActionPreference = 'Stop'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = 'true'
$Cli = (Resolve-Path $Cli).Path
New-Item -ItemType Directory -Force $Output | Out-Null
$Output = (Resolve-Path $Output).Path
$name = "privr-desktop-$Version-x86_64-pc-windows-msvc"
$folder = Join-Path $Output $name
New-Item -ItemType Directory $folder | Out-Null
Push-Location $PSScriptRoot
try {
    dotnet build --configuration Release "-p:Version=$Version"
    if ($LASTEXITCODE) { throw "dotnet build exited with $LASTEXITCODE" }
    foreach ($file in 'Privr.Preview.exe', 'Privr.Preview.dll', 'Privr.Preview.deps.json', 'Privr.Preview.runtimeconfig.json') {
        Copy-Item "bin/Release/net11.0-windows/$file" $folder
    }
}
finally { Pop-Location }
Copy-Item $Cli (Join-Path $folder 'privr.exe')
Copy-Item (Join-Path $PSScriptRoot '../../LICENSE') $folder
$test = Start-Process "$folder/Privr.Preview.exe" -ArgumentList '--self-test' -WindowStyle Hidden -PassThru
$null = $test.Handle
if (!$test.WaitForExit(60000)) { throw 'The desktop self-test timed out' }
if ($test.ExitCode) { throw "The desktop self-test exited with $($test.ExitCode)" }
Push-Location $Output
try {
    & "$env:SystemRoot\System32\tar.exe" -a -c -f "$name.zip" $name
    if ($LASTEXITCODE) { throw "tar exited with $LASTEXITCODE" }
}
finally { Pop-Location }
"$Output/$name.zip"
