# Install privr from a GitHub release on Windows (PowerShell 5.1 or later).
#
#   irm https://raw.githubusercontent.com/blisspixel/privr/main/install.ps1 | iex
#
# What it does: detects the architecture, downloads the release archive and
# SHA256SUMS over HTTPS from github.com, refuses on a checksum mismatch,
# verifies the GitHub artifact attestation when an authenticated `gh` is
# available, copies privr.exe to %LOCALAPPDATA%\Programs\privr, and adds that
# directory to the user PATH once. It never asks for administrator rights and
# changes no system setting. It contacts only github.com
# (and, through `gh`, the attestation service).
#
# Environment:
#   PRIVR_VERSION         install this version (for example 0.2.0), not the latest
#   PRIVR_INSTALL_DIR     install directory (default: %LOCALAPPDATA%\Programs\privr)
#   PRIVR_NO_ATTESTATION  set to 1 to skip the optional `gh` attestation check
#   PRIVR_NO_MODIFY_PATH  set to 1 to leave the user PATH unchanged
#   PRIVR_DRY_RUN         set to 1 to print the plan and download nothing

function Install-Privr {
    [CmdletBinding()]
    param()

    $ErrorActionPreference = 'Stop'
    # Invoke-WebRequest is far slower with its progress display.
    $ProgressPreference = 'SilentlyContinue'
    $repo = 'blisspixel/privr'

    function Say([string] $message) {
        Write-Host "privr-install: $message"
    }

    # Windows PowerShell 5.1 may not offer TLS 1.2 by default.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $arch = $null
    try {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {
        $arch = $env:PROCESSOR_ARCHITEW6432
        if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
    }
    switch -regex ($arch) {
        '^(X64|AMD64)$' { $target = 'x86_64-pc-windows-msvc' }
        '^(Arm64|ARM64)$' { $target = 'aarch64-pc-windows-msvc' }
        default { throw "no release is published for architecture '$arch'; build from source (docs/INSTALL.md)" }
    }

    $installDir = $env:PRIVR_INSTALL_DIR
    if (-not $installDir) {
        if (-not $env:LOCALAPPDATA) { throw 'LOCALAPPDATA is not set' }
        $installDir = Join-Path $env:LOCALAPPDATA 'Programs\privr'
    }

    $version = $env:PRIVR_VERSION
    if ($version) {
        $version = $version.TrimStart('v')
    } else {
        # This page redirects to the latest release. Unlike the API, it has no
        # small hourly limit shared by everyone behind one address.
        $response = (Invoke-WebRequest -UseBasicParsing -Method Head -Uri "https://github.com/$repo/releases/latest").BaseResponse
        # Windows PowerShell and PowerShell 7 name the final address differently.
        $final = if ($response.ResponseUri) { $response.ResponseUri } else { $response.RequestMessage.RequestUri }
        $version = ([string] $final -split '/')[-1].TrimStart('v')
    }
    if ($version -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') {
        throw "'$version' is not a release version (MAJOR.MINOR.PATCH)"
    }

    $name = "privr-$version-$target"
    $archive = "$name.zip"
    $base = "https://github.com/$repo/releases/download/v$version"
    $exe = Join-Path $installDir 'privr.exe'

    Say "privr $version for $target"
    Say "archive:  $base/$archive"
    Say "checksum: $base/SHA256SUMS"
    Say "install:  $exe"
    if ($env:PRIVR_DRY_RUN -eq '1') {
        Say 'dry run: nothing was downloaded or installed'
        return
    }

    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("privr-install-" + [System.Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        $archivePath = Join-Path $tmp $archive
        $sumsPath = Join-Path $tmp 'SHA256SUMS'
        Invoke-WebRequest -UseBasicParsing -Uri "$base/$archive" -OutFile $archivePath
        Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile $sumsPath

        $entries = @(Get-Content -LiteralPath $sumsPath | Where-Object {
            $fields = $_ -split '\s+', 2
            $fields.Count -eq 2 -and ($fields[1] -eq $archive -or $fields[1] -eq "*$archive")
        })
        if ($entries.Count -ne 1) {
            throw "SHA256SUMS does not list $archive exactly once; refusing to install"
        }
        $expected = ($entries[0] -split '\s+', 2)[0].ToLowerInvariant()
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $archivePath).Hash.ToLowerInvariant()
        if ($expected -notmatch '^[0-9a-f]{64}$' -or $actual -ne $expected) {
            throw "SHA-256 mismatch for $archive (expected $expected, got $actual); refusing to install"
        }
        Say "verified SHA-256 $actual"

        if ($env:PRIVR_NO_ATTESTATION -ne '1' -and (Get-Command gh -ErrorAction SilentlyContinue)) {
            & gh auth status *> $null
            if ($LASTEXITCODE -eq 0) {
                & gh attestation verify $archivePath --repo $repo *> $null
                if ($LASTEXITCODE -ne 0) {
                    throw "gh attestation verify failed for $archive; refusing to install (set PRIVR_NO_ATTESTATION=1 to skip this optional check)"
                }
                Say 'verified GitHub artifact attestation'
            }
        }

        $extract = Join-Path $tmp 'extract'
        Expand-Archive -LiteralPath $archivePath -DestinationPath $extract
        $new = Join-Path $extract "$name\privr.exe"
        if (-not (Test-Path -LiteralPath $new -PathType Leaf)) {
            throw 'the archive does not contain privr.exe'
        }

        New-Item -ItemType Directory -Path $installDir -Force | Out-Null
        # A running privr.exe cannot be overwritten but can be renamed.
        $old = "$exe.old"
        if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue }
        if (Test-Path -LiteralPath $exe) { Move-Item -LiteralPath $exe -Destination $old -Force }
        try {
            Copy-Item -LiteralPath $new -Destination $exe
        } catch {
            if ((Test-Path -LiteralPath $old) -and -not (Test-Path -LiteralPath $exe)) {
                Move-Item -LiteralPath $old -Destination $exe
            }
            throw
        }
        Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    $normalized = $installDir.TrimEnd('\')
    if ($env:PRIVR_NO_MODIFY_PATH -eq '1') {
        Say 'PRIVR_NO_MODIFY_PATH is set; the user PATH was not changed'
    } else {
        # Add the directory to the user PATH once, preserving unexpanded entries.
        $key = 'HKCU:\Environment'
        $userPath = (Get-Item -LiteralPath $key).GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $present = @($userPath -split ';' | Where-Object {
            $_ -and ([Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') -ieq $normalized)
        }).Count -gt 0
        if (-not $present) {
            $newPath = if ($userPath) { "$($userPath.TrimEnd(';'));$installDir" } else { $installDir }
            Set-ItemProperty -LiteralPath $key -Name 'Path' -Value $newPath -Type ExpandString
            # Setting and clearing a user variable broadcasts the change, so new
            # terminals see the updated PATH without signing out.
            [Environment]::SetEnvironmentVariable('PRIVR_INSTALL_REFRESH', '1', 'User')
            [Environment]::SetEnvironmentVariable('PRIVR_INSTALL_REFRESH', $null, 'User')
            Say "added $installDir to your user PATH"
        }
    }
    if (-not (($env:Path -split ';') | Where-Object { $_.TrimEnd('\') -ieq $normalized })) {
        $env:Path = "$env:Path;$installDir"
    }

    $installed = & $exe --version
    Say "installed $installed to $exe"
    Say "next: run 'privr' or 'privr check' (open a new terminal if 'privr' is not found)"
}

try {
    Install-Privr
} catch {
    Write-Host "privr-install: error: $($_.Exception.Message)" -ForegroundColor Red
    $global:LASTEXITCODE = 1
}
