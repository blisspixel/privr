#!/usr/bin/env bash
# Writes the Homebrew formula, the Scoop manifest and the WinGet manifests for
# one published release, from that release's SHA256SUMS. Edit this script, not
# the files it writes; CI regenerates them and fails on any difference.
#
#   packaging/generate.sh 0.19.0
set -euo pipefail

version="${1:-}"
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || {
    echo "usage: packaging/generate.sh MAJOR.MINOR.PATCH" >&2
    exit 2
}
cd "$(dirname "${BASH_SOURCE[0]}")/.."

repo="https://github.com/blisspixel/privr"
base="$repo/releases/download/v$version"
summary="Privacy-first settings audit, drift detection, remediation and rollback"
sums="$(curl --fail --silent --show-error --location --proto '=https' --retry 3 "$base/SHA256SUMS")"

# The checksum for a target's archive, which must be listed exactly once.
sum() {
    local name="privr-$version-$1" found
    found="$(awk -v name="$name" '$2 == name || $2 == "*" name { print $1 }' <<< "$sums")"
    [[ "$found" =~ ^[0-9a-f]{64}$ ]] || {
        echo "SHA256SUMS does not list $name exactly once" >&2
        exit 1
    }
    echo "$found"
}

mac_arm="$(sum aarch64-apple-darwin.tar.gz)"
mac_x64="$(sum x86_64-apple-darwin.tar.gz)"
linux_arm="$(sum aarch64-unknown-linux-musl.tar.gz)"
linux_x64="$(sum x86_64-unknown-linux-musl.tar.gz)"
win_arm="$(sum aarch64-pc-windows-msvc.zip)"
win_x64="$(sum x86_64-pc-windows-msvc.zip)"

mkdir -p Formula bucket packaging/winget

cat > Formula/privr.rb << EOF
# Written by packaging/generate.sh. Do not edit by hand.
class Privr < Formula
  desc "$summary"
  homepage "$repo"
  version "$version"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "$base/privr-$version-aarch64-apple-darwin.tar.gz"
      sha256 "$mac_arm"
    end
    on_intel do
      url "$base/privr-$version-x86_64-apple-darwin.tar.gz"
      sha256 "$mac_x64"
    end
  end

  on_linux do
    on_arm do
      url "$base/privr-$version-aarch64-unknown-linux-musl.tar.gz"
      sha256 "$linux_arm"
    end
    on_intel do
      url "$base/privr-$version-x86_64-unknown-linux-musl.tar.gz"
      sha256 "$linux_x64"
    end
  end

  def install
    bin.install "privr"
    man1.install "privr.1"
    generate_completions_from_executable(bin/"privr", "completions")
  end

  test do
    assert_equal "privr #{version}", shell_output("#{bin}/privr --version").strip
  end
end
EOF

cat > bucket/privr.json << EOF
{
    "##": "Written by packaging/generate.sh. Do not edit by hand.",
    "version": "$version",
    "description": "$summary",
    "homepage": "$repo",
    "license": "Apache-2.0",
    "architecture": {
        "64bit": {
            "url": "$base/privr-$version-x86_64-pc-windows-msvc.zip",
            "hash": "$win_x64",
            "extract_dir": "privr-$version-x86_64-pc-windows-msvc"
        },
        "arm64": {
            "url": "$base/privr-$version-aarch64-pc-windows-msvc.zip",
            "hash": "$win_arm",
            "extract_dir": "privr-$version-aarch64-pc-windows-msvc"
        }
    },
    "bin": "privr.exe"
}
EOF

# ${name^^} needs a newer bash than macOS has.
upper() {
    printf '%s' "$1" | tr 'a-f' 'A-F'
}

# One WinGet file: its kind, then its body on standard input.
winget() {
    local kind="$1" file="packaging/winget/blisspixel.privr$2.yaml"
    {
        echo "# Written by packaging/generate.sh. Do not edit by hand."
        echo "# yaml-language-server: \$schema=https://aka.ms/winget-manifest.$kind.1.28.0.schema.json"
        echo
        echo "PackageIdentifier: blisspixel.privr"
        echo "PackageVersion: $version"
        cat
        echo "ManifestType: $kind"
        echo "ManifestVersion: 1.28.0"
    } > "$file"
}

winget version "" << EOF
DefaultLocale: en-US
EOF

winget defaultLocale .locale.en-US << EOF
PackageLocale: en-US
Publisher: blisspixel
PublisherUrl: https://github.com/blisspixel
PublisherSupportUrl: $repo/issues
PackageName: privr
PackageUrl: $repo
License: Apache-2.0
LicenseUrl: $repo/blob/v$version/LICENSE
ShortDescription: $summary
Tags:
- cli
- privacy
- telemetry
ReleaseNotesUrl: $repo/releases/tag/v$version
EOF

winget installer .installer << EOF
InstallerType: zip
NestedInstallerType: portable
Commands:
- privr
Installers:
- Architecture: x64
  NestedInstallerFiles:
  - RelativeFilePath: privr-$version-x86_64-pc-windows-msvc\\privr.exe
    PortableCommandAlias: privr
  InstallerUrl: $base/privr-$version-x86_64-pc-windows-msvc.zip
  InstallerSha256: $(upper "$win_x64")
- Architecture: arm64
  NestedInstallerFiles:
  - RelativeFilePath: privr-$version-aarch64-pc-windows-msvc\\privr.exe
    PortableCommandAlias: privr
  InstallerUrl: $base/privr-$version-aarch64-pc-windows-msvc.zip
  InstallerSha256: $(upper "$win_arm")
EOF

echo "Wrote the package manifests for privr $version."
