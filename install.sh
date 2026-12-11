#!/bin/sh
# Install privr from a GitHub release on macOS or Linux.
#
#   curl -fsSL https://raw.githubusercontent.com/blisspixel/privr/main/install.sh | sh
#
# What it does: detects the platform, downloads the release archive and
# SHA256SUMS over HTTPS from github.com, refuses on a checksum mismatch,
# verifies the GitHub artifact attestation when an authenticated `gh` is
# available, and copies the binary to ~/.local/bin. It never asks for
# administrator rights and changes no system setting. It contacts only
# api.github.com and github.com (and, through `gh`, the attestation service).
#
# Environment:
#   PRIVR_VERSION         install this version (for example 0.1.26), not the latest
#   PRIVR_INSTALL_DIR     install directory (default: ~/.local/bin)
#   PRIVR_NO_ATTESTATION  set to 1 to skip the optional `gh` attestation check
#   PRIVR_DRY_RUN         set to 1 to print the plan and download nothing

set -eu

REPO="blisspixel/privr"

say() {
    printf 'privr-install: %s\n' "$*"
}

fail() {
    printf 'privr-install: error: %s\n' "$*" >&2
    exit 1
}

has() {
    command -v "$1" > /dev/null 2>&1
}

# fetch URL DEST: HTTPS only, including redirects; fail on HTTP errors.
fetch() {
    if has curl; then
        curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 2 -o "$2" "$1"
    elif has wget; then
        wget --https-only -q -O "$2" "$1"
    else
        fail "curl or wget is required"
    fi
}

sha256_of() {
    if has sha256sum; then
        sha256sum "$1" | cut -d ' ' -f 1
    elif has shasum; then
        shasum -a 256 "$1" | cut -d ' ' -f 1
    elif has openssl; then
        openssl dgst -sha256 -r "$1" | cut -d ' ' -f 1
    else
        fail "sha256sum, shasum, or openssl is required to verify the download"
    fi
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"
    case "$arch" in
        x86_64 | amd64) arch="x86_64" ;;
        aarch64 | arm64) arch="aarch64" ;;
        *) fail "no release is published for architecture $arch; build from source (docs/INSTALL.md)" ;;
    esac
    case "$os" in
        Linux) echo "$arch-unknown-linux-musl" ;;
        Darwin)
            # An x86_64 shell under Rosetta still gets the native build.
            if [ "$arch" = "x86_64" ] && [ "$(sysctl -n sysctl.proc_translated 2> /dev/null || echo 0)" = "1" ]; then
                arch="aarch64"
            fi
            echo "$arch-apple-darwin"
            ;;
        *) fail "no release is published for $os; on Windows use install.ps1 (docs/INSTALL.md)" ;;
    esac
}

valid_version() {
    printf '%s\n' "$1" | grep -Eqx '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
}

latest_version() {
    api="$1/latest.json"
    fetch "https://api.github.com/repos/$REPO/releases/latest" "$api" ||
        fail "could not read the latest release from GitHub"
    tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$api" | head -n 1)"
    printf '%s\n' "${tag#v}"
}

main() {
    target="$(detect_target)"
    install_dir="${PRIVR_INSTALL_DIR:-${HOME:?HOME is not set}/.local/bin}"
    dry_run="${PRIVR_DRY_RUN:-0}"

    tmp="$(mktemp -d 2> /dev/null || mktemp -d -t privr-install)"
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' INT TERM

    version="${PRIVR_VERSION:-}"
    version="${version#v}"
    if [ -z "$version" ]; then
        version="$(latest_version "$tmp")"
    fi
    valid_version "$version" || fail "'$version' is not a release version (MAJOR.MINOR.PATCH)"

    archive="privr-$version-$target.tar.gz"
    base="https://github.com/$REPO/releases/download/v$version"

    say "privr $version for $target"
    say "archive:  $base/$archive"
    say "checksum: $base/SHA256SUMS"
    say "install:  $install_dir/privr"
    if [ "$dry_run" = "1" ]; then
        say "dry run: nothing was downloaded or installed"
        return 0
    fi

    fetch "$base/$archive" "$tmp/$archive" || fail "could not download $archive"
    fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || fail "could not download SHA256SUMS"

    expected="$(awk -v name="$archive" '$2 == name || $2 == "*" name { print $1 }' "$tmp/SHA256SUMS")"
    [ "$(printf '%s\n' "$expected" | grep -c .)" = "1" ] ||
        fail "SHA256SUMS does not list $archive exactly once; refusing to install"
    actual="$(sha256_of "$tmp/$archive")"
    expected="$(printf '%s' "$expected" | tr 'A-F' 'a-f')"
    [ "$actual" = "$expected" ] ||
        fail "SHA-256 mismatch for $archive (expected $expected, got $actual); refusing to install"
    say "verified SHA-256 $actual"

    if [ "${PRIVR_NO_ATTESTATION:-0}" != "1" ] && has gh && gh auth status > /dev/null 2>&1; then
        gh attestation verify "$tmp/$archive" --repo "$REPO" > /dev/null ||
            fail "gh attestation verify failed for $archive; refusing to install (set PRIVR_NO_ATTESTATION=1 to skip this optional check)"
        say "verified GitHub artifact attestation"
    fi

    tar -xzf "$tmp/$archive" -C "$tmp" "privr-$version-$target/privr" ||
        fail "the archive does not contain the privr binary"
    new="$tmp/privr-$version-$target/privr"
    [ -f "$new" ] && [ ! -L "$new" ] || fail "the archive does not contain the privr binary"
    chmod 755 "$new"

    mkdir -p "$install_dir"
    # Copy next to the destination, then rename, so the swap is atomic.
    cp "$new" "$install_dir/.privr.new"
    mv -f "$install_dir/.privr.new" "$install_dir/privr"

    installed="$("$install_dir/privr" --version)"
    say "installed $installed to $install_dir/privr"
    case ":${PATH:-}:" in
        *":$install_dir:"*) say "next: run 'privr' or 'privr check'" ;;
        *)
            say "$install_dir is not on your PATH. Add this line to your shell profile:"
            say "  export PATH=\"$install_dir:\$PATH\""
            say "then run 'privr' or 'privr check'"
            ;;
    esac
}

main "$@"
