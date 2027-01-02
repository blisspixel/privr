#!/bin/sh
# Install privr from a GitHub release on macOS or Linux.
#
#   curl -fsSL https://raw.githubusercontent.com/blisspixel/privr/main/install.sh | sh
#
# What it does: detects the platform, downloads the release archive and
# SHA256SUMS over HTTPS from github.com, refuses on a checksum mismatch,
# verifies the GitHub artifact attestation when an authenticated `gh` is
# available, and copies the binary to ~/.local/bin. When that directory is not
# on your PATH, it adds one marked line to your shell's startup file and says
# which file. It never asks for administrator rights and changes nothing else.
# It contacts only github.com (also api.github.com when it has to use wget, and,
# through `gh`, the attestation service).
#
# Environment:
#   PRIVR_VERSION         install this version (for example 0.2.0), not the latest
#   PRIVR_INSTALL_DIR     install directory (default: ~/.local/bin)
#   PRIVR_NO_ATTESTATION  set to 1 to skip the optional `gh` attestation check
#   PRIVR_NO_MODIFY_PATH  set to 1 to leave your shell's startup file unchanged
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

# The version that github.com/.../releases/latest redirects to. Unlike the API,
# that page has no small hourly limit shared by everyone behind one address.
latest_version() {
    if has curl; then
        url="$(curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSLI --retry 2 \
            -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest")" ||
            fail "could not read the latest release from GitHub"
        printf '%s\n' "${url##*/v}"
        return 0
    fi
    api="$1/latest.json"
    fetch "https://api.github.com/repos/$REPO/releases/latest" "$api" ||
        fail "could not read the latest release from GitHub"
    tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$api" | head -n 1)"
    printf '%s\n' "${tag#v}"
}

# Choose the startup file that a new terminal reads, and the line that puts
# $install_dir on PATH there. Sets path_line, and startup_file unless the shell
# is not one of bash, zsh or fish.
plan_path() {
    marker="# added by the privr installer"
    dir="$install_dir"
    # shellcheck disable=SC2016 # $HOME is expanded by the startup file.
    case "$dir" in
        "$HOME"/*) dir='$HOME'"${dir#"$HOME"}" ;;
    esac
    path_line="export PATH=\"$dir:\$PATH\" $marker"
    startup_file=""
    login_shell="${SHELL:-}"
    if [ -z "$login_shell" ] && has getent; then
        login_shell="$(getent passwd "$(id -u)" | cut -d : -f 7)"
    fi
    case "${login_shell##*/}" in
        zsh) startup_file="${ZDOTDIR:-$HOME}/.zshrc" ;;
        bash)
            startup_file="$HOME/.bashrc"
            # macOS terminals open login shells, which skip .bashrc and read
            # only the first of these that exists.
            if [ "$(uname -s)" = "Darwin" ]; then
                startup_file="$HOME/.bash_profile"
                for name in .bash_profile .bash_login .profile; do
                    if [ -e "$HOME/$name" ] || [ -L "$HOME/$name" ]; then
                        startup_file="$HOME/$name"
                        break
                    fi
                done
            fi
            ;;
        fish)
            startup_file="${XDG_CONFIG_HOME:-$HOME/.config}/fish/conf.d/privr.fish"
            path_line="set -gx PATH \"$dir\" \$PATH $marker"
            ;;
    esac
    # Never write a path that the shell would not read back unchanged.
    case "$install_dir" in
        *[\"\$\`\\:]* | *"
"*) startup_file="" ;;
    esac
}

# Append path_line once. Appending keeps the file, its owner and its mode.
# Links usually lead into a managed dotfiles directory, so they are left alone.
add_to_path() {
    [ -n "$startup_file" ] && [ ! -L "$startup_file" ] || return 1
    if [ -e "$startup_file" ]; then
        [ -f "$startup_file" ] && [ -r "$startup_file" ] && [ -w "$startup_file" ] || return 1
        if grep -Fxq -- "$path_line" "$startup_file"; then
            say "$startup_file already adds $install_dir to PATH"
            return 0
        fi
    else
        mkdir -p "$(dirname "$startup_file")" 2> /dev/null || return 1
    fi
    {
        # Finish an incomplete last line first.
        if [ -s "$startup_file" ] && [ -n "$(tail -c 1 "$startup_file")" ]; then
            echo
        fi
        printf '%s\n' "$path_line"
    } 2> /dev/null >> "$startup_file" || return 1
    say "added $install_dir to PATH in $startup_file"
}

main() {
    target="$(detect_target)"
    install_dir="${PRIVR_INSTALL_DIR:-${HOME:?HOME is not set}/.local/bin}"
    case "$install_dir" in
        /*) ;;
        *) install_dir="$PWD/$install_dir" ;;
    esac
    install_dir="${install_dir%/}"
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
        *":$install_dir:"*)
            say "next: run 'privr' or 'privr check'"
            return 0
            ;;
    esac
    plan_path
    if [ "${PRIVR_NO_MODIFY_PATH:-0}" = "1" ] || ! add_to_path; then
        say "$install_dir is not on your PATH. Your startup files were not changed."
        say "To add it, put this line in your shell's startup file:"
        printf '%s\n' "$path_line"
        say "In this terminal, run:"
    else
        say "New terminals will find 'privr'. In this one, run:"
    fi
    # The last line is ready to paste: this script cannot change its parent shell.
    case "$install_dir" in
        *[!A-Za-z0-9_./+-]*) printf '"%s/privr"\n' "$install_dir" ;;
        *) printf '%s/privr\n' "$install_dir" ;;
    esac
}

main "$@"
