#!/usr/bin/env bash
# CI only: runs the one-line installer that README.md documents, with this
# commit's script, in a throwaway home for each given shell.
#
#   COMMIT=<sha> LATEST=0.19.0 packaging/check-install.sh bash zsh fish
set -euo pipefail

older="0.18.0"
one_liner="$(grep -m 1 '^curl .*install\.sh' README.md | sed "s#/main/#/$COMMIT/#")"
[[ "$one_liner" == *"/$COMMIT/install.sh"* ]]
echo "one-liner: $one_liner"

fail() {
    echo "::error::$*"
    exit 1
}

# Run the one-liner as someone whose login shell is $shell. Extra arguments
# are environment settings.
install() {
    env -i HOME="$home" SHELL="$shell_path" PATH=/usr/bin:/bin PRIVR_NO_ATTESTATION=1 "$@" \
        "$shell_path" -c "$one_liner" | tee "$work/output"
}

# What a new terminal does: macOS opens login shells, Linux does not.
terminal() {
    local login=()
    [ "$(uname -s)" != Darwin ] || login=(-l)
    env -i HOME="$home" SHELL="$shell_path" PATH=/usr/bin:/bin TERM=dumb \
        "$shell_path" ${login[@]+"${login[@]}"} -i -c "$1" 2> /dev/null < /dev/null
}

expect_version() {
    terminal 'command -v privr; privr --version' > "$work/found" || true
    cat "$work/found"
    grep -Fxq "$home/.local/bin/privr" "$work/found" || fail "$shell: a new terminal does not find privr"
    grep -Fxq "privr $1" "$work/found" || fail "$shell: expected privr $1"
}

new_home() {
    home="$(mktemp -d "$work/home.XXXXXX")"
    case "$shell" in
        zsh) startup="$home/.zshrc" ;;
        fish) startup="$home/.config/fish/conf.d/privr.fish" ;;
        bash)
            startup="$home/.bashrc"
            [ "$(uname -s)" != Darwin ] || startup="$home/.bash_profile"
            ;;
    esac
}

for shell in "$@"; do
    echo "::group::$shell"
    shell_path="$(command -v "$shell")"
    work="$(mktemp -d)"

    # A dry run writes nothing.
    new_home
    install PRIVR_DRY_RUN=1
    # fish creates its own directories there, so look for what we would write.
    [ ! -e "$home/.local/bin" ] && [ ! -e "$startup" ] || fail "$shell: the dry run wrote something"

    # First run, into a startup file whose last line is incomplete.
    if [ "$shell" != fish ]; then printf 'true # mine' > "$startup"; fi
    install
    expect_version "$LATEST"
    # The last line printed works as it stands in the current terminal.
    [ "$(env -i HOME="$home" PATH=/usr/bin:/bin "$shell_path" -c "$(tail -n 1 "$work/output") --version")" = "privr $LATEST" ] ||
        fail "$shell: the last line does not run privr"

    # The second run adds nothing.
    cp "$startup" "$work/first"
    install
    cmp "$work/first" "$startup" || fail "$shell: the second run changed $startup"
    [ "$(grep -c 'added by the privr installer' "$startup")" = 1 ]

    # Uninstall as docs/INSTALL.md says.
    env -i HOME="$home" PATH=/usr/bin:/bin sh -c 'rm ~/.local/bin/privr'
    if [ "$shell" = fish ]; then
        rm "$startup"
    else
        sed -i.bak '/# added by the privr installer$/d' "$startup"
        [ "$(cat "$startup")" = "true # mine" ] || fail "$shell: uninstall left $startup changed"
    fi
    if terminal 'command -v privr'; then fail "$shell: privr is still found"; fi

    # An older release updates itself.
    new_home
    install PRIVR_VERSION="$older"
    # OLDER_BUILD stands in for a published release that cannot update itself.
    if [ -n "${OLDER_BUILD:-}" ]; then
        rm "$home/.local/bin/privr"
        cp "$OLDER_BUILD" "$home/.local/bin/privr"
    fi
    expect_version "$older"
    terminal 'privr update --yes 2>&1' || fail "$shell: privr update failed"
    expect_version "$LATEST"

    # Files the installer must leave alone.
    new_home
    install PRIVR_NO_MODIFY_PATH=1
    [ ! -e "$startup" ] || fail "$shell: PRIVR_NO_MODIFY_PATH=1 was ignored"
    grep -q 'added by the privr installer' "$work/output" || fail "$shell: the line was not printed"
    mkdir -p "$(dirname "$startup")"
    echo '# mine' > "$home/managed"
    ln -s "$home/managed" "$startup"
    install
    [ -L "$startup" ] && [ "$(cat "$home/managed")" = '# mine' ] || fail "$shell: a linked startup file was changed"
    rm "$startup"
    echo '# mine' > "$startup"
    chmod 444 "$startup"
    install
    [ "$(cat "$startup")" = '# mine' ] || fail "$shell: a read-only startup file was changed"
    echo "::endgroup::"
done
