# Install, update, and uninstall

`privr` ships as a single executable. Installing it needs no administrator
rights and no Rust toolchain. The installer places the binary, adds it to your
own `PATH`, and changes no system setting; `privr` asks for elevation only when you approve an apply.

## Install

macOS and Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/blisspixel/privr/main/install.sh | sh
```

Windows (PowerShell 5.1 or later):

```powershell
irm https://raw.githubusercontent.com/blisspixel/privr/main/install.ps1 | iex
```

Then run `privr` or `privr check`. On macOS and Linux, the terminal you
installed from cannot see the new `PATH`; the installer ends with a line that
works there. A coding agent can follow [AGENT_INSTALL.md](AGENT_INSTALL.md).

For an offline command reference, extract the matching macOS or Linux release
archive and run `man ./privr.1` from inside its directory. The installer only
copies the executable. From a checkout, generate the same page with
`cargo run --locked --quiet --example privr-man > privr.1`.

Both scripts are short and readable; review them first if you prefer
([install.sh](../install.sh), [install.ps1](../install.ps1)). Each one:

1. detects the operating system and architecture;
2. asks github.com for the latest release (skipped when `PRIVR_VERSION` is
   set);
3. downloads the archive for this platform and `SHA256SUMS` over HTTPS from
   `github.com`;
4. refuses to install when the archive's SHA-256 does not match its single
   entry in `SHA256SUMS`;
5. when the GitHub CLI (`gh`) is installed and signed in, also runs
   `gh attestation verify` and refuses if it fails;
6. copies the binary to `~/.local/bin/privr` (macOS, Linux) or
   `%LOCALAPPDATA%\Programs\privr\privr.exe` (Windows);
7. adds that directory to your `PATH` once, if it is not there. Windows uses the
   user `PATH`. Elsewhere the script appends one marked line to a startup file
   and names the file:

   | Shell | Startup file |
   |---|---|
   | zsh | `~/.zshrc` (in `$ZDOTDIR` when set) |
   | bash on Linux | `~/.bashrc` |
   | bash on macOS | the first of `~/.bash_profile`, `~/.bash_login` and `~/.profile` that exists, or a new `~/.bash_profile` |
   | fish | `~/.config/fish/conf.d/privr.fish` |

   For another shell, or a startup file that is a link or is read-only, it
   changes nothing and prints the line to add.

The scripts contact only `github.com`, `api.github.com` when there is no `curl`,
and whatever `gh attestation verify` contacts when you have `gh` signed in. They send no
telemetry.

| Variable | Effect |
|---|---|
| `PRIVR_VERSION` | Install this version (for example `0.2.0`) instead of the latest |
| `PRIVR_INSTALL_DIR` | Install into this directory |
| `PRIVR_NO_ATTESTATION=1` | Skip the optional `gh attestation verify` step |
| `PRIVR_NO_MODIFY_PATH=1` | Leave the startup file or user `PATH` unchanged |
| `PRIVR_DRY_RUN=1` | Print the platform, URLs, and destination, then stop |

Set them for the one command, for example
`curl -fsSL .../install.sh | PRIVR_VERSION=0.2.0 sh`, or in PowerShell
`$env:PRIVR_VERSION = '0.2.0'` before the `irm` line.

Published targets: Windows x64 and ARM64 (`*-pc-windows-msvc`, statically
linked C runtime), macOS Intel and Apple silicon (`*-apple-darwin`), and Linux
x64 and ARM64 (`*-unknown-linux-musl`, statically linked). On other platforms,
build from source.

### Package managers

The manifests live in this repository and carry the checksums published with
each release.

Homebrew, on macOS and Linux. This also installs the manual page and the bash,
zsh and fish completions:

```sh
brew tap blisspixel/privr https://github.com/blisspixel/privr
brew install blisspixel/privr/privr
```

Scoop, on Windows x64 and ARM64:

```powershell
scoop install https://raw.githubusercontent.com/blisspixel/privr/main/bucket/privr.json
```

WinGet, on Windows x64 and ARM64. `privr` is not in the public WinGet
repository yet, so this installs from a checkout. The first line needs an
administrator terminal and is needed once:

```powershell
winget settings --enable LocalManifestFiles
winget install --manifest packaging/winget
```

Release binaries are not code-signed or notarized, and may never be. Your
system can warn the first time you open one from a browser. Integrity rests
on the published checksums and GitHub artifact attestations described below.

## Update

```sh
privr update --check   # report the installed and latest versions; exit 1 if newer exists
privr update           # confirm, download, verify, and replace
privr update --yes     # the same without the prompt
```

`privr update` is the only command that uses the network, and only when you
run it. For a binary installed from a release it reads the latest release from
the GitHub API, downloads the archive and `SHA256SUMS` with the system `curl`,
verifies the SHA-256 (hashing the archive again immediately before extracting
it) and that the new binary reports the expected version, and only then
replaces the running executable. It never downgrades. A failed
verification exits `4` and changes nothing. See [CLI.md](CLI.md#update) for
every exit code and the source-checkout mode.

Running the installer again also updates to the latest release. On macOS, do
that once for 0.19.0 and older: their `privr update` stops with exit `3` with the
`curl` that macOS ships.

A copy from a package manager is updated by that package manager, and
`privr update` refuses to replace it. A new release reaches package managers
a little after it is published.

| Installed with | Update | Uninstall |
|---|---|---|
| Homebrew | `brew update && brew upgrade privr` | `brew uninstall --force privr`, then `brew untap blisspixel/privr` |
| Scoop | `scoop update; scoop update privr` | `scoop uninstall privr` |
| WinGet, from a checkout | `git pull`, then `winget install --manifest packaging/winget` | `winget uninstall --name privr --exact` |

## Shell completions

`privr completions <bash|zsh|fish|powershell|elvish>` prints a completion
script; see [CLI.md](CLI.md#completions) for where each shell loads it.

## Verify a download yourself

Download the archive for your platform and `SHA256SUMS` from the
[releases page](https://github.com/blisspixel/privr/releases), then:

```sh
sha256sum --check --ignore-missing SHA256SUMS        # Linux
shasum -a 256 --check --ignore-missing SHA256SUMS    # macOS
```

```powershell
(Get-FileHash .\privr-0.2.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash
# compare with the matching line in SHA256SUMS
```

Every archive carries a GitHub artifact attestation: signed build provenance
that ties the file's digest to this repository, the release workflow, and the
tagged commit. Verify it with the GitHub CLI:

```sh
gh attestation verify privr-0.2.0-x86_64-unknown-linux-musl.tar.gz --repo blisspixel/privr
```

A checksum alone proves the download matches `SHA256SUMS`; the attestation
also proves this repository's release workflow built it.

## Uninstall

If a package manager installed it, use the command in the table under
[Update](#update). Otherwise, on macOS and Linux:

```sh
rm ~/.local/bin/privr
```

Then delete the line ending in `# added by the privr installer` from the
startup file the installer named. For example, for zsh:

```sh
sed -i.bak '/# added by the privr installer$/d' ~/.zshrc
```

Use `~/.bashrc` for bash on Linux, or `~/.bash_profile` on macOS. For fish, delete
`~/.config/fish/conf.d/privr.fish`. Keep the line if other programs in
`~/.local/bin` need it.

Windows (PowerShell):

```powershell
Remove-Item "$env:LOCALAPPDATA\Programs\privr" -Recurse
```

Then remove `%LOCALAPPDATA%\Programs\privr` from the user `PATH` (Settings,
search for "environment variables", Path under user variables).

Uninstalling the binary does not reverse applied changes. Run `privr rollback`
before uninstalling if you want them reverted. `privr` keeps its transaction
journal in a per-user directory: `%LOCALAPPDATA%\privr` on Windows,
`$XDG_STATE_HOME/privr` (default `~/.local/state/privr`) on Linux, and
`$XDG_DATA_HOME/privr` (default `~/.local/share/privr`) on macOS. Delete that
directory to remove the history as well.

## Build from source

Requires the Rust toolchain pinned in `rust-toolchain.toml` (rustup installs it
automatically).

```sh
git clone https://github.com/blisspixel/privr.git
cd privr
cargo install --locked --path .
```

A binary built this way and installed into Cargo's bin directory updates from
its checkout: `privr update` fetches, fast-forwards `main` after confirmation,
and runs `cargo install` again. Any other binary updates from releases.
