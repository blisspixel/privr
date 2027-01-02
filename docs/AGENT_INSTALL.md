# Install privr for someone

Steps for a coding agent that was asked to install `privr`. It checks privacy
settings on the person's own computer. Installing needs no administrator
rights, and checking changes nothing.

## 1. Install

Run the official installer for this operating system, not a copy from
elsewhere. It verifies the download and adds `privr` to the user's `PATH`. On
macOS and Linux that is one line in the shell's startup file. Tell the person
which file it names.

macOS or Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/blisspixel/privr/main/install.sh | sh
```

Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/blisspixel/privr/main/install.ps1 | iex
```

If it reports an error, show the error and stop. Do not work around a checksum
or attestation failure.

## 2. Confirm

Use the full path. Your shell started before `PATH` changed, so it may not find
`privr` by name yet.

```sh
~/.local/bin/privr --version
```

```powershell
& "$env:LOCALAPPDATA\Programs\privr\privr.exe" --version
```

Use the same path for every `privr` command below.

## 3. Check and report

```text
privr check --format json
```

This only reads settings. Exit codes `0`, `1` and `3` all return a report. Run it
as the person, in their own session, because it reads their settings. The entries
in `results` carry a `title`, an `outcome` and what was `observed`.

- Begin your answer with `status` and `statement` from the report.
- When `complete` is false, say so and name what could not be checked. Never
  count an unknown result as a pass.
- Then name the settings that differ, in plain words.
- Keep the report on this computer.

The [agent guide](https://raw.githubusercontent.com/blisspixel/privr/main/skills/privr/SKILL.md)
explains results in more detail.

## 4. Ask before any change

Do not clean up files or change settings as part of installing. If the person
wants either, show the preview first:

```text
privr plan
privr clean --preview
```

Neither command changes anything. Wait for the person to approve exactly what
the preview shows.

## 5. Offer the MCP server

This step is optional. If the person wants `privr` available as tools, register
a stdio server in their client, using the full path if the client does not find
`privr`:

```json
{
  "mcpServers": {
    "privr": { "command": "privr", "args": ["mcp"] }
  }
}
```

Started this way, the server cannot change settings or delete files. Do not add
`--allow-apply` unless the person asks for it after you explain that it lets the
server offer those changes.

## Update and remove

`privr update` installs the latest release. [INSTALL.md](INSTALL.md#uninstall)
covers removal.
