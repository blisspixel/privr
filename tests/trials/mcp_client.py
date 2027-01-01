#!/usr/bin/env python3
"""Approve and decline changes through the official MCP client library.

  python -m pip install mcp==2.4.1
  mcp_client.py <privr binary>

privr's own tests write the protocol by hand, so they can share its mistakes.
Here the official client negotiates, shows the form and sends the answer, and
the files on disk decide the result. Everything runs in a disposable home.
"""

import asyncio
import os
import pathlib
import sys
import tempfile
import time

from mcp import Client, StdioServerParameters, stdio_client
from mcp.types import ElicitResult

OLD = time.time() - 10 * 24 * 3600


def check(condition, message):
    if not condition:
        raise SystemExit(f"FAILED: {message}")
    print(f"ok: {message}")


async def trial(binary, home):
    crate = home / ".cargo/registry/cache/index/example.crate"
    crate.parent.mkdir(parents=True)
    crate.write_bytes(b"x" * 4096)
    os.utime(crate, (OLD, OLD))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("XDG_", "CARGO_"))}
    env.update(HOME=str(home), USERPROFILE=str(home), LOCALAPPDATA=str(home / "AppData/Local"))
    server = StdioServerParameters(command=str(binary), args=["mcp", "--allow-apply"], env=env)

    answer, forms = None, []

    async def person(_, form):
        forms.append(form)
        return answer

    async def call(client, name, arguments):
        result = await client.call_tool(name, arguments)
        return bool(result.is_error), "".join(getattr(c, "text", "") for c in result.content)

    yes = ElicitResult(action="accept", content={"confirm": True})
    unticked = ElicitResult(action="accept", content={"confirm": False})
    no = ElicitResult(action="decline")
    clean = {"control": "dev.residue.cargo-cache", "dry_run": False}
    purge = {"purge": True, "yes": True}

    async with Client(stdio_client(server), elicitation_callback=person) as client:
        check(client.protocol_version == "2026-07-28", "the client and privr agree on 2026-07-28")
        for answer, label in ((no, "declining"), (unticked, "leaving confirm unticked")):
            asked = len(forms)
            failed, _ = await call(client, "privr_clean", clean)
            check(len(forms) == asked + 1, f"{label}: the person saw a form")
            check(failed and crate.exists(), f"{label} keeps the file")
        answer = yes
        failed, text = await call(client, "privr_clean", clean)
        check(not failed and not crate.exists(), "accepting removes the file")

        _, before = await call(client, "privr_history", {})
        answer, asked = no, len(forms)
        failed, _ = await call(client, "privr_history", purge)
        check(len(forms) == asked + 1, "a purge with yes set still asks the person")
        _, kept = await call(client, "privr_history", {})
        check(failed and kept == before, "declining keeps the history")

    async with Client(stdio_client(server)) as client:
        failed, _ = await call(client, "privr_history", purge)
        _, kept = await call(client, "privr_history", {})
        check(failed and kept == before, "a client without forms cannot purge, even with yes set")

    async with Client(stdio_client(server), elicitation_callback=person) as client:
        answer = yes
        failed, _ = await call(client, "privr_history", purge)
        _, after = await call(client, "privr_history", {})
        check(not failed and after != before, "accepting purges the history")


def main():
    binary = pathlib.Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="privr-mcp-") as root:
        home = pathlib.Path(root).resolve() / "home"
        home.mkdir()
        asyncio.run(trial(binary, home))
    print("MCP client trial passed.")


if __name__ == "__main__":
    main()
