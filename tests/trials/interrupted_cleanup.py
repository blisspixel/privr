#!/usr/bin/env python3
"""Stop a cleanup partway and check that the report matches the disk.

  interrupted_cleanup.py <privr binary>

For macOS and Linux. Sends Ctrl+C's signal and a polite stop to a cleanup that
has already removed some files, in a disposable home.
"""

import json
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import time

FILES = 20_000


def check(condition, message):
    if not condition:
        raise SystemExit(f"FAILED: {message}")
    print(f"ok: {message}")


def trial(binary, stop):
    with tempfile.TemporaryDirectory(prefix="privr-stop-") as root:
        home = pathlib.Path(root).resolve() / "home"
        cache = home / ".cargo/registry/cache/index"
        cache.mkdir(parents=True)
        for index in range(FILES):
            (cache / f"{index}.crate").write_bytes(b"x")
        env = {k: v for k, v in os.environ.items() if not k.startswith(("XDG_", "CARGO_"))}
        env["HOME"] = str(home)
        cleanup = subprocess.Popen(
            [str(binary), "clean", "--target", "dev.residue.cargo-cache", "--yes", "--format", "json"],
            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        deadline = time.monotonic() + 20
        while sum(1 for _ in os.scandir(cache)) == FILES and time.monotonic() < deadline:
            pass
        cleanup.send_signal(stop)
        output, _ = cleanup.communicate(timeout=20)
        left = sum(1 for _ in os.scandir(cache)) if cache.exists() else 0
        check(0 < left < FILES, f"{stop.name} stopped a cleanup partway ({left:,} files left)")
        report = json.loads(output)
        check(cleanup.returncode == 4, "the exit code says it is unfinished")
        check(report["status"] == "interrupted", "the report says interrupted")
        check(report["total_files_affected"] == FILES - left, "it counts exactly the files removed")


def main():
    binary = pathlib.Path(sys.argv[1]).resolve()
    for stop in (signal.SIGINT, signal.SIGTERM):
        trial(binary, stop)
    print("Interrupted cleanup trial passed.")


if __name__ == "__main__":
    main()
