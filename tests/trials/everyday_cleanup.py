#!/usr/bin/env python3
"""Try `privr clean --quick` as an ordinary user, against a disposable profile.

  everyday_cleanup.py <privr binary>

Seeds cache files that should go and look-alikes that must stay, then checks
preview, refusal without consent, confirmation and a repeat preview against
the files on disk rather than against privr's own summary.
"""

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time

MIB = 1024 * 1024
OLD = time.time() - 10 * 24 * 3600


def layout(home):
    """(files that should be removed, files that must survive)"""
    if sys.platform == "win32":
        local, roaming = home / "AppData/Local", home / "AppData/Roaming"
        edge = local / "Microsoft/Edge/User Data/Default"
        remove = {
            local / "Temp/old-installer/setup.tmp": MIB,
            local / "CrashDumps/app.exe.100.dmp": 3 * MIB,
            local / "Microsoft/Windows/WER/ReportArchive/AppCrash_old/Report.wer": MIB,
            local / "D3DSCache/shader.bin": 2 * MIB,
            edge / "Cache/Cache_Data/f_000001": 8 * MIB,
            home / ".cargo/registry/cache/index/example.crate": 4 * MIB,
            roaming / "discord/Cache/Cache_Data/f_000001": MIB,
        }
        keep = [
            local / "Temp/fresh.tmp",
            local / "CrashDumps/app.exe.200.dmp",
            local / "Microsoft/Windows/WER/ReportArchive/AppCrash_new/Report.wer",
            edge / "History",
            edge / "Login Data",
            edge / "Network/Cookies",
            edge / "IndexedDB/site/data",
            roaming / "Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
        ]
    elif sys.platform == "darwin":
        caches, support = home / "Library/Caches", home / "Library/Application Support"
        remove = {
            caches / "Google/Chrome/Default/Cache/Cache_Data/f_000001": 8 * MIB,
            caches / "Firefox/Profiles/a.default/cache2/entries/A": 2 * MIB,
            home / "Library/Logs/DiagnosticReports/old.ips": MIB,
            home / ".cargo/registry/cache/index/example.crate": 4 * MIB,
        }
        keep = [
            support / "Google/Chrome/Default/History",
            support / "Google/Chrome/Default/Cookies",
            support / "Firefox/Profiles/a.default/places.sqlite",
            home / "Library/Logs/DiagnosticReports/app.ips",
        ]
    else:
        cache, config = home / ".cache", home / ".config"
        remove = {
            cache / "chromium/Default/Cache/Cache_Data/f_000001": 8 * MIB,
            cache / "mozilla/firefox/a.default/cache2/entries/A": 2 * MIB,
            home / ".cargo/registry/cache/index/example.crate": 4 * MIB,
        }
        keep = [
            config / "chromium/Default/History",
            config / "chromium/Default/Cookies",
            home / ".mozilla/firefox/a.default/places.sqlite",
            home / ".var/app/org.example.Other/cache/data",
        ]
    keep += [
        home / "Downloads/keep.bin",
        home / "Documents/letter.txt",
        home / ".cargo/credentials.toml",
    ]
    return remove, keep


def digest(paths):
    return {
        str(p): hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None
        for p in paths
    }


def check(condition, message):
    if not condition:
        raise SystemExit(f"FAILED: {message}")
    print(f"ok: {message}")


def main():
    binary = pathlib.Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="privr-trial-") as root:
        home = pathlib.Path(root).resolve() / "home"
        remove, keep = layout(home)
        for path, size in remove.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(os.urandom(size))
            os.utime(path, (OLD, OLD))
        for path in keep:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"keep " + path.name.encode())

        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("XDG_") and k not in ("CARGO_HOME", "CARGO_TARGET_DIR")
        }
        env.update(HOME=str(home), USERPROFILE=str(home))
        if sys.platform == "win32":
            env.update(
                LOCALAPPDATA=str(home / "AppData/Local"),
                APPDATA=str(home / "AppData/Roaming"),
            )

        def privr(*arguments):
            done = subprocess.run(
                [str(binary), "clean", "--quick", *arguments, "--format", "json"],
                env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120,
            )
            report = json.loads(done.stdout) if done.stdout.strip() else None
            return done.returncode, report, done.stderr

        everything = [*remove, *keep]
        before = digest(everything)
        total = sum(remove.values())

        code, report, _ = privr("--preview")
        check(code == 0, "preview succeeds")
        check(
            (report["total_files_affected"], report["total_bytes_affected"])
            == (len(remove), total),
            f"preview counts exactly {len(remove)} files and {total // MIB} MiB",
        )
        check(digest(everything) == before, "preview changes nothing")

        code, _, error = privr()
        check(code == 2 and "--yes" in error, "without consent it refuses and says how to proceed")
        check(digest(everything) == before, "refusing changes nothing")

        locked = None
        if sys.platform == "win32":
            # Python opens without delete sharing, as a running application would.
            locked = next(p for p in remove if p.name == "shader.bin")
            handle = open(locked, "rb")
        code, report, _ = privr("--yes")
        removed = [p for p in remove if p != locked]
        check(all(not p.exists() for p in removed), "every eligible file is gone")
        check(
            sum(i["bytes_reclaimed"] for i in report["items"]) == sum(remove[p] for p in removed),
            "the report matches the bytes removed from disk",
        )
        check(digest(keep) == {str(p): before[str(p)] for p in keep}, "every other file is intact")
        if locked:
            check(locked.exists(), "the file in use is left in place")
            check(
                sum(i["files_retained"] + i["files_denied"] for i in report["items"]) == 1,
                "the file in use is reported as skipped",
            )
            handle.close()
            code, report, _ = privr("--yes")
            check(not locked.exists(), "the file is removed once it is closed")
        check(code == 0, "cleanup succeeds")

        code, report, _ = privr("--preview")
        check(code == 0 and report["total_files_affected"] == 0, "a repeat preview finds nothing")
    print("Everyday cleanup trial passed.")


if __name__ == "__main__":
    main()
