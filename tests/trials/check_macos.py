#!/usr/bin/env python3
"""`check --all` on a real Mac writes nothing and passes nothing it cannot show.

  check_macos.py <privr binary>

A sandbox kills the process at its first write anywhere but /dev, which is
first proved against a process that does write. Preferences and the home folder
are also compared before and after.
"""

import json
import os
import pathlib
import plistlib
import subprocess
import sys
import tempfile

from settings_common import check, difference, need

KILL_ON_WRITE = (
    '(version 1)(allow default)'
    '(deny file-write* (require-not (subpath "/dev")) (with send-signal SIGKILL))'
)


def sandboxed(*command, env=None):
    return subprocess.run(["sandbox-exec", "-p", KILL_ON_WRITE, *command], env=env,
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)


def preferences():
    found = {}
    for folder in (pathlib.Path.home() / "Library/Preferences", pathlib.Path("/Library/Preferences")):
        for path in folder.rglob("*.plist"):
            try:
                found[str(path)] = repr(plistlib.loads(path.read_bytes()))
            except (OSError, ValueError, plistlib.InvalidFileException):
                found[str(path)] = "unreadable"
    return found


def main():
    binary = str(pathlib.Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory(prefix="privr-trial-") as root:
        root = pathlib.Path(root).resolve()
        home = root / "home"
        home.mkdir()
        written = root / "written"
        check(sandboxed("/usr/bin/touch", str(written)).returncode == -9 and not written.exists(),
              "the sandbox kills a process that writes")

        command = (binary, "check", "--all", "--profile", "restrictive")
        before = preferences()
        need(len(before) > 10, f"preferences are readable, got {len(before)}")
        real = sandboxed(*command, "--format", "json")
        text = sandboxed(*command)
        changed = difference(before, preferences())
        need(real.returncode in (0, 1, 3) and text.returncode == real.returncode,
             f"check runs to the end under the sandbox, got {real.returncode} {text.returncode} {real.stderr}")
        check(True, f"check --all finished with exit {real.returncode} without attempting a write")
        print(f"   {len(before)} preference files compared, changed by anything meanwhile: {sorted(changed)}")
        empty = sandboxed(*command, "--format", "json", env={"HOME": str(home), "PATH": "/usr/bin:/bin"})
        check(not list(home.iterdir()), "a check in an empty home leaves it empty")

        for label, done in (("this account", real), ("an empty home", empty)):
            report = json.loads(done.stdout)
            results = report["results"]
            need(len(results) == report["carried"] and results, f"{label}: every control is listed")
            for result in results:
                print(f"     {result['id']}: {result['outcome']} ({result.get('observation_reason')})")
                if result["outcome"] == "pass":
                    need(result["confident"] and result.get("observed") == result["desired"]
                         and result["observation_basis"] == "established",
                         f"{label}: a pass shows what was read, got {result}")
            established = sum(r["observation_basis"] == "established" for r in results)
            passes = sum(r["outcome"] == "pass" for r in results)
            check(passes <= established, f"{label}: {passes} of {len(results)} pass, {established} have evidence")
            check(report["summary"]["pass"] == passes and (report["complete"] is False or established == len(results)),
                  f"{label}: the summary does not claim more")
    print("macOS check trial passed.")


if __name__ == "__main__":
    main()
