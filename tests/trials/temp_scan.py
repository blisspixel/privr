#!/usr/bin/env python3
"""Time a Temp preview, then a cleanup, over synthetic folders of known size.

  temp_scan.py <privr binary> [file counts...]

Windows only. Half the files are old enough to be eligible. The first run
after creation is reported apart from the repeats, which read a warm cache.
"""

import json
import os
import pathlib
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor


def main():
    binary = pathlib.Path(sys.argv[1]).resolve()
    counts = [int(n) for n in sys.argv[2:]] or [1_000, 10_000, 100_000]
    print("| Files | First preview | Median of 5 repeats | Delete half |\n|---|---|---|---|")
    with tempfile.TemporaryDirectory(prefix="privr-temp-") as root:
        for count in counts:
            local = pathlib.Path(root) / str(count) / "AppData/Local"
            old = time.time() - 10 * 24 * 3600

            def fill(folder):
                directory = local / "Temp" / f"d{folder}"
                directory.mkdir(parents=True)
                for index in range(100):
                    path = directory / f"{index}.tmp"
                    path.write_bytes(b"x" * 64)
                    if index % 2:
                        os.utime(path, (old, old))

            with ThreadPoolExecutor(8) as pool:
                list(pool.map(fill, range(count // 100)))
            env = {**os.environ, "LOCALAPPDATA": str(local), "USERPROFILE": str(local.parent.parent)}
            times = []
            for _ in range(6):
                start = time.perf_counter()
                done = subprocess.run(
                    [str(binary), "clean", "--target", "windows.residue.temp", "--preview", "--format", "json"],
                    env=env, capture_output=True, text=True, timeout=120, check=True,
                )
                times.append(time.perf_counter() - start)
                found = json.loads(done.stdout)["total_files_affected"]
                if found != count // 2:
                    raise SystemExit(f"FAILED: expected {count // 2} eligible files, found {found}")
            start = time.perf_counter()
            subprocess.run(
                [str(binary), "clean", "--target", "windows.residue.temp", "--yes", "--format", "json"],
                env=env, capture_output=True, text=True, timeout=300, check=True,
            )
            deleted = time.perf_counter() - start
            left = sum(len(files) for *_, files in os.walk(local / "Temp"))
            if left != count - count // 2:
                raise SystemExit(f"FAILED: expected {count - count // 2} files left, found {left}")
            print(
                f"| {count:,} | {times[0]:.2f} s | {statistics.median(times[1:]):.2f} s | {deleted:.2f} s |",
                flush=True,
            )


if __name__ == "__main__":
    main()
