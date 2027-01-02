"""One round: each build empties an identical fresh fixture on the same machine.

  delete_rounds.py <folders> <round> <results.jsonl> <name=binary>...
"""

import json, os, pathlib, shutil, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

FILES = 50_000


def settle(folder):
    """Finish writing out a new fixture, so no timing includes its creation."""
    for _ in range(3):
        with open(folder / "flush", "wb") as file:
            file.write(b"x")
            file.flush()
            os.fsync(file.fileno())
        time.sleep(0.5)


def main():
    folders, number, results = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    builds = [item.split("=", 1) for item in sys.argv[4:]]
    shift = number % len(builds)
    old = time.time() - 10 * 24 * 3600
    for name, binary in builds[shift:] + builds[:shift]:
        root = pathlib.Path(tempfile.mkdtemp(prefix="privr-bench-"))
        local = root / "AppData/Local"

        def fill(folder):
            directory = local / "Temp" / f"d{folder}"
            directory.mkdir(parents=True)
            for index in range(FILES // folders):
                path = directory / f"{index}.tmp"
                path.write_bytes(b"x" * 64)
                os.utime(path, (old, old))

        with ThreadPoolExecutor(8) as pool:
            list(pool.map(fill, range(folders)))
        settle(local)
        env = {**os.environ, "LOCALAPPDATA": str(local), "USERPROFILE": str(root)}
        start = time.perf_counter()
        done = subprocess.run(
            [str(pathlib.Path(binary).resolve()), "clean", "--target", "windows.residue.temp", "--yes", "--format", "json"],
            env=env, capture_output=True, text=True, timeout=300,
        )
        seconds = time.perf_counter() - start
        if done.returncode:
            raise SystemExit(f"FAILED {name}: {done.returncode} {done.stderr}")
        removed = json.loads(done.stdout)["total_files_affected"]
        left = sum(len(files) for *_, files in os.walk(local / "Temp"))
        kept = sum(1 for _ in (local / "Temp").iterdir())
        if (removed, left, kept) != (FILES, 0, folders):
            raise SystemExit(f"FAILED {name}: removed {removed}, left {left}, folders {kept}")
        print(f"{folders} folders, round {number}, {name}: {seconds:.2f} s", flush=True)
        with open(results, "a") as file:
            file.write(json.dumps([folders, name, seconds]) + "\n")
        shutil.rmtree(root, ignore_errors=True)


main()
