#!/usr/bin/env python3
"""Clean a real browser's cache, then reopen it and see what it still has.

  browser_cache.py <privr binary> chromium <command...>
  browser_cache.py <privr binary> firefox <command...>
  browser_cache.py <privr binary> firefox-flatpak <command...>

chromium, chrome and edge all take the Chromium flags. Everything runs in a
disposable home with a page served from this machine. The server is the witness:
after cleanup the browser must still send its cookie, still hold what the page
stored, and must fetch the cached file again. History and bookmarks are read
from the profile. privr's own report is not evidence here.

A Flatpak browser keeps its cache in its own sandbox folder, which cleanup does
not cover. There the trial proves the opposite: privr measures it and cleaning
the ordinary browser leaves it alone.
"""

import http.server
import json
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

# The synchronous request reports what the page stored before this visit.
PAGE = b"""<!doctype html><title>t</title><script src=/asset.js></script><script>
const seen = new XMLHttpRequest();
seen.open("GET", "/stored?" + (localStorage.getItem("note") || "nothing"), false);
seen.send();
localStorage.setItem("note", "kept");
</script>"""

# Where each Chromium browser keeps its profile under a home folder.
PROFILES = {
    ("chromium", "linux"): ".config/chromium",
    ("chrome", "win32"): "AppData/Local/Google/Chrome/User Data",
    ("edge", "win32"): "AppData/Local/Microsoft/Edge/User Data",
    ("chrome", "darwin"): "Library/Application Support/Google/Chrome",
    ("edge", "darwin"): "Library/Application Support/Microsoft Edge",
}


class Site(http.server.BaseHTTPRequestHandler):
    log = []

    def do_GET(self):
        self.log.append((self.path, self.headers.get("Cookie") or ""))
        asset = self.path == "/asset.js"
        body = b"/*" + b"x" * 200_000 + b"*/" if asset else PAGE
        self.send_response(200)
        self.send_header("Content-Type", "text/javascript" if asset else "text/html")
        self.send_header("Content-Length", str(len(body)))
        if asset:
            self.send_header("Cache-Control", "public, max-age=86400, immutable")
        else:
            self.send_header("Cache-Control", "no-store")
            if "session=" not in (self.headers.get("Cookie") or ""):
                self.send_header("Set-Cookie", "session=kept; Max-Age=86400; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def check(condition, message):
    if not condition:
        raise SystemExit(f"FAILED: {message}")
    print(f"ok: {message}")


def remembers(database, table, url, scratch):
    """Whether a copy of the browser's history database still lists the page."""
    for path in database.parent.glob(database.name + "*"):
        shutil.copy(path, scratch / path.name)
    with sqlite3.connect(scratch / database.name) as copy:
        return copy.execute(f"SELECT count(*) FROM {table} WHERE url = ?", (url,)).fetchone()[0] > 0


def main():
    binary, kind, command = pathlib.Path(sys.argv[1]).resolve(), sys.argv[2], sys.argv[3:]
    sandboxed = kind == "firefox-flatpak"
    engine = "firefox" if kind.startswith("firefox") else "chromium"
    target = f"browser.residue.{kind.removesuffix('-flatpak')}-cache"
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/"

    with tempfile.TemporaryDirectory(
        prefix="privr-browser-",
        # macOS names its usual temporary folder in two ways, and Chrome only
        # uses the normal cache location when the two names agree.
        dir=pathlib.Path.home() if sys.platform == "darwin" else None,
        # A browser on Windows can hold a file for a moment after it exits.
        ignore_cleanup_errors=sys.platform == "win32",
    ) as root:
        home = pathlib.Path(root).resolve() / "home"
        home.mkdir()
        env = {k: v for k, v in os.environ.items() if not k.startswith("XDG_")}
        env.update(HOME=str(home), CFFIXED_USER_HOME=str(home), MOZ_HEADLESS="1")
        privr_env = dict(env)
        if sys.platform == "win32":
            # A Windows browser signs in to its key store through the account,
            # so only its profile folder moves.
            privr_env.update(
                USERPROFILE=str(home),
                LOCALAPPDATA=str(home / "AppData/Local"),
                APPDATA=str(home / "AppData/Roaming"),
            )
        shot = home / "shot.png"
        bookmarks = None
        if engine == "chromium":
            profile = home / PROFILES[kind, sys.platform]
            bookmarks = profile / "Default/Bookmarks"
            bookmarks.parent.mkdir(parents=True)
            mark = {
                "date_added": "13300000000000000", "guid": "0bc5d13f-2cba-5d74-951f-3f233fe6c908",
                "id": "5", "name": "kept", "type": "url", "url": "https://kept.example/",
            }
            folder = {"children": [], "date_added": "0", "date_modified": "0", "type": "folder"}
            roots = {
                "bookmark_bar": {**folder, "children": [mark], "id": "1", "name": "Bar"},
                "other": {**folder, "id": "2", "name": "Other"},
                "synced": {**folder, "id": "3", "name": "Mobile"},
            }
            bookmarks.write_text(json.dumps({"roots": roots, "version": 1}))
            flags = [
                "--headless=new", "--no-first-run", "--disable-gpu", "--password-store=basic",
                "--disable-background-networking", "--timeout=8000",
                # Headless mode otherwise discards its profile. This is the
                # normal location, so the cache lands where it usually does.
                f"--user-data-dir={profile}", "--use-mock-keychain",
                f"--screenshot={shot}", url,
            ]
        else:
            flags = ["--headless", "--screenshot", str(shot), url]

        def visit():
            start = len(Site.log)
            subprocess.run(
                [*command, *flags], env=env, timeout=60,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            time.sleep(1)
            return Site.log[start:]

        def run(*arguments):
            done = subprocess.run(
                [str(binary), *arguments, "--format", "json"],
                env=privr_env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
            )
            check(done.returncode == 0, f"privr {' '.join(arguments)} succeeds")
            return json.loads(done.stdout)

        def privr(*arguments):
            return run("clean", "--target", target, *arguments)

        def fetched(log, path):
            return [cookie for requested, cookie in log if requested == path]

        check(fetched(visit(), "/asset.js"), "the first visit downloads the file")
        control = visit()
        check(fetched(control, "/"), "the second visit reaches the page")
        check("session=kept" in fetched(control, "/")[0], "the browser kept its cookie by itself")
        check(not fetched(control, "/asset.js"), "the browser reuses its cached file")

        if sandboxed:
            measured = run("inspect", "flatpak")
            size = sum(place["bytes"] or 0 for place in measured["locations"])
            check(size > 200_000, f"privr measures the sandboxed cache ({size:,} bytes)")
            check(str(home) not in json.dumps(measured), "the measurement names no path")
            check(privr("--preview")["total_files_affected"] == 0, "it is outside ordinary cleanup")
            privr("--yes")
            after = visit()
            check("session=kept" in fetched(after, "/")[0], "the sandboxed browser is still signed in")
            check(not fetched(after, "/asset.js"), "and still has its cache")
            print(f"{kind} trial passed.")
            return

        seen = privr("--preview")
        if seen["total_files_affected"] == 0:
            for cache in home.rglob("Cache_Data"):
                print("    cache found at", cache.relative_to(home))
        check(seen["total_files_affected"] > 0, f"preview finds {seen['total_files_affected']} cached files")
        check(not fetched(visit(), "/asset.js"), "preview left the cache in place")
        privr("--yes")

        after = visit()
        check(fetched(after, "/"), "the browser opens again after cleanup")
        check("session=kept" in fetched(after, "/")[0], "it is still signed in")
        check(fetched(after, "/stored?kept"), "the site still has what it stored")
        check(fetched(after, "/asset.js"), "it downloads the file again, so the cache really went")

        if engine == "chromium":
            check("https://kept.example/" in bookmarks.read_text(), "the bookmark is still there")
            history, table = profile / "Default/History", "urls"
        else:
            history, table = next(home.rglob("places.sqlite")), "moz_places"
        scratch = pathlib.Path(root) / "history"
        scratch.mkdir()
        check(remembers(history, table, url, scratch), "browsing history still lists the page")
    print(f"{kind} cache trial passed.")


if __name__ == "__main__":
    main()
