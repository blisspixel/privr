#!/usr/bin/env python3
"""Clean a real browser's cache, then reopen it and see what it still has.

  browser_cache.py <privr binary> chromium <command...>
  browser_cache.py <privr binary> firefox <command...>
  browser_cache.py <privr binary> firefox-flatpak <command...>

Everything runs in a disposable home with a page served from this machine. The
server is the witness: after cleanup the browser must still send its cookie
and must fetch the cached file again. privr's own report is not evidence here.

A Flatpak browser keeps its cache in its own sandbox folder, which cleanup does
not cover. There the trial proves the opposite: privr measures it and cleaning
the ordinary browser leaves it alone.
"""

import http.server
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time

PAGE = b"<!doctype html><title>t</title><script src=/asset.js></script>"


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


def main():
    binary, kind, command = pathlib.Path(sys.argv[1]).resolve(), sys.argv[2], sys.argv[3:]
    sandboxed = kind == "firefox-flatpak"
    target = f"browser.residue.{kind.removesuffix('-flatpak')}-cache"
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/"

    with tempfile.TemporaryDirectory(prefix="privr-browser-") as root:
        home = pathlib.Path(root).resolve() / "home"
        home.mkdir()
        env = {k: v for k, v in os.environ.items() if not k.startswith("XDG_")}
        env["HOME"] = str(home)
        shot = home / "shot.png"
        if kind == "chromium":
            flags = [
                "--headless=new", "--no-first-run", "--disable-gpu", "--password-store=basic",
                "--disable-background-networking", "--timeout=8000",
                # Headless mode otherwise discards its profile. This is the
                # normal location, so the cache lands where it usually does.
                f"--user-data-dir={home}/.config/chromium", f"--screenshot={shot}", url,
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
                env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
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
        check(seen["total_files_affected"] > 0, f"preview finds {seen['total_files_affected']} cached files")
        check(not fetched(visit(), "/asset.js"), "preview left the cache in place")
        privr("--yes")

        after = visit()
        check(fetched(after, "/"), "the browser opens again after cleanup")
        check("session=kept" in fetched(after, "/")[0], "it is still signed in")
        check(fetched(after, "/asset.js"), "it downloads the file again, so the cache really went")
    print(f"{kind} cache trial passed.")


if __name__ == "__main__":
    main()
