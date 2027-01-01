#!/usr/bin/env python3
"""Does check describe the service that is running, or only its file?

  running_services.py <privr binary>

Edits the real NetworkManager and Avahi configuration on a disposable machine,
with and without a restart. The daemons themselves say what is in effect: D-Bus
properties read with gdbus, and whether Avahi accepts a service to announce.
"""

import os
import pathlib
import subprocess
import sys
import time

from settings_common import Privr, check, need

NM = "networkmanager.connectivity.check"
AVAHI = "avahi.mdns.publishing"
NM_CONF = "/etc/NetworkManager/conf.d/95-privr-trial.conf"
AVAHI_CONF = "/etc/avahi/avahi-daemon.conf"


def sudo(*command, **options):
    return subprocess.run(["sudo", *command], check=True, capture_output=True, text=True, **options).stdout


def write(path, text):
    sudo("tee", path, input=text)


def active(unit):
    return subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True).stdout.strip()


def nm_property(name):
    out = subprocess.run(
        ["gdbus", "call", "--system", "--dest", "org.freedesktop.NetworkManager",
         "--object-path", "/org/freedesktop/NetworkManager",
         "--method", "org.freedesktop.DBus.Properties.Get", "org.freedesktop.NetworkManager", name],
        check=True, capture_output=True, text=True).stdout
    return "true" in out


def checking():
    return nm_property("ConnectivityCheckAvailable") and nm_property("ConnectivityCheckEnabled")


def network_manager(privr):
    def settings(enabled):
        write(NM_CONF, f"[connectivity]\nenabled={enabled}\nuri=http://127.0.0.1:9/check\ninterval=300\n")

    def restart():
        sudo("systemctl", "restart", "NetworkManager")
        time.sleep(2)

    def agrees(label):
        running = checking()
        _, result = privr.outcome(NM)
        need(result["outcome"] == ("drift" if running else "pass"),
             f"NetworkManager {label}: daemon checking={running}, privr says {result}")
        check(True, f"NetworkManager {label}: daemon checking={running} and privr says {result['outcome']} ({result.get('note')})")
        return running, result.get("note") or ""

    settings("true")
    restart()
    check(agrees("checking")[0], "the daemon really checks to begin with")
    settings("false")
    running, note = agrees("file turned off, not reloaded")
    check(running and "not been reloaded" in note, "the unloaded edit does not pass and the note says so")
    sudo("systemctl", "reload", "NetworkManager")
    time.sleep(2)
    agrees("after a reload")
    restart()
    check(not agrees("after a restart")[0], "the daemon really stopped checking")
    settings("true")
    running, note = agrees("file turned on, not reloaded")
    check(not running and "on reload" in note, "the note warns that a reload turns checking on")
    settings("false")
    restart()
    sudo("busctl", "set-property", "org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager",
         "org.freedesktop.NetworkManager", "ConnectivityCheckEnabled", "b", "true")
    agrees("turned on over D-Bus while the file says off")

    settings("true")
    sudo("systemctl", "stop", "NetworkManager")
    time.sleep(1)
    need(active("NetworkManager") == "inactive", "NetworkManager is stopped")
    _, result = privr.outcome(NM)
    time.sleep(2)
    check(active("NetworkManager") == "inactive", "checking a stopped NetworkManager does not start it")
    check(result["outcome"] != "pass", f"stopped but configured on is not a pass: {result['outcome']}")
    sudo("rm", NM_CONF)


def announces():
    """Whether the running daemon accepts a service to announce."""
    process = subprocess.Popen(["avahi-publish", "-s", "privr-trial", "_privr-trial._tcp", "9"],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        out, _ = process.communicate(timeout=4)
    except subprocess.TimeoutExpired:
        process.kill()
        out, _ = process.communicate()
    need("Established" in out or "Not permitted" in out, f"avahi-publish answered: {out}")
    return "Established" in out


def avahi(privr):
    original = pathlib.Path(AVAHI_CONF).read_text()
    on = "[server]\nuse-ipv4=yes\n\n[publish]\ndisable-publishing=no\npublish-addresses=yes\n"
    off = on.replace("disable-publishing=no", "disable-publishing=yes")

    def restart():
        sudo("systemctl", "restart", "avahi-daemon")
        time.sleep(1)

    def outcome(label, announcing, expected):
        need(announces() == announcing, f"Avahi {label}: the daemon announces={announcing}")
        _, result = privr.outcome(AVAHI)
        need(result["outcome"] == expected, f"Avahi {label}: expected {expected}, got {result}")
        check(True, f"Avahi {label}: daemon announces={announcing} and privr says {expected} ({result.get('note')})")

    write(AVAHI_CONF, on)
    restart()
    outcome("publishing", True, "drift")
    write(AVAHI_CONF, off)
    outcome("file turned off, not restarted", True, "unknown")
    sudo("systemctl", "reload", "avahi-daemon")
    time.sleep(1)
    outcome("after a reload, which does not reread this file", True, "unknown")
    restart()
    outcome("after a restart", False, "pass")
    write(AVAHI_CONF, on)
    restart()
    # A file prepared earlier keeps its old modification time when moved in.
    write(AVAHI_CONF + ".new", off)
    sudo("touch", "-d", "2020-01-01", AVAHI_CONF + ".new")
    sudo("mv", AVAHI_CONF + ".new", AVAHI_CONF)
    outcome("an older file moved into place, not restarted", True, "unknown")
    write(AVAHI_CONF, on)
    sudo("systemctl", "stop", "avahi-daemon.socket", "avahi-daemon.service")
    _, result = privr.outcome(AVAHI)
    check(result["outcome"] == "unknown", f"Avahi stopped but configured on is not a pass: {result.get('note')}")
    check(active("avahi-daemon.service") != "active", "checking a stopped Avahi does not start it")
    write(AVAHI_CONF, original)


def main():
    need(os.environ.get("GITHUB_ACTIONS") == "true", "this edits /etc and stops services: only on a disposable hosted runner")
    privr = Privr(pathlib.Path(sys.argv[1]).resolve(), dict(os.environ))
    failures = []
    for trial in (network_manager, avahi):
        try:
            trial(privr)
        except SystemExit as failure:
            print(failure, flush=True)
            failures.append(str(failure))
    if failures:
        raise SystemExit(f"{len(failures)} services described wrongly.")
    print("Running services trial passed.")


if __name__ == "__main__":
    main()
