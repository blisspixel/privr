#!/usr/bin/env python3
"""Change and undo the GNOME and KDE settings in a throwaway desktop session.

  settings_linux.py <privr binary> [--machine]

Home, runtime directory and session bus are temporary, so a local run cannot
reach the real desktop. Real dconf, gsettings and kwriteconfig6 do the seeding
and reading. --machine also tries system-wide defaults and locks with sudo, and
only runs on a disposable hosted machine.
"""

import hashlib
import os
import pathlib
import subprocess
import sys
import tempfile

from settings_common import Privr, check, cycle, difference, need

SCHEMA = "org.gnome.desktop.privacy"
FOLDER = "/org/gnome/desktop/privacy/"
GNOME = {
    "gnome.crash-reporting.technical-problems": "report-technical-problems",
    "gnome.history.application-usage": "remember-app-usage",
    "gnome.history.recent-files": "remember-recent-files",
    "gnome.telemetry.software-usage": "send-software-usage-stats",
}
KDE = "kde.user-feedback.global"


def run(*command, **options):
    return subprocess.run(command, check=True, capture_output=True, text=True, **options).stdout.strip()


def files(home):
    """Every file privr could touch, except its own journal and dconf's database."""
    found = {}
    for path in home.rglob("*"):
        name = str(path.relative_to(home))
        if path.is_file() and not name.startswith((".local/state/privr/", ".config/dconf/", ".cache/")):
            found[name] = (oct(path.stat().st_mode), hashlib.sha256(path.read_bytes()).hexdigest())
    return found


class Dconf:
    """One key in the user's dconf database. None means no stored value."""

    def __init__(self, name):
        self.key = name

    def read(self):
        return run("dconf", "read", FOLDER + self.key) or None

    def write(self, state):
        if state is None:
            run("dconf", "reset", FOLDER + self.key)
        else:
            run("dconf", "write", FOLDER + self.key, state)


class Kde:
    """FeedbackLevel in the user's PlasmaUserFeedback, or None."""

    key = ".config/PlasmaUserFeedback"

    def __init__(self, home):
        self.path = home / self.key

    def read(self):
        if not self.path.exists():
            return None
        group = ""
        for line in self.path.read_text().splitlines():
            if line.startswith("["):
                group = line
            elif group == "[Global]" and line.startswith("FeedbackLevel="):
                return line.partition("=")[2]
        return None

    def write(self, state):
        if state == self.read():
            # kwriteconfig6 would record a deletion that hides the system value.
            return
        arguments = ["--delete", ""] if state is None else [state]
        run("kwriteconfig6", "--file", "PlasmaUserFeedback", "--group", "Global", "--key", "FeedbackLevel", *arguments)


def gnome(privr, home):
    def snapshot():
        stored = {}
        for line in run("dconf", "dump", "/").splitlines():
            if line.startswith("["):
                group = line[1:-1]
            elif line:
                name, _, value = line.partition("=")
                stored[name if group == FOLDER.strip("/") else f"{group}/{name}"] = value
        return stored | files(home)

    run("dconf", "write", "/org/gnome/desktop/interface/clock-show-date", "false")
    run("dconf", "write", FOLDER + "old-files-age", "uint32 9")
    for control, name in GNOME.items():
        target = Dconf(name)
        target.write(None)
        default = run("gsettings", "get", SCHEMA, name)
        tampers = [("the setting was turned back on", "true"), ("the stored value was removed", None)]
        cycle(privr, control, "a stored true", target, "true", "false", tampers, snapshot)
        if default == "true":
            cycle(privr, control, "no stored value", target, None, "false", tampers, snapshot)
        else:
            target.write(None)
            code, result = privr.outcome(control)
            check(code == 0 and result["outcome"] == "pass", f"{control}: off by default here and passes")
        target.write(None)


def kde(privr, home):
    target = Kde(home)
    for name, value in (("SurveyInterval", "7"), ("FeedbackLevel", "16")):
        run("kwriteconfig6", "--file", "PlasmaUserFeedback", "--group", "Global", "--key", name, value)
    run("kwriteconfig6", "--file", "PlasmaUserFeedback", "--group", "Other", "--key", "Keep", "1")
    tampers = [("another level", "48"), ("the stored level was removed", None)]
    for level in ("16", "64"):
        cycle(privr, KDE, f"level {level}", target, level, "0", tampers, lambda: files(home))
    target.path.unlink()
    code, result = privr.outcome(KDE)
    check(code == 0 and result["outcome"] == "pass", f"{KDE}: no file is the documented off default and passes")


def sudo_write(path, text):
    subprocess.run(["sudo", "mkdir", "-p", os.path.dirname(path)], check=True)
    subprocess.run(["sudo", "tee", path], input=text, text=True, check=True, stdout=subprocess.DEVNULL)


def kde_machine(privr, home):
    target, system = Kde(home), "/etc/xdg/PlasmaUserFeedback"
    sudo_write(system, "[Global]\nFeedbackLevel=32\n")
    tampers = [("another level", "48")]
    cycle(privr, KDE, "only a system-wide level", target, None, "0", tampers, lambda: files(home))
    need(not target.path.exists(), "undo removed the file it had to create")
    target.path.write_text("[Other]\nKeep=1\n")
    cycle(privr, KDE, "a system-wide level beside other settings", target, None, "0", tampers, lambda: files(home))
    sudo_write(system, "[Global][$i]\nFeedbackLevel=32\n")
    refused(privr, KDE, lambda: files(home), "a locked system-wide level")
    subprocess.run(["sudo", "rm", system], check=True)


def refused(privr, control, snapshot, label):
    before = snapshot()
    _, result = privr.outcome(control)
    need(result["outcome"] == "drift", f"{control}: {label} still sharing is drift, got {result}")
    _, report, _ = privr("apply", "--control", control, "--profile", "restrictive", "--yes", "--force", "--accept-risk", control)
    need(not report or report["applied_changes"] == 0, f"{control}: {label} is not changed, got {report}")
    check(not difference(before, snapshot()), f"{control}: {label} is reported as sharing and left alone")


def gnome_machine(privr, home):
    control, name = "gnome.history.recent-files", "remember-recent-files"
    sudo_write("/etc/dconf/profile/user", "user-db:user\nsystem-db:trial\n")
    for value in ("true", "false"):
        sudo_write("/etc/dconf/db/trial.d/00-trial", f"[{FOLDER.strip('/')}]\n{name}={value}\n")
        sudo_write("/etc/dconf/db/trial.d/locks/trial", f"{FOLDER}{name}\n")
        subprocess.run(["sudo", "dconf", "update"], check=True)
        need(run("gsettings", "writable", SCHEMA, name) == "false", "the administrator lock is in force")
        if value == "true":
            refused(privr, control, lambda: {"dump": run("dconf", "dump", "/")}, "a locked setting")
        else:
            code, result = privr.outcome(control)
            check(code == 0 and result["outcome"] == "pass" and result["management_source"] == "local_policy",
                  f"{control}: locked off passes and names the administrator")
    subprocess.run(["sudo", "rm", "-r", "/etc/dconf/db/trial.d", "/etc/dconf/db/trial", "/etc/dconf/profile/user"], check=True)


def session(binary, machine):
    home = pathlib.Path(os.environ["HOME"])
    desktop = os.environ["XDG_CURRENT_DESKTOP"]
    privr = Privr(binary, dict(os.environ))
    _, listed, _ = privr("list")
    offered = {e["id"] for e in listed["entries"] if e["remediation"] == "automatic"}
    check(offered == GNOME.keys() | {KDE}, f"this trial covers all {len(offered)} settings privr can change")
    if desktop == "GNOME":
        gnome(privr, home)
        if machine:
            gnome_machine(privr, home)
    else:
        kde(privr, home)
        if machine:
            kde_machine(privr, home)


def main():
    machine = "--machine" in sys.argv[2:]
    if machine:
        need(os.environ.get("GITHUB_ACTIONS") == "true", "--machine changes /etc: only on a disposable hosted runner")
    for desktop in ("GNOME", "KDE"):
        with tempfile.TemporaryDirectory(prefix="privr-trial-", ignore_cleanup_errors=True) as root:
            root = pathlib.Path(root).resolve()
            for name in ("home/.config", "run"):
                (root / name).mkdir(parents=True, mode=0o700)
            env = {
                "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": str(root / "home"),
                "XDG_RUNTIME_DIR": str(root / "run"), "XDG_CURRENT_DESKTOP": desktop,
                "XDG_SESSION_TYPE": "wayland", "WAYLAND_DISPLAY": "privr-trial",
                "GITHUB_ACTIONS": os.environ.get("GITHUB_ACTIONS", ""), "PRIVR_TRIAL_SESSION": str(root),
            }
            done = subprocess.run(
                ["dbus-run-session", "--", sys.executable, __file__, str(pathlib.Path(sys.argv[1]).resolve()), *sys.argv[2:]],
                env=env, stderr=subprocess.PIPE, text=True)
            if done.returncode:
                raise SystemExit(f"{done.stderr}\n{desktop} settings trial failed.")
        print(f"{desktop} settings trial passed.", flush=True)


if __name__ == "__main__":
    if os.environ.get("PRIVR_TRIAL_SESSION") and os.environ["HOME"].startswith(os.environ["PRIVR_TRIAL_SESSION"]):
        session(sys.argv[1], "--machine" in sys.argv[2:])
    else:
        main()
