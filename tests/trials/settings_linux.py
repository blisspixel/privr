#!/usr/bin/env python3
"""Change and undo the GNOME and KDE settings in a throwaway desktop session.

  settings_linux.py <privr binary> [--machine] [--older <published privr>]

Home, runtime directory and session bus are temporary, so a local run cannot
reach the real desktop. Real dconf, gsettings and kwriteconfig6 do the seeding
and reading. --machine also tries system-wide defaults and locks with sudo, and
only runs on a disposable hosted machine. --older applies with that release and
undoes with the binary under test.
"""

import argparse
import hashlib
import os
import pathlib
import platform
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
PROBLEMS = "gnome.crash-reporting.technical-problems"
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

    def __init__(self, name, database="user"):
        self.key = name
        # Only the user's database: a plain read also returns system defaults.
        self.only = pathlib.Path(os.environ["XDG_RUNTIME_DIR"]) / f"only-{database}"
        self.only.write_text(f"user-db:{database}\n")

    def read(self):
        return run("dconf", "read", FOLDER + self.key, env=os.environ | {"DCONF_PROFILE": str(self.only)}) or None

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
        if control == PROBLEMS and platform.freedesktop_os_release()["ID"] == "ubuntu":
            unused(privr, control, target, snapshot)
            continue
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


def unused(privr, control, target, snapshot):
    """Ubuntu hides this switch and uses Whoopsie, so the value proves nothing."""
    select = ("--control", control, "--profile", "restrictive")
    for stored in ("true", "false", None):
        target.write(stored)
        before = snapshot()
        code, result = privr.outcome(control)
        need(code == 3 and result["outcome"] == "unknown", f"{control}: stored {stored} is unknown, got {code} {result}")
        code, plan, error = privr("plan", *select)
        need(plan and plan["changes"] == [], f"{control}: no change is offered, got {code} {plan} {error}")
        code, report, error = privr("apply", *select, "--yes", "--force", "--accept-risk", control)
        need(report and report["applied_changes"] == 0, f"{control}: nothing is applied, got {code} {report} {error}")
        need(target.read() == stored and not difference(before, snapshot()), f"{control}: stored {stored} is left alone")
    target.write(None)
    check(True, f"{control}: unknown on Ubuntu, no change offered, stored values left alone")


def gnome_defaults(privr, home, set_default, database="user"):
    """An administrator default the user may override is not the user's own value."""
    def snapshot():
        own = {key: Dconf(key, database).read() for key in GNOME.values()}
        return {key: value for key, value in own.items() if value} | files(home)

    on, removed = ("the setting was turned back on", "true"), ("the stored value was removed", None)
    for control in ("gnome.history.recent-files", "gnome.telemetry.software-usage"):
        name = GNOME[control]
        target = Dconf(name, database)
        set_default(name, "true")
        cycle(privr, control, f"only an administrator default in {database}", target, None, "false", [on, removed], snapshot)
        # Removing the stored value here leaves the setting off, as privr left it.
        set_default(name, "false")
        cycle(privr, control, f"a stored true over a default of off in {database}", target, "true", "false", [on, removed], snapshot)
        target.write(None)


def gnome_layers(privr, home):
    """The same without root: dconf accepts a compiled file as a lower layer."""
    layers = pathlib.Path(os.environ["XDG_RUNTIME_DIR"]) / "layers"
    (layers / "source").mkdir(parents=True)

    def set_default(name, value):
        (layers / "source" / "trial").write_text(f"[{FOLDER.strip('/')}]\n{name}={value}\n")
        run("dconf", "compile", str(layers / "compiled"), str(layers / "source"))

    def use(first):
        (layers / "profile").write_text(f"# trial\n\n  {first}  # own\nfile-db:{layers}/compiled\n")
        os.environ["DCONF_PROFILE"] = privr.env["DCONF_PROFILE"] = str(layers / "profile")

    for database in ("user", "another"):
        use(f"user-db:{database}")
        gnome_defaults(privr, home, set_default, database)
    # Here the user's own value cannot be read apart from the default.
    control, name = "gnome.history.recent-files", "remember-recent-files"
    use("service-db:keyfile/user")
    set_default(name, "true")
    refused(privr, control, lambda: files(home), "a setting whose stored value cannot be told apart")
    del os.environ["DCONF_PROFILE"], privr.env["DCONF_PROFILE"]


def older_journal(privr, older, control, target, states):
    """A change applied by a published release is undone by this one."""
    published = Privr(older, privr.env)
    for seed, applied, restored in states:
        target.write(seed)
        code, report, error = published("apply", "--control", control, "--profile", "restrictive", "--yes", "--force", "--accept-risk", control)
        need(code == 0 and target.read() == applied, f"{control}: the older release applies, got {code} {report} {error}")
        code, report, error = privr("undo", "--yes")
        need(code == 0 and report["restored_changes"] == 1, f"{control}: undo of an older change, got {code} {report} {error}")
        check(target.read() == restored, f"{control}: a change by an older release from {seed} is undone to {restored}")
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
    for text in ("", "[Global]\n"):
        target.path.write_text(text)
        cycle(privr, KDE, f"a file holding only {text!r}", target, None, "0", tampers, lambda: files(home))
    target.path.unlink()
    sudo_write(system, "[Global][$i]\nFeedbackLevel=32\n")
    refused(privr, KDE, lambda: files(home), "a locked system-wide level")
    subprocess.run(["sudo", "rm", system], check=True)


def refused(privr, control, snapshot, label):
    before = snapshot()
    _, result = privr.outcome(control)
    need(result["outcome"] == "drift", f"{control}: {label} still sharing is drift, got {result}")
    # Nothing could be changed, which is a successful apply of zero changes.
    code, report, error = privr("apply", "--control", control, "--profile", "restrictive", "--yes", "--force", "--accept-risk", control)
    need(code == 0 and report and report["applied_changes"] == 0 and report["unautomated_drift"] == 1,
         f"{control}: {label} is withheld, got {code} {report} {error}")
    check(not difference(before, snapshot()), f"{control}: {label} is reported as sharing and left alone")


def gnome_machine(privr, home):
    control, name = "gnome.history.recent-files", "remember-recent-files"
    sudo_write("/etc/dconf/profile/user", "user-db:user\nsystem-db:trial\n")

    def set_default(key, value):
        sudo_write("/etc/dconf/db/trial.d/00-trial", f"[{FOLDER.strip('/')}]\n{key}={value}\n")
        subprocess.run(["sudo", "dconf", "update"], check=True)

    gnome_defaults(privr, home, set_default)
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


def session(binary, machine, older):
    home = pathlib.Path(os.environ["HOME"])
    desktop = os.environ["XDG_CURRENT_DESKTOP"]
    privr = Privr(binary, dict(os.environ))
    _, listed, _ = privr("list")
    offered = {e["id"] for e in listed["entries"] if e["remediation"] == "automatic"}
    check(offered == GNOME.keys() | {KDE}, f"this trial covers all {len(offered)} settings privr can change")
    if desktop == "GNOME":
        gnome(privr, home)
        gnome_layers(privr, home)
        if older:
            # v0.19.0 and earlier recorded the value in effect, so undo stores it.
            older_journal(privr, older, "gnome.history.recent-files", Dconf("remember-recent-files"),
                          [("true", "false", "true"), (None, "false", "true")])
        if machine:
            gnome_machine(privr, home)
    else:
        kde(privr, home)
        if older:
            older_journal(privr, older, KDE, Kde(home), [("16", "0", "16")])
            # kwriteconfig6 leaves an empty file, which undo now rightly keeps.
            Kde(home).path.unlink(missing_ok=True)
        if machine:
            kde_machine(privr, home)


def main(_binary, machine, _older):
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
                ["dbus-run-session", "--", sys.executable, __file__, *sys.argv[1:]],
                env=env, stderr=subprocess.PIPE, text=True)
            if done.returncode:
                raise SystemExit(f"{done.stderr}\n{desktop} settings trial failed.")
        print(f"{desktop} settings trial passed.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("privr", type=lambda path: str(pathlib.Path(path).resolve()))
    parser.add_argument("--machine", action="store_true")
    parser.add_argument("--older", type=lambda path: str(pathlib.Path(path).resolve()))
    chosen = parser.parse_args()
    inside = os.environ.get("PRIVR_TRIAL_SESSION")
    run_trial = session if inside and os.environ["HOME"].startswith(inside) else main
    run_trial(chosen.privr, chosen.machine, chosen.older)
