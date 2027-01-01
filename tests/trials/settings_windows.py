#!/usr/bin/env python3
"""Change and undo every Windows setting privr can change, on a disposable machine.

  settings_windows.py <privr binary>

Needs an administrator. The registry is read and seeded with winreg. Three
independent records must agree: the values themselves, registry exports from
before, during and after, and a kernel trace of every registry write.
"""

import ctypes
import datetime
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import traceback
import winreg
import xml.etree.ElementTree as xml

from settings_common import Privr, check, cycle, difference, need

HIVES = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
VIEW = winreg.KEY_WOW64_64KEY
DWORD, SZ, EXPAND = winreg.REG_DWORD, winreg.REG_SZ, winreg.REG_EXPAND_SZ
ABSENT = None

USER = r"HKCU\Software\Microsoft\Windows\CurrentVersion"
CONSENT = USER + r"\CapabilityAccessManager\ConsentStore"
CONTENT = USER + r"\ContentDeliveryManager"
POLICY = r"HKLM\SOFTWARE\Policies\Microsoft"
CONTROL = r"HKLM\SYSTEM\CurrentControlSet\Control"

# control: (key, value, number that shares, number privr should write,
#           whether an absent value also shares)
NUMBERS = {
    "windows.advertising.id": (USER + r"\AdvertisingInfo", "Enabled", 1, 0, True),
    "windows.browser.edge.telemetry": (r"HKCU\Software\Policies\Microsoft\Edge", "DiagnosticData", 2, 1, True),
    "windows.delivery-optimization.mode": (POLICY + r"\Windows\DeliveryOptimization", "DODownloadMode", 1, 0, True),
    "windows.diagnostics.error-reporting": (POLICY + r"\Windows\Windows Error Reporting", "Disabled", 0, 1, True),
    "windows.diagnostics.feedback": (r"HKCU\Software\Microsoft\Siuf\Rules", "NumberOfSIUFInPeriod", 1, 0, True),
    "windows.diagnostics.inventory-collector": (POLICY + r"\Windows\AppCompat", "DisableInventory", 0, 1, True),
    "windows.experience.start-suggestions": (CONTENT, "SubscribedContent-338389Enabled", 1, 0, True),
    "windows.experience.suggested-apps": (CONTENT, "SilentInstalledAppsEnabled", 1, 0, True),
    "windows.experience.system-suggestions": (CONTENT, "SystemPaneSuggestionsEnabled", 1, 0, True),
    "windows.experience.tailored": (USER + r"\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled", 1, 0, True),
    "windows.search.device-history": (USER + r"\SearchSettings", "IsDeviceSearchHistoryEnabled", 1, 0, True),
    "windows.search.web": (USER + r"\Search", "BingSearchEnabled", 1, 0, True),
    "windows.security.llmnr": (POLICY + r"\Windows NT\DNSClient", "EnableMulticast", 1, 0, True),
    "windows.security.ncsi-probing": (
        POLICY + r"\Windows\NetworkConnectivityStatusIndicator", "NoActiveProbe", 0, 1, True),
    "windows.security.wpad": (
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp", "DisableWpad", 0, 1, True),
    "windows.storage.pagefile-clear": (
        CONTROL + r"\Session Manager\Memory Management", "ClearPageFileAtShutdown", 0, 1, True),
    "windows.storage.thumbnail-cache": (USER + r"\Policies\Explorer", "NoThumbnailCache", 0, 1, True),
    "windows.storage.trim-notify": (CONTROL + r"\FileSystem", "DisableDeleteNotification", 1, 0, False),
}
CAPABILITIES = {
    "windows.capability.account-info": "userAccountInformation",
    "windows.capability.activity": "activity",
    "windows.capability.wifi-data": "wifiData",
}
# Microsoft replaced this with an app the policy does not govern.
RETIRED = {"windows.ai.copilot-shell": (r"HKCU\Software\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot")}

EXPORTS = (
    "HKCU",
    r"HKLM\SOFTWARE\Policies",
    r"HKLM\SOFTWARE\Microsoft\Windows",
    r"HKLM\SOFTWARE\Microsoft\PolicyManager",
    r"HKLM\SYSTEM\CurrentControlSet\Control",
    r"HKLM\SYSTEM\CurrentControlSet\Services",
)


def opened(path, access=winreg.KEY_READ, create=False):
    hive, _, rest = path.partition("\\")
    action = winreg.CreateKeyEx if create else winreg.OpenKeyEx
    return action(HIVES[hive], rest, 0, access | VIEW)


class Value:
    def __init__(self, path, name):
        self.path, self.name = path, name
        self.key = (path.lower(), name.lower())
        self.had_key = self.key_exists()

    def key_exists(self):
        try:
            opened(self.path).Close()
            return True
        except FileNotFoundError:
            return False

    def read(self):
        """(type, data) or None. Raw enough to tell REG_SZ from REG_EXPAND_SZ."""
        try:
            with opened(self.path) as key:
                data, kind = winreg.QueryValueEx(key, self.name)
                return kind, data
        except FileNotFoundError:
            return ABSENT

    def write(self, state):
        if state is ABSENT:
            try:
                with opened(self.path, winreg.KEY_SET_VALUE) as key:
                    winreg.DeleteValue(key, self.name)
            except FileNotFoundError:
                pass
            if not self.had_key and self.key_exists():
                # As on a fresh machine, where privr has to create the key.
                hive, _, rest = self.path.partition("\\")
                winreg.DeleteKeyEx(HIVES[hive], rest, VIEW)
            return
        with opened(self.path, winreg.KEY_SET_VALUE, create=True) as key:
            winreg.SetValueEx(key, self.name, 0, *state)


def walk(path, deep, into):
    try:
        key = opened(path)
    except OSError:
        return
    with key:
        children, values, _ = winreg.QueryInfoKey(key)
        for index in range(values):
            try:
                name, data, kind = winreg.EnumValue(key, index)
            except OSError:
                break
            into[(path.lower(), name.lower())] = (kind, data)
        names = []
        for index in range(children if deep else 0):
            try:
                names.append(winreg.EnumKey(key, index))
            except OSError:
                break
    for name in names:
        walk(f"{path}\\{name}", deep, into)


def every_target():
    found = {c: Value(row[0], row[1]) for c, row in NUMBERS.items()}
    found.update({c: Value(f"{CONSENT}\\{name}", "Value") for c, name in CAPABILITIES.items()})
    return found


def snapshot():
    """Every policy value, and every value beside one privr can change."""
    into = {}
    for path in (r"HKLM\SOFTWARE\Policies", r"HKCU\Software\Policies"):
        walk(path, True, into)
    for target in every_target().values():
        walk(target.path, False, into)
    return into


def export(folder, label):
    """{key: {value name: text}} from reg.exe, for the relevant hives."""
    keys = {}
    for index, root in enumerate(EXPORTS):
        path = folder / f"{label}-{index}.reg"
        subprocess.run(["reg.exe", "export", root, str(path), "/y", "/reg:64"], capture_output=True, check=True)
        values, name = None, None
        with open(path, encoding="utf-16", newline="\r\n") as lines:
            for line in lines:
                line = line.rstrip("\r\n")
                if line.startswith("[") and line.endswith("]"):
                    values, name = keys.setdefault(line[1:-1].lower(), {}), None
                elif values is not None and (match := re.match(r'("(?:[^"\\]|\\.)*"|@)=(.*)', line)):
                    name = match[1].strip('"').replace("\\\\", "\\").replace('\\"', '"').lower()
                    values[name] = match[2]
                elif name is not None and line:
                    values[name] += line
        path.unlink()
    need(len(keys) > 10000, f"the registry export is complete, got {len(keys)} keys")
    return keys


def long_path(path):
    return path.lower().replace("hkcu\\", "hkey_current_user\\", 1).replace("hklm\\", "hkey_local_machine\\", 1)


def changed_values(before, after):
    return {
        (key, name)
        for key in before.keys() | after.keys()
        for name in difference(before.get(key, {}), after.get(key, {}))
    }


class Trace:
    """Every registry write on the machine, with the process that made it."""

    PROVIDER = "{70EB4F03-C1DE-4F73-A051-33D13D5413BD}"  # Microsoft-Windows-Kernel-Registry
    CREATE, SET, DELETE_VALUE, DELETE_KEY = 0x1000, 0x100, 0x200, 0x4000

    def __init__(self, folder):
        self.etl, self.xml = folder / "writes.etl", folder / "writes.xml"

    def __enter__(self):
        mask = self.CREATE | self.SET | self.DELETE_VALUE | self.DELETE_KEY
        subprocess.run(
            ["logman", "create", "trace", "privr-trial", "-ow", "-o", str(self.etl), "-p", self.PROVIDER,
             hex(mask), "0x5", "-nb", "64", "256", "-bs", "1024", "-mode", "Sequential", "-max", "2048", "-ets"],
            check=True)
        return self

    def __exit__(self, *_):
        subprocess.run(["logman", "stop", "privr-trial", "-ets"], check=True, stdout=subprocess.DEVNULL)

    def writes(self, runs):
        """[(operation, value or key name)] made by the privr processes in `runs`."""
        subprocess.run(["tracerpt", str(self.etl), "-o", str(self.xml), "-of", "XML", "-y"],
                       check=True, stdout=subprocess.DEVNULL)
        space = "{http://schemas.microsoft.com/win/2004/08/events/event}"
        windows = {}
        for pid, start, end in runs:
            windows.setdefault(pid, []).append((start - 0.5, end + 0.5))
        found, total = [], 0
        for _, event in xml.iterparse(self.xml):
            if event.tag != f"{space}Event":
                continue
            total += 1
            system = event.find(f"{space}System")
            execution = system.find(f"{space}Execution")
            pid = int(execution.get("ProcessID"))
            if pid in windows:
                text = system.find(f"{space}TimeCreated").get("SystemTime")
                whole, _, rest = text.partition(".")
                zone = re.search(r"(Z|[+-]\d\d:\d\d)$", text)
                offset = "+00:00" if not zone or zone[0] == "Z" else zone[0]
                when = datetime.datetime.fromisoformat(whole[:19] + offset).timestamp()
                if any(start - 1 <= when <= end for start, end in windows[pid]):
                    data = {d.get("Name"): (d.text or "").strip() for d in event.iter(f"{space}Data")}
                    found.append((int(system.find(f"{space}EventID").text), data))
            event.clear()
        print(f"   {total} registry events traced, {len(found)} from privr")
        return found


def main():
    need(os.environ.get("GITHUB_ACTIONS") == "true", "this changes the machine: run it on a disposable hosted runner")
    need(ctypes.windll.shell32.IsUserAnAdmin(), "the trial runs as an administrator")
    folder = pathlib.Path(tempfile.mkdtemp(prefix="privr-trial-"))
    env = dict(os.environ, LOCALAPPDATA=str(folder / "state"))
    (folder / "state").mkdir()
    privr = Privr(pathlib.Path(sys.argv[1]).resolve(), env)

    _, listed, _ = privr("list")
    offered = {e["id"] for e in listed["entries"] if e["remediation"] == "automatic"}
    check(offered == NUMBERS.keys() | CAPABILITIES.keys() | RETIRED.keys(),
          f"this trial covers all {len(offered)} settings privr can change")

    targets = every_target()
    original = {control: target.read() for control, target in targets.items()}
    writes, failures = 0, []

    def attempt(*arguments):
        # Report every broken setting in one run, and still fail.
        nonlocal writes
        try:
            cycle(privr, *arguments, snapshot)
        except SystemExit as failure:
            print(failure, flush=True)
            failures.append(str(failure))
        except Exception:
            traceback.print_exc()
            failures.append(f"{arguments[0]} from {arguments[1]}: the trial itself broke")
        writes += 2

    trace = Trace(folder)
    with trace:
        for control, (path, name, sharing, private, absent_shares) in NUMBERS.items():
            target = targets[control]
            tampers = [("another number", (DWORD, 77)), ("deletion", ABSENT),
                       ("the same number as text", (SZ, str(private)))]
            seeds = [("a stored number", (DWORD, sharing))]
            if absent_shares:
                seeds.append(("no stored value", ABSENT))
            for label, seed in seeds:
                attempt(control, label, target, seed, (DWORD, private), tampers)
            target.write(original[control])
        for control in CAPABILITIES:
            target = targets[control]
            tampers = [("Allow", (SZ, "Allow")), ("deletion", ABSENT), ("the same text as another type", (EXPAND, "Deny"))]
            for label, seed in (("stored text", (SZ, "Allow")), ("no stored value", ABSENT),
                                ("expandable text", (EXPAND, "Allow"))):
                attempt(control, label, target, seed, (SZ, "Deny"), tampers)
            target.write(original[control])

        for control, (path, name) in RETIRED.items():
            _, result = privr.outcome(control)
            code, report, error = privr("apply", "--control", control, "--profile", "restrictive",
                                        "--yes", "--force", "--accept-risk", control)
            if result["outcome"] != "not_applicable" or (report and report["applied_changes"]):
                failures.append(f"{control}: not applicable here, got {result} {code} {report} {error}")
            if Value(path, name).read() is not ABSENT:
                failures.append(f"{control}: wrote a value that means nothing here")
            print(f"ok: {control}: reported not applicable and never written")

        # All of them at once, against registry exports.
        for control, target in targets.items():
            target.write((DWORD, NUMBERS[control][2]) if control in NUMBERS else (SZ, "Allow"))
        seeded = {control: target.read() for control, target in targets.items()}
        before = export(folder, "before")
        selected = [a for control in targets for a in ("--control", control)]
        accepted = [a for control in targets for a in ("--accept-risk", control)]
        code, report, error = privr("apply", "--profile", "restrictive", *selected, *accepted, "--yes", "--force")
        writes += 2 * len(targets)
        check(code == 0 and report["applied_changes"] == len(targets),
              f"one apply changes all {len(targets)} settings (exit {code}) {error}")
        during = export(folder, "during")
        planned = {(long_path(t.path), t.name.lower()) for t in targets.values()}
        moved = changed_values(before, during)
        check(planned <= moved, "the registry export shows every planned value changed")
        _, report, _ = privr("check", "--all", "--profile", "restrictive")
        outcomes = {r["id"]: r["outcome"] for r in report["results"]}
        check(all(outcomes[c] == "pass" for c in targets), "check passes for all of them together")
        code, report, error = privr("undo", "--yes")
        check(code == 0 and report["restored_changes"] == len(targets), f"one undo restores all of them (exit {code}) {error}")
        after = export(folder, "after")
        check({c: t.read() for c, t in targets.items()} == seeded, "every value, type and presence is back")

    check(not planned & changed_values(before, after), "the exports from before and after agree on every planned value")
    policy = ("hkey_local_machine\\software\\policies", "hkey_current_user\\software\\policies")
    others = (moved | changed_values(before, after)) - planned
    check(not [k for k in others if k[0].startswith(policy)], "no other policy value changed")
    print(f"   {len(others)} unrelated values changed meanwhile; the trace below shows privr wrote none of them")
    for key, name in sorted(others)[:20]:
        print(f"     {key} {name}")

    events = trace.writes(privr.runs)
    values = {t.name.lower() for t in targets.values()}
    changes = [(number, data) for number, data in events if "ValueName" in data]
    for number, data in events[:3] + changes[:3]:
        print(f"     event {number}: {data}")

    # Windows keeps its own notification state under this key. Its libraries
    # update that from inside any process, so it is not privr's doing.
    notifications = "hkey_local_machine\\system\\currentcontrolset\\control\\notifications"

    def belongs_to_windows(name):
        holders = [key for key, held in during.items() if name.lower() in held]
        return re.fullmatch(r"[0-9A-F]{16}", name) and holders == [notifications]

    own = [(number, data) for number, data in changes if belongs_to_windows(data["ValueName"])]
    changes = [change for change in changes if change not in own]
    print(f"   {len(own)} writes were Windows notification state: {sorted({d['ValueName'] for _, d in own})}")
    strangers = [d for _, d in changes if d["ValueName"].lower() not in values]
    check(not strangers, f"privr wrote no value outside its plan, got {strangers[:5]}")
    made = {d.get("RelativeName", "").lower() for _, d in events if d.get("Disposition") in ("1", "0x1")}
    missing = {t.path.partition("\\")[2].lower() for t in targets.values() if not t.had_key}
    check(made and made <= missing,
          f"privr created only the keys its values needed, which stay empty after undo: {sorted(made)}")
    if not failures:
        check(len(changes) == writes, f"privr made exactly {writes} registry value writes, traced {len(changes)}")

    for control, target in targets.items():
        target.write(original[control])
    if failures:
        raise SystemExit("\n".join([f"{len(failures)} failures:", *failures]))
    print("Windows settings trial passed.")


if __name__ == "__main__":
    main()
