"""The sequence every settings trial runs for one control.

`target` reads and writes the real setting without privr. `snapshot()` returns
everything nearby that must not change, keyed so a difference names itself.
"""

import json
import subprocess
import time


def check(condition, message):
    if not condition:
        raise SystemExit(f"FAILED: {message}")
    print(f"ok: {message}", flush=True)


def need(condition, message):
    """A check that prints only when it fails."""
    if not condition:
        raise SystemExit(f"FAILED: {message}")


def difference(before, after):
    return {k for k in before.keys() | after.keys() if before.get(k) != after.get(k)}


class Privr:
    def __init__(self, binary, env):
        self.binary, self.env, self.runs = str(binary), env, []

    def __call__(self, *arguments):
        started = time.time()
        process = subprocess.Popen(
            [self.binary, *arguments, "--format", "json", "--no-input"],
            env=self.env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8",
        )
        out, error = process.communicate(timeout=120)
        self.runs.append((process.pid, started, time.time()))
        return process.returncode, json.loads(out) if out.strip() else None, error

    def outcome(self, control):
        """(exit code, result) of checking one control."""
        code, report, error = self("check", "--all", "--control", control, "--profile", "restrictive")
        need(report, f"{control}: check produced no report: {error}")
        found = [r for r in report["results"] if r["id"] == control]
        need(len(found) == 1, f"{control}: check reports it once")
        return code, found[0]


def cycle(privr, control, label, target, seed, desired, tampers, snapshot):
    """check, plan, apply, check, apply again, tamper, undo: one starting state."""
    who = f"{control} from {label}"
    select = ("--control", control, "--profile", "restrictive")
    target.write(seed)
    need(target.read() == seed, f"{who}: the starting state is in place")
    before = snapshot()

    code, result = privr.outcome(control)
    need(result["outcome"] == "drift" and code == 1, f"{who}: check reports drift, got {code} {result}")
    code, plan, error = privr("plan", *select)
    need(code == 0 and [c["id"] for c in plan["changes"]] == [control],
         f"{who}: plan lists exactly this change, got {code} {plan} {error}")
    code, _, _ = privr("apply", *select)
    need(code == 2, f"{who}: apply without consent is refused, got {code}")
    changed = difference(before, snapshot())
    need(not changed, f"{who}: check, plan and a refused apply change nothing, got {changed}")

    code, report, error = privr("apply", *select, "--yes", "--force", "--accept-risk", control)
    need(code == 0 and report["applied_changes"] == 1, f"{who}: apply succeeds, got {code} {report} {error}")
    need(target.read() == desired, f"{who}: the system holds {desired}, got {target.read()}")
    applied = snapshot()
    changed = difference(before, applied)
    need(changed == {target.key}, f"{who}: only the planned value changed, got {changed}")

    code, result = privr.outcome(control)
    need(code == 0 and result["outcome"] == "pass" and result["confident"],
         f"{who}: check passes, got {code} {result}")
    code, report, error = privr("apply", *select, "--yes", "--force", "--accept-risk", control)
    need(code == 0 and report["applied_changes"] == 0, f"{who}: a second apply is a no-op, got {code} {report} {error}")
    need(not difference(applied, snapshot()), f"{who}: a second apply writes nothing")

    for name, other in tampers:
        target.write(other)
        held = snapshot()
        code, report, error = privr("undo", "--yes")
        need(code == 5 and "onflict" in error, f"{who}: undo refuses after {name}, got {code} {report} {error}")
        need(target.read() == other and not difference(held, snapshot()),
             f"{who}: the refused undo leaves {name} alone")
        target.write(desired)

    code, report, error = privr("undo", "--yes")
    need(code == 0 and report["restored_changes"] == 1, f"{who}: undo succeeds, got {code} {report} {error}")
    need(target.read() == seed, f"{who}: undo restores exactly {seed}, got {target.read()}")
    changed = difference(before, snapshot())
    need(not changed, f"{who}: undo restores everything nearby, got {changed}")
    print(f"ok: {who}: applied, verified, repeat was a no-op, "
          f"{len(tampers)} conflicting edits kept, undone exactly", flush=True)
