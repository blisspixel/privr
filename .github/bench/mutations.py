"""Each deliberate mistake must make the named test fail."""

import pathlib, subprocess

path = pathlib.Path("src/platform/windows/residue.rs")
good = path.read_bytes().decode().replace("\r\n", "\n")
SUBS = "    totals.add(purge_subfolders(\n        walk,\n        &folder,\n"
DROPS = "    drop(guard);\n    drop(folder);\n"
CASES = {
    "panic swallowed": ("a_panic_on_any_thread", [("Err(panic) => std::panic::resume_unwind(panic),", "Err(_) => {}")]),
    "others not stopped": ("a_panic_on_any_thread", [("self.0.store(true, Ordering::SeqCst);", "self.0.store(false, Ordering::SeqCst);")]),
    "guard released early": ("a_parent_stays_held", [(SUBS, "    drop(guard.take());\n" + SUBS)]),
    "pin released early": ("a_parent_stays_held", [
        (SUBS, "    let released = HeldFolder { path: folder.path.clone(), real: folder.real.clone(), pin: fs::File::open(\"NUL\").unwrap() };\n    drop(folder);\n" + SUBS.replace("&folder", "&released")),
        (DROPS, "    drop(guard);\n"),
    ]),
    "no filter recheck": ("the_filter_is_asked_again", [("if !meta.is_file() || filter.is_some_and(|f| !f(rel_dir, name, &meta)) {", "if !meta.is_file() {")]),
}
missed = []
for name, (test, changes) in CASES.items():
    text = good
    for old, new in changes:
        assert text.count(old) == 1, (name, text.count(old))
        text = text.replace(old, new)
    path.write_text(text)
    build = subprocess.run(["cargo", "test", "--locked", "--lib", "--no-run"], capture_output=True, text=True)
    if build.returncode:
        raise SystemExit(f"{name} does not build\n{build.stderr[-3000:]}")
    done = subprocess.run(["cargo", "test", "--locked", "--lib", test], capture_output=True, text=True, timeout=300)
    caught = done.returncode != 0 and "1 failed" in done.stdout
    print(f"{name}: {'caught' if caught else 'MISSED'} by {test}", flush=True)
    if not caught:
        missed.append(name)
path.write_text(good)
raise SystemExit(f"missed: {missed}" if missed else 0)
