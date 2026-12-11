use std::{env, path::Path, process::Command};

fn output(command: &mut Command) -> Option<String> {
    let output = command.output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

fn git(args: &[&str]) -> Option<String> {
    output(Command::new("git").args(args))
}

fn build_value(key: &str, value: &str) {
    println!("cargo:rustc-env={key}={}", value.trim());
}

fn main() {
    let rustc = env::var_os("RUSTC").and_then(|rustc| output(Command::new(rustc).arg("--version")));
    build_value("PRIVR_BUILD_RUSTC", rustc.as_deref().unwrap_or("unknown"));
    for (key, variable) in [
        ("PRIVR_BUILD_TARGET", "TARGET"),
        ("PRIVR_BUILD_PROFILE", "PROFILE"),
    ] {
        build_value(
            key,
            &env::var(variable).unwrap_or_else(|_| "unknown".into()),
        );
    }

    // The release workflow sets PRIVR_RELEASE_BUILD=1. A release binary
    // updates from published releases and carries no source checkout path.
    let release = env::var("PRIVR_RELEASE_BUILD").is_ok_and(|value| value == "1");
    build_value(
        "PRIVR_BUILD_CHANNEL",
        if release { "release" } else { "source" },
    );

    // Source checkout used only by `privr update`. Reports show it redacted.
    let source_dir = if release {
        String::new()
    } else {
        env::var("CARGO_MANIFEST_DIR").unwrap_or_default()
    };
    build_value("PRIVR_BUILD_SOURCE_DIR", &source_dir);

    // An unpacked release may live inside an unrelated checkout.
    if !Path::new(".git").exists() {
        build_value("PRIVR_BUILD_COMMIT", "unknown");
        build_value("PRIVR_BUILD_DIRTY", "unknown");
        return;
    }

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=PRIVR_RELEASE_BUILD");
    if let Some(paths) = git(&["ls-files", "-z"]) {
        for path in paths
            .split_terminator('\0')
            .filter(|path| !path.contains(['\n', '\r']))
        {
            println!("cargo:rerun-if-changed={path}");
        }
    }
    let head_ref = git(&["symbolic-ref", "-q", "HEAD"]);
    for path in ["HEAD", "index", "packed-refs"]
        .into_iter()
        .chain(head_ref.as_deref().map(str::trim))
    {
        if let Some(path) = git(&["rev-parse", "--git-path", path])
            && Path::new(path.trim()).exists()
        {
            println!("cargo:rerun-if-changed={}", path.trim());
        }
    }
    let commit = git(&["rev-parse", "--verify", "HEAD"]);
    let status = git(&[
        "--no-optional-locks",
        "status",
        "--porcelain",
        "--untracked-files=no",
    ]);
    build_value("PRIVR_BUILD_COMMIT", commit.as_deref().unwrap_or("unknown"));
    let dirty = match status.as_deref() {
        Some("") => "false",
        Some(_) => "true",
        None => "unknown",
    };
    build_value("PRIVR_BUILD_DIRTY", dirty);
}
