# Repository instructions

`privr` is a local-first privacy posture CLI in Rust. It reads which optional
data-sharing settings are actually in effect, explains the evidence, and will
apply and reverse changes in reviewed steps. The product is the gap between a
configured value and the value in effect, so a wrong `pass` is the worst
possible bug.

## Layout and seams

- `src/model/`: shared host, evidence, applicability, and outcome types, shaped
  for all three platforms. Extend these types rather than adding parallel ones.
- `src/engine/`: evaluation as a pure function. It never touches the operating
  system and contains no `cfg`.
- `src/catalog/<platform>.rs`: compiled control definitions. Each binds a
  compiled probe to metadata and cited sources. No path, key, command, or
  target may come from outside the binary.
- `src/platform/<platform>/`: discovery and typed probes. `cfg` belongs here.
  Probes read through a `Context`, so the same control code runs against a live
  host and against recorded evidence.
- `src/app.rs` dispatches commands; `src/report.rs`, `src/explain.rs`,
  `src/manifest.rs`, and `src/ui/` render. Keep one diagnostic vocabulary.
- The crate stays single until the first machine-scope write exists
  (`docs/ARCHITECTURE.md`). The codebase is synchronous: no async runtime.
- `unsafe_code` is forbidden crate-wide. Use the safe platform crates already
  in `Cargo.toml` before adding a dependency.
- Sources of truth: `README.md`, `docs/PRODUCT.md`, `docs/DECISIONS.md`
  (overrides older prose until updated), `ROADMAP.md` (Current state is the
  single place for control counts and maturity), `CONTRIBUTING.md`,
  `docs/CONTROL_STANDARD.md`. Implemented `src/` and `tests/` outrank prose.
- Agent scratch directory: `.agents/` (gitignored; never store secrets there).

<!-- agent-baseline v1. Shared across repositories. Edit the canonical copy, not this block. -->
## Working agreements

### Start tidy, stop tidy
Work here may come from several agent tools, and sessions can end partway through a task.
- **Check first.** Before new work, run `git fetch --prune`, then check `git worktree list`, local and remote branches, and open PRs. Finish, merge or park leftover work instead of starting a parallel attempt. Squash merges hide merged work from ancestry, so check PR state, not only `git branch --merged`.
- **Checkpoint and hand off.** Commit and push at meaningful checkpoints. Before stopping, leave a short handoff note in the PR or commit message saying what is done and what is next.
- **Keep the tree clean.** Fixtures, scratch scripts, logs and generated output go only in the designated test or temp locations or this repository's gitignored agent scratch directory. Remove scratch artifacts before finishing.
- **Leave no orphans.** Merge promptly, delete merged branches, and close finished PRs and issues. Remove a worktree or branch only once its work is merged or pushed, never with `--force`. Run `git worktree prune` for entries whose directories are gone.
- **Goal state.** One `main` with CI passing. Never leave `main` red or work stranded on a side branch.
- **Ask when unclear.** If it is unclear whether leftover work should be finished, kept or removed, stop and ask instead of guessing.

### Evidence over assertion
- Done means the repository's own checks pass on the exact revision and the evidence matches the claim: a test, a smoke run, a measurement. Say which commands ran and what they showed.
- The author of a change never certifies its own work. Tests you wrote or changed are judged by CI or an independent reviewer, not by your summary.
- Never weaken, skip or delete a check, test or lint rule to get green. Fix the root cause, or stop and report.

### Stay current
- Use the latest stable release of dependencies, toolchains, actions and base images. Pins and lockfiles exist for reproducibility and are bumped by automation; they are never a reason to stay on an old version.
- Never downgrade or pin back to make CI pass. A hold needs a reason, a linked upstream issue and an expiry date, and is tracked as debt.
- Fix security advisories by updating.

### Privacy, spend and CI
- Privacy first: no telemetry, analytics or phone-home code. Network calls only for the product's stated purpose.
- No paid service calls, cloud resources or new spend without the owner's explicit approval. Add a dependency only with a stated need.
- Private repositories run CI only on the self-hosted runners, with no hosted fallback. Public repositories never use self-hosted runners.
- Never cancel CI runs, and never set `cancel-in-progress: true`.

### Writing and attribution
- No AI or tool attribution anywhere: no `Co-authored-by` trailer naming a tool, model or bot, no "Generated with" lines, and no tool names as credit in commits, PRs, issues, release notes, comments or docs.
- No em dashes, en dashes or emoji in anything written to the repository or forge.
- Instruction files name no individuals. Say "the owner" or "the maintainer".
<!-- end agent-baseline v1 -->

## Verify

Work on a topic branch; `main` is protected and receives changes only through a
pull request (`CONTRIBUTING.md`). Toolchain: pinned in `rust-toolchain.toml`
(do not restate the version here). CI lints with the latest stable toolchain
across Windows, macOS, and Linux and remains the authority.

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo clippy --locked --target x86_64-unknown-linux-gnu --all-targets --all-features -- -D warnings
cargo clippy --locked --target aarch64-apple-darwin --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo check --workspace --all-targets --all-features --locked
cargo llvm-cov --locked --workspace --all-features --fail-under-lines 80
cargo deny check
```

- Add tests for new behavior, failure paths, rollback paths, and a false-pass
  guard for every state that must never be reported as compliant.
- Coverage (80 percent lines floor; decision 23 records the intended
  replacement) is a floor, not proof of correctness.
- Tests must not depend on or modify the host machine; use recorded evidence
  through the probe context (`docs/TESTING.md`).
- For behavior changes, smoke the real binary (`cargo run -- check`, `list`,
  `explain <id>`) and inspect output.

## Repository gates

- **Privacy and redaction:** Normal check, plan, apply, rollback, and reporting
  workflows must work offline. Redact local identifiers, usernames, account
  IDs, paths, command lines, recovery material, and secrets from reports and
  journals; never pass secrets in process arguments. Distinguish optional
  vendor sharing, required connected services, deliberate cloud sync, and
  local-only diagnostics. Never report unknown, unreadable, manual, or
  unsupported states as compliant. Never promise anonymity or zero telemetry
  when a platform does not provide that guarantee.
- **Safety and mutation:** Keep checks read-only unless explicitly applying or
  rolling back a reviewed control. Use typed, allowlisted platform operations
  (no arbitrary shell commands). Show a deterministic plan before mutation,
  journal prior values before writing (failed journal stops apply), verify
  effective state after writing, and roll back only when current state matches
  the recorded postimage. Never clear audit logs, delete cloud data, disable
  updates, remove disk encryption, unlink accounts, or override Group Policy,
  MDM, or configuration profiles. Require separate acknowledgement for
  security, destructive, or major functionality tradeoffs.
- **Control research:** Prefer primary vendor documentation. Every control
  needs a stable semantic ID, version/edition/desktop constraints, scope,
  source, risk, read/apply/verify/rollback methods, and fixtures. Keep brittle
  or private settings audit-only or excluded.
- **Documentation and schemas:** Preserve stable command, control ID, profile,
  report, and journal schemas. Keep `README.md` concise, update `ROADMAP.md`
  Current state and README status in the same change, use synthetic examples
  only, and avoid hype or unsupported claims.
