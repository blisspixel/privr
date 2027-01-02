# Supply-chain security

## Security objective

Users may grant `privr` administrator privileges. The build, catalogue, update,
and release processes must therefore prevent policy data or dependency changes
from becoming an unexpected privileged execution path.

## Built-in catalogue

Normal releases contain an offline control catalogue. Each definition binds an
adapter identifier, a target key, and a semantic state, all three resolving to
compiled variants at load. Catalogue data cannot add:

- shell or script execution;
- executable or dynamic-library paths;
- arbitrary Registry, service, task, preference, or file targets;
- a new privileged operation;
- unbounded IPC or journal content.

The governing invariant: **catalogue metadata may only narrow compiled
capability, never widen it.**

### The catalogue is embedded, not installed alongside

The catalogue is compiled into the signed binary rather than shipped as a
separate file next to it.

The reason is specific. A catalogue file beside an executable that requests
elevation is writable by anyone who can write the install directory. The adapter
ceiling would still hold, so no new privileged behavior could be introduced. But
an attacker could rewrite risk classes, rationale, and warning text to steer what
the operator approves, which defeats informed consent without ever breaking the
security model.

Embedding makes catalogue integrity identical to binary signature integrity, and
makes the catalogue digest a build-time constant.

New privileged adapter types require source review, native tests, and a signed
binary release.

### The elevated helper parses no data formats

The workspace split guarantees this structurally: the elevated helper depends
only on the typed operations crate and the bounded IPC crate. No JSON, TOML, or
other text parser is linked into the privileged component, so the class of
parser vulnerability that would otherwise sit behind an elevation prompt does not
exist there.

## Future catalogue updates

There is no automatic catalogue update. A future explicit update command should
use [The Update Framework specification](https://theupdateframework.github.io/specification/)
semantics:

- an offline, threshold-signed root of trust;
- signed target, snapshot, and timestamp metadata;
- expiration and monotonic version checks;
- consistent target naming and digest verification;
- rollback and freeze-attack resistance;
- a locally visible source, version, digest, and install result.

Canonical serialization and a digest help identify the reviewed input, but a
plan digest is correlation evidence, not authorization. The privileged helper
still rebuilds operations from trusted compiled adapters and fresh state.

## Rust dependencies

- Commit `Cargo.lock` and use `--locked` in CI and release builds.
- Keep the dependency tree small, especially for privileged components.
- Run advisory, license, source, and duplicate-version policy checks.
- Prefer crates with clear ownership, active maintenance, and narrow features.
- Consider vendored dependencies and `--frozen` for controlled release builds.
- Deny `unsafe` code by default. Any narrow platform FFI exception needs an
  explicit safety contract and focused review.
- Deny networking, TLS, and asynchronous runtime crates outright. See
  `deny.toml`. This is the first of four layers enforcing the offline guarantee;
  a denylist alone is insufficient because the standard library opens sockets
  with no crate at all. The remaining layers are in [TESTING.md](TESTING.md).
- Leave dependency-policy target filtering unset. Pinning it would evaluate only
  the named platforms, letting a platform-specific network dependency pass unseen
  in a single-platform job.
- Build with unwinding panics. Aborting skips destructors, which would prevent an
  interrupted apply from flushing its transaction journal.

Cargo documents locked and vendored builds in its
[Cargo source replacement guidance](https://doc.rust-lang.org/cargo/reference/source-replacement.html).

## Continuous integration

- Pin third-party actions to reviewed full commit identifiers.
- Grant only `contents: read` to ordinary validation jobs.
- Separate pull-request validation from protected release jobs.
- Never expose release or signing credentials to untrusted contributions.
- Require code-owner review for policy parsing, elevated adapters, IPC,
  journaling, rollback, and release workflows.
- Record toolchain and dependency versions used to produce artifacts.

GitHub's [secure use reference](https://docs.github.com/en/actions/reference/security/secure-use)
describes full-length commit pinning and least-privilege workflow permissions.

## Release artifacts

Before the first public release that requests elevation:

- build Windows x64 and ARM64 artifacts in a protected workflow;
- Authenticode-sign and timestamp Windows binaries;
- publish SHA-256 checksums;
- generate an SPDX or CycloneDX software bill of materials;
- publish provenance and GitHub artifact attestations;
- require two-person approval for release and privileged-component changes;
- verify the packaged binary in a clean VM before publication.

GitHub documents signed provenance through
[artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations).
Microsoft documents signing with
[SignTool](https://learn.microsoft.com/windows/win32/seccrypto/signtool).

Code signing and notarization are optional
([decision 26](DECISIONS.md#26-no-release-waits-for-a-certificate-or-hardware-we-do-not-have)).
If macOS releases are ever notarized, a bare command-line binary cannot have a
ticket stapled to it, so that would need an installer package.
Linux release archives and packages must carry checksums and provenance.

An Extended Validation certificate does not exempt a Windows binary from
reputation checks. Microsoft's current guidance is that reputation accrues
regardless of certificate class, so the release plan should not assume signing
alone removes the first-run warning.

### Current release pipeline

`.github/workflows/release.yml` runs on a pushed `v*` tag (or manually for an
existing tag). It checks that the tag matches the `Cargo.toml` version, then
builds with the toolchain pinned in `rust-toolchain.toml`, `--locked`, no build
cache, and `PRIVR_RELEASE_BUILD=1`, which `build.rs` records so the binary
reports `Build: release` and `privr update` uses release mode. Targets:
Windows x64 and ARM64 (static C runtime), macOS x64 and ARM64, and Linux x64
and ARM64 (static musl). All six targets are smoke-tested before attestation
and publication: the four native builds run their smoke step in the build job,
and the two cross-compiled archives (Windows ARM64 and macOS x64) are unpacked
and smoke-tested on `windows-11-arm` and `macos-26-intel` in `smoke-cross`. The
`desktop` job packages the Windows preview with the same x64 CLI and runs its
self-test. A separate job with
only `id-token` and `attestations` write writes `SHA256SUMS` and a GitHub
artifact attestation for every archive; a final job with only `contents`
write verifies the checksums again and uploads to the release. Actions are
pinned to full commit identifiers and checkouts do not persist credentials.

The publish job never replaces a published asset: there is no `--clobber`.
A manual run for an existing tag uploads only when the release holds none of
the files it built, and fails naming any that already exist. Builds are not
bit-for-bit reproducible, so a rebuilt archive would not match a published
`SHA256SUMS` or attestation. If an upload stops partway, the owner deletes the
partial assets by hand and reruns.

The publish job runs in the `release` GitHub environment. The owner should
configure required reviewers on that environment (repository Settings,
Environments, `release`, Required reviewers) and restrict it to `v*` tags, so
no upload happens without a second approval. The workflow cannot enforce this
itself: an environment without protection rules is created on first use and
does not wait.

Done from the list above: x64 and ARM64 builds in a dedicated workflow,
SHA-256 checksums, and provenance attestations. Possible additions, none of
which hold a release: Authenticode signing, macOS Developer ID signing and
notarization, an SBOM, required
reviewers on the `release` environment (the job already targets it; the
repository setting is the owner's), and clean-VM verification before
publication. A release is integrity-checked and attested but
not code-signed, and [INSTALL.md](INSTALL.md) says so.

**No binary is published for a platform whose adapters are unimplemented.** A
download that reports nothing useful is worse than no download, and it converts
an honest status statement into a broken promise at the moment someone runs it.

### Post-quantum release verification profile (#187)

Transfer security, GitHub build provenance, and independent owner-root release
signatures answer three separate questions and are tracked separately:

- **Transport posture:** Release fetches in `privr update`
  pass `--disable --proto =https --proto-redir =https --tlsv1.3` to the
  operating system's `curl` on Windows and Linux, which prevents a downgrade to
  TLS 1.2. On macOS the minimum is TLS 1.2, because the `curl 8.7.1` shipped with
  macOS 26 fails on `--tlsv1.3`; it still negotiates TLS 1.3 with GitHub. HTTPS with `--tlsv1.3` does **not** prove negotiated hybrid
  post-quantum key exchange (`X25519MLKEM768` or `SecP384r1MLKEM1024`) on its
  own.
- **Legacy mode (`LegacyChecksumOnly`):** Today's `privr update` validates the
  downloaded archive against `SHA256SUMS` and checks the extracted binary's
  reported version before replacing the executable. Receipts explicitly record
  `independent_root_authenticated: false` so a SHA-256 match is never confused
  with an independently anchored publisher signature.
- **Algorithm-agile offline verifier (`src/update/manifest.rs`):** Implements
  the versioned `privr.release-manifest.v1` and `privr.trust-roots.v1` schemas
  with pure-Rust offline cryptographic verification via `NativeCryptoVerifier`
  (`fips204 = "=0.5.2"` with `ml-dsa-87` and `ed25519-compact = "=2.8.0"`,
  `default-features = false`, zero networking, zero sockets, zero FFI, and
  `#![forbid(unsafe_code)]`; `sha2::Sha256`, `Sha384`, and `Sha512` were already
  in `Cargo.toml`). Supports `DualAnchorHybrid` (requiring both RFC 8032
  `ed25519` 64-byte and FIPS 204 `ml-dsa-87` 4,627-byte signatures with fixed
  context `privr.release-manifest.v1` plus `SHA-256`, `SHA-384`, and `SHA-512`)
  and `PostQuantumStrict` (`ml-dsa-87` plus `SHA-384` and `SHA-512`), enforcing
  exact repository, version, tag, `source_commit`, target, archive size,
  expiration, key revocation, monotonic version/epoch anti-rollback floors, and
  **RFC 10073 section 9.3 key separation** (rejecting duplicate raw public key
  bytes across key IDs, shared 32-byte Ed25519 / ML-DSA-87 `rho` prefixes,
  duplicate raw signature bytes, revoked public key reuse, all-zero leading key
  material, and non-disjoint classical/PQ verified key sets) while keeping
  GitHub build provenance distinct. An explicit `UnavailableCryptoBackend` stub
  remains available for fail-closed negative testing.
- **Explicit non-claims:** No production ML-DSA signing keys have been issued,
  no FIPS 140 or FIPS 204 module validation is claimed
  (`fips_validation_claimed: false`), no networking or TLS crate was added
  (`deny.toml` remains unchanged and `cargo deny check` stays green), and
  offline privacy operations remain completely untouched.

## Installation

Installation is a single command per platform, matching the norm for developer
command-line tools. Two properties keep that compatible with the trust model:

- **The installer is unprivileged.** It places a binary and puts its directory on
  the user's own `PATH`, which can be declined, and does nothing else. It
  never requests elevation and never changes a system setting. `privr` requests
  elevation only at apply time, after a plan has been displayed and approved.
- **The script is reviewable.** It is short, served from this repository so the
  published URL and the file in the tree are visibly the same artifact, and
  linked directly from the README.

Package manager entries are listed alongside the one-line installer rather than
buried, because a signed package flow is preferable for operators who want one.

The installers (`install.sh`, `install.ps1`) download the release archive and
`SHA256SUMS` over HTTPS, refuse on a mismatch, and, when an authenticated `gh`
is present, refuse unless `gh attestation verify` succeeds. They install into a
per-user directory and never elevate. [INSTALL.md](INSTALL.md) documents
install, update, verification, and removal; building from source remains
documented there.

### Package managers

`packaging/generate.sh VERSION` writes the Homebrew formula (`Formula/`), the
Scoop manifest (`bucket/`) and the WinGet manifests (`packaging/winget/`) from
the release's `SHA256SUMS`. CI regenerates them and fails on any difference, and
`.github/workflows/packages.yml` installs, runs and removes `privr` with each
package manager on hosted machines.

After publishing, the release workflow pushes the new manifests to a branch
named `packages/vVERSION`, and its summary prints the two commands that open
the pull request and queue the merge. The owner runs them. The default token
may not open pull requests in this repository, and one it opened would not
start the required checks; a token that could do either would be a standing
credential able to write to `main`. Until the merge, package managers offer
the previous release.

To offer `privr` in the public WinGet repository, copy `packaging/winget/` to
`manifests/b/blisspixel/privr/VERSION/` in a fork of `microsoft/winget-pkgs`
and open a pull request there, once per release. The first one needs the
Microsoft contributor license agreement. Once it is public there, change the
WinGet command that `privr update` prints (`PackageManager::update_command`) and
the ones in [INSTALL.md](INSTALL.md) to `winget upgrade --id blisspixel.privr`.

## Update ownership

There is no elevated self-updater. `privr update` runs as the invoking user and
only when invoked. In release mode it reads the latest release from the GitHub
API, refuses downgrades, downloads from URLs built from compiled constants and
the validated tag, and replaces the running executable only after the archive
matches its single `SHA256SUMS` entry and the extracted binary reports the
expected version. HTTP and extraction use the operating system's `curl` and
`tar` with fixed arguments, so no networking, TLS, or archive crate is linked;
the dependency denylist and the offline guarantee for every other command are
unchanged. The one added crate is `sha2` for the digest. The archive is hashed
in a scratch directory private to the user, through a handle that on Windows
denies every other writer until extraction ends, and hashed again immediately
before `tar` reads it, so the verified bytes are the extracted bytes.

What this protects against, honestly stated: corruption and tampering in
transit or at the download host. It does not protect against an attacker who
can publish release assets, since that attacker can replace the archive and
`SHA256SUMS` together. The attestation closes that gap only when someone
verifies it; `privr update` does not link a Sigstore verifier, and the
installers verify it only when `gh` is available. Code signing remains the
planned answer. Catalogue and binary updates remain separate trust events.

**Tracked debt: release signature on `SHA256SUMS`.** `privr update` should
verify a detached signature over `SHA256SUMS` against a public key embedded in
the binary before trusting any checksum, so that an attacker who can publish
release assets but does not hold the offline signing key cannot ship an
update. This needs key generation, offline custody, rotation, and revocation
decided first, and is not implemented yet. Until then the limit stated above
stands. It is listed under Next in [ROADMAP.md](../ROADMAP.md).

Published versions are never silently replaced. A compromised signing key or
release workflow requires a documented revocation and recovery procedure before
the first stable release.

## Verification checklist

- [ ] Locked build succeeds from a clean checkout.
- [ ] Dependency and license policy passes.
- [ ] CI action revisions are reviewed and pinned.
- [ ] Release permissions are minimal and protected.
- [ ] Checksums, SBOM, provenance, and attestations match every artifact.
- [ ] Windows signatures and timestamps verify on a clean machine.
- [ ] Catalogue signatures, expiry, version, and digest checks fail closed.
- [ ] Downloaded metadata cannot select an unknown privileged adapter.
- [ ] Core commands remain offline when no explicit update is requested, proven
      by dependency policy, lint, import-table assertion, and runtime isolation.
- [ ] No data-format parser is linked into the elevated helper.
- [ ] The installer requests no elevation and changes no system setting.
- [ ] No artifact is published for a platform without implemented adapters.
- [ ] Release binaries unwind on panic.

## Scheduled maintenance tooling

Repository automation may re-verify citations, detect platform change, and open
pull requests. It is subject to a hard boundary: **nothing merges
automatically.** No scheduled run may commit to the catalogue, change a risk or
reversibility class, alter rationale or warning text, or promote a control's
maturity.

Catalogue content steers what an operator approves, so an automated edit path
would defeat informed consent without touching the adapter ceiling. This is the
same reasoning that keeps the catalogue embedded rather than installed alongside
the binary. See [MAINTENANCE.md](MAINTENANCE.md).

This tooling lives in the repository and is not part of any shipped artifact. The
released binary contains no model client and makes no network call.
