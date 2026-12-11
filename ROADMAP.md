# privr roadmap

## North star

`privr` should become a trustworthy local-first privacy posture CLI:

- one command to see which optional sharing settings are active;
- one semantic policy model across supported operating systems;
- exact explanations instead of an opaque privacy score;
- verified remediation with conflict-aware rollback;
- stable output for people, scripts, and agent harnesses;
- no product telemetry and no network requirement for normal operation.

The canonical workflow is `check -> plan -> apply -> rollback`.

Milestones are ordered by dependency, not by date. Nothing here carries a
schedule.

The decisions that constrain every milestone are recorded in
[docs/DECISIONS.md](docs/DECISIONS.md).

## Current state

Status and issue links reviewed 2026-12-02. This section is the single statement of
what exists; other documents link here rather than repeating counts. Source
maintenance tags follow `main`. They are not the 0.1.0 Windows release, they
publish no signed binaries, and the crate is not published.

Terms: **implemented** means the code exists; **tested** means automated tests
cover it; **validated** means it was run and checked on a real machine;
**experimental** means it runs but does not yet meet the requirements of its
milestone and its results should not be trusted.

| Area | State |
|---|---|
| Windows `check`, `explain`, `list` | Implemented and tested with recorded evidence. 31 controls across 5 posture dimensions. Validated on Windows 11 Pro 25H2/26H2. Includes guided PowerShell command history persistence control (windows.shell.history-persistence). Review staleness mathematically bounds evaluation to verified OS versions. Check reports are schema 2 and keep reduced observations plus compiled source refs. Text leads with what could not be checked. `explain` is a fresh read and says so. `explain storage` details flash mechanics, FTL wear leveling, and sanitization standards. |
| Windows `plan`, `apply`, `rollback` | Implemented and tested. 27 controls carry live, verified apply and rollback routines with pre/postimage validation. Native in-place elevation (-e, --elevate) invokes UAC/sudo with typed CLI argument serialization. Interactive approval defaults to no with whole-batch [y], section-by-section review [s], detailed diff [d], or cancelling [q]. Section-by-section approval (-i, --interactive-sections) treats an intentional stop as verified success (stopped X sections applied, Y deferred). Section-granular rollback (-s, --section) restores only specified sections with postimage collision safety. Noninteractive mode requires `--yes` after a plan review, and noninteractive apply of Tier 2/3 friction controls requires explicit risk acceptance (--accept-risk <id> or --force). No-argument apply stays within Tier 0 and Tier 1. |
| Posture vectors and personas | Implemented and tested. 5 posture dimensions, 4 friction tiers, 5 workload personas across `check`, `recommend`, `simulate`, `plan`, and `apply`. |
| Post-update revalidation & comparison | Implemented and tested. `privr check --compare <SAVED_REPORT.json>` evaluates live machine state against a saved historical report, detecting regression drift, newly applicable controls, and OS platform update deltas (Issue 48). |
| Linux `check` | Experimental. Discovery and 17 controls (GNOME, Ubuntu, Debian, Fedora, KDE, FreeDesktop, systemd, NetworkManager, Avahi, systemd-resolved) with elevation metadata. Typed recorded Context tests exercise the file probes, the shared drop-in merge, the resolved property parser, and thumbnail presence. Ubuntu Insights, Ubuntu Report, and Fedora ABRT do not treat a missing file as opted out. A missing FreeDesktop thumbnail directory, an empty thumbnail directory, and the legacy KDE UserFeedback file do not pass. Debian popularity-contest checks `/usr/sbin/popularity-contest` and merges the package default, `/etc/popularity-contest.conf`, and `/etc/popularity-contest.d/*.conf`; a single file without those layers stays unknown. An fstrim wants symlink does not pass when the unit file systemd would load is empty. A stopped avahi-daemon does not establish that publishing is off: `is-active` is the process state, and the default publish settings still announce the host. Desktop-environment controls remain unchecked against a full session. |
| macOS `check` | Experimental. Discovery and 6 controls with elevation metadata. Compiled and tested in CI; never checked against a real Mac. |
| Agent server (`mcp`) | Implemented and tested. Synchronous stdio server with read-only tools and gated mutation. Conforms to Model Context Protocol and Agent Plugins v1.0.0. Exposes post-update comparison (`privr_check --compare`), workload personas, friction ceilings, residue inspection/cleanup (`privr_clean`), and transaction history (`privr_history`). |
| `doctor` | Implemented and tested. Reports non-identifying OS facts, authoritative Linux effective privilege, compiled adapters with live capability unverified, storage integrity, reparse-point verification, dynamic catalogue staleness, and schema versions. Rolling-distribution IDs remain visible without inventing a numeric version or Windows edition. |
| Profile ladder | Implemented and verified. Baseline <= Strict <= Restrictive ladder partitions controls monotonically. |
| Custom policy files | Implemented and tested. Schema 1 TOML and JSON engine supporting base profile inheritance (`extends = "builtin:baseline@0.1"`), per-control mode and desired-state overrides, and ISO-dated exceptions (`[[exceptions]]`). Active exceptions are distinguished from absent risk in posture reports and safely excluded from automated remediation until expiry. |
| PowerShell session-only history | Implemented and tested. `windows.shell.history-persistence` guides interactive PSReadLine verification and profile configuration. Explanations walk through line-editing retention mechanics and security audit log boundaries. |
| Privacy-cache inspection and clearing | Implemented but experimental on Windows, Linux, and macOS. Linux playtesting identified root-resolution and disclosure defects, now addressed in source (issues 49 and 50); cleanup now records per-target totals and progress with cooperative cancellation (issue 57). Linux CLI/MCP signal tests cover partial cleanup and hard kills; native Windows/macOS cancellation and broader target validation remain required. `privr clean` (alias `privr purge`) inspects and removes catalogued temporary files, crash dumps, browser caches, AI agent scratch files, package manager caches, and recent activity residue across native locations ($XDG_CACHE_HOME, ~/Library/Caches, %LOCALAPPDATA%). Includes preview dashboard, category filtering, polite retention mode, and hardware SSD TRIM / Deallocate (`--trim`). On Windows, thorough cleanup covers at least everything Disk Cleanup covers (decision 13a): machine-scope `windows.system.*` targets for system Temp, the Windows Update download cache, system dumps, and system error reports, plus a `cleanmgr /sagerun` sweep with every handler except Downloads and File History, run in one elevated session. See [candidate priorities, sources, and safety gates](docs/CACHE_PRIVACY_PLAN.md). |
| Fixture files | Implemented and tested for 10 Windows controls (advertising ID, Copilot shell integration, Recall snapshots, diagnostic data, LLMNR, WPAD auto-discovery, thumbnail cache, tailored experiences, web search, delivery optimization), covering 96 synthetic observation states across compliant, drift, denied, malformed, and OS build-gated inputs. The compiled probes and evaluator run against exact typed bytes through recorded Context. |
| Staleness, signed releases | Review staleness implemented with mathematical ceiling precision (`actual.exceeds_ceiling(ceiling)`) and dynamic doctor staleness reporting. Signed binaries remain open. A source tag records a green `main` commit only. |
| Build identity | `privr version` reports build metadata offline. Source archives without Git metadata report unknown commit and dirty state. `privr update` updates a source install from its own checkout: fetch, fast-forward `main` after confirmation, and `cargo install`; it refuses on another branch, uncommitted changes, or divergence. Shell completions and signed release verification remain tracked in [#104](https://github.com/blisspixel/privr/issues/104). |

### Known issues

- [x] MCP check and plan omitted journal warnings, and cleanup preview
  accepted unsafe journal storage (issue 100). Audit results now include
  the redacted warning and cleanup preview requires validated storage.
- [x] Doctor called unsafe journal storage unwritable (issue 101). Its text
  now shows the storage condition, and owner mismatch names the ownership
  difference without inferring a namespace problem.

These are defects in code already on `main`, not future work. Each must be
fixed, or the affected path disabled, before the milestone it belongs to can
exit.

Mutation (blocks 0.2.0):

- [x] The confirmed history-purge CLI test used the developer's journal root
  (issue 51). The child now overrides both platform storage variables with an
  absolute temporary root. It proves one seeded record is removed while a
  second disposable root's sentinel remains byte-for-byte unchanged.
- [x] Invalid XDG roots could redirect cleanup and journals into the working
  directory (issue 49). Empty and relative overrides now use only an absolute
  home fallback. Missing valid roots refuse selected cleanup and journal access
  before mutation. Disposable CLI fixtures cover cache, config, data, and
  journal locations, including unchanged working-directory canaries.
- [x] Default history selection contradicted the documented contract (issue 50).
  Decision 13 now admits supported ordinary history in thorough cleanup with one
  confirmation. Previews disclose target IDs, permanent deletion, tradeoffs, and
  open-writer limitations. Linux fixtures prove default history removal. A
  cross-platform CLI fixture covers ConsoleHost deletion and preview, and the
  macOS path now follows the documented XDG location. Native cross-platform
  results and customized-path coverage remain incomplete.
- [x] Cleanup journals lacked target totals and interruption state (issue 57).
  CLI and MCP share an executor that journals before each target, saves aggregate
  results, and stops on cancellation or failed progress writes. Linux disposable
  fixtures exercise SIGINT, SIGTERM, and hard kills. Unfinished and legacy records
  never imply completion; native Windows/macOS signal validation remains open.
- [x] Rollback with only cleanup history claimed no history and exited `1`
  (issue 56). It now reports irreversible records and refuses with exit `5`.
- [x] Cleanup help listed Windows-only locations on Linux and omitted application
  caches (issue 60). Categories now derive from the compiled platform targets,
  including aliases. Text uses thorough; JSON retains the stable aggressive mode.
- [x] Linux playtest defects and interface contract issues tracked in [issue 65](https://github.com/blisspixel/privr/issues/65)
  are resolved:
  - Honest reporting: `plan` on unevaluated Linux scope never claims policy match (issue 52).
  - Selector validation: unknown control and residue selectors fail with exit code 2 and write no journal (issues 53, 62).
  - Contract alignment: MCP tool schemas advertise valid profiles (issue 54); inline policies are caught before elevation (issue 70); plugin manifest version matches package version (issue 61); global `--no-input` flag suppresses prompts (issue 55).
  - Cleanup diagnostics: permission-denied files are distinguished from in-use retentions in reports (issue 59). Both are skipped and counted; they no longer stop or fail the run, so one locked temporary file cannot block every later target.
  - State roots: Linux transaction journals reside under `$XDG_STATE_HOME/privr/transactions`, with fallback support for legacy paths (issue 63).
  - Timestamps and display: RFC 3339 UTC format for JSON reports and human-readable UTC display for history, with documented ordering (issue 58).
  - Simulate output: text view uses dimension display names with an explicit `c/d/c` legend (issue 64).

- [x] `apply` writes before journaling, and a failed journal write only warns
  and continues. (Fixed: CLI and MCP persist each preimage and intended postimage before
  mutation and record verification separately. An interruption preserves the prepared
  record for conflict-aware rollback. Journal files are synced before rename and
  Unix directory entries after rename. Sudden power loss is filesystem-dependent).
- [x] `rollback` receives only the recorded prior value, so it cannot refuse
  when current state no longer equals the recorded postimage. (Fixed: rollback
  takes recorded postimage and refuses with conflict error if state changed
  externally).
- [x] The journal directory comes from environment variables and is not
  permission-restricted. (Fixed: owner-only 0700/0600 permissions enforced on Unix,
  per-user AppData ACLs on Windows, subsecond millisecond transaction IDs, and symlink protection).
- [x] `apply` has no plan review; `--yes` was required even in interactive terminals. (Fixed: interactive terminal execution previews planned changes, highlights elevation requirements, and requests confirmation before applying; native elevation runs child process in-place).
- [x] `rollback` of an unknown transaction prints the old concept-build notice
  and exits `3`, where the contract calls for a clear usage error. (Fixed:
  rollback validates transaction IDs, emits honest stderr guidance, and exits 2).
- [x] A registry test writes to the live `HKEY_CURRENT_USER` hive of whoever
  runs the suite. (Fixed: live registry write test gated behind PRIVR_LIVE_WRITE_TEST=1
  for disposable VMs; unit suite verifies via in-memory recorded context).
- [x] Application tests run confirmed live apply and latest-history rollback,
  while journal tests write into the user's transaction history. (Fixed:
  confirmed apply tests preview only, a test helper rejects live apply, journal
  tests and application dispatch use isolated directories, and the missing-ID
  CLI rollback test redirects only its child process's journal location.)
- [x] Journal loading accepts unsupported schema versions and mismatched
  filename/record identifiers. (Fixed: reject both before rollback uses the
  record, preserve its bytes, and distinguish unreadable or unsupported records
  from missing history.)

Reporting (blocks 0.1.0):

- [x] Linux journal-root failures name the failing component, condition, and
  remedy in local diagnostics. Independent audit commands continue with a
  redacted JSON warning, and `--strict-journal` restores refusal. Journal
  consumers retain their storage checks. [Issue #85](https://github.com/blisspixel/privr/issues/85)
  and [#87](https://github.com/blisspixel/privr/issues/87).
- [x] Plan text identifies unresolved controls directly. CLI and MCP JSON
  expose evaluated and unresolved counts, completeness, and unresolved IDs.
  [Issue #74](https://github.com/blisspixel/privr/issues/74) and
  [#75](https://github.com/blisspixel/privr/issues/75).

- [x] Linux first-run output hides unknown counts, reuses a Windows developer
  rationale, classifies lost core debugging as transparent, and presents an
  empty recommendation list as a clean machine (issue 20, 2026-10-12).
  Headlines retain all outcome counts and qualify evaluated percentages;
  zero-evaluation posture is unavailable. Recommendations state their
  catalogue-wide scope, coredump is Tier 3, and overview examples come from the
  current build. Bounded Linux discovery uses effective UID and authoritative
  os-release precedence; installation instructions identify the executable and
  Cargo's PATH destination. These changes do not validate a real desktop or
  promote experimental platform controls.

- [x] A nonempty check with only not-applicable and not-selected controls can
  claim compliance. (Fixed: completeness requires an evaluated result and no
  concealed state. CLI aliases and MCP evaluate selectors before aggregation;
  passing-row visibility does not change the summary. Compiled Linux probes
  run against typed recorded evidence, with missing observations unknown.)

- [x] A disabled advertising policy is treated as forcing sharing. (Fixed:
  preserve user choice, report absent user values as defaults, and replay both
  unreadable and omitted user evidence.)

- [x] `plan` prints "machine matches policy" when drift exists that has no
  automatic remediation. (Fixed: `plan` distinguishes unautomated drift from
  full policy compliance and reports honestly).
- [ ] Per-control fixture requirements in
  [CONTROL_STANDARD.md](docs/CONTROL_STANDARD.md) remain unmet. Advertising ID
  and diagnostic data now have synthetic observation files and CI replay;
  native captures, full state coverage, and mutation fixtures remain required.
- [x] Windows catalogue tests require the runner's actual settings to be
  readable and conclusive, and some conditional assertions can pass without
  exercising edition gating. (Fixed: catalogue tests use recorded Context
  observations, with both gated and honored edition cases checked explicitly.)
- [x] Advertising ID and diagnostic data classify every inconclusive policy
  read as denied, hiding malformed, unsupported, and missing evidence.
  (Fixed: preserve the typed uncertainty and block lower-priority fallback;
  synthetic fixture replay asserts the reason and unknown outcome.)
- [x] The `security` section (LLMNR, WPAD, NCSI active probing) stays.
  Decision 25 makes network exposure its own posture dimension: plaintext
  name queries, proxy discovery, and active connectivity probes. These are
  optional disclosures. They are not a generic hardening checklist, and they
  are not removed.

Linux and macOS probes (block 0.3.0 and 0.4.0), each a false-pass risk:

- [x] Systemd storage probes inspect only the first main-file assignment and
  miss drop-ins (issue 18, 2026-10-12). Bounded recorded evidence now resolves
  current-standard-path configured intent with priority, basename shadowing,
  masks and lexical ordering. Both file-only controls remain Unknown, including
  desired and adverse settings; loaded version, generation and higher-precedence
  inputs are unverified. See [the evidence contract](docs/SYSTEMD_EVIDENCE.md).
- [ ] macOS analytics now returns Unknown with an unknown management source
  without reading diagnostic history. This removes the false-pass path where
  `AutoSubmit` and an unrelated `false` appeared anywhere in a property list.
  Authoritative supported preference and forced-value APIs, versioned fixtures,
  and native macOS evidence naming the OS/build and effective API are still
  required before any determined result. The control remains audit-only.
- [x] Ubuntu Report and Ubuntu Insights report `disabled` when a file is
  absent. (Fixed: neither file is the documented consent or opt-out state.
  Presence and absence stay unknown, including a denied or malformed read's
  own reason. A missing file is not a pass.)
- [x] Fedora ABRT reads `abrt-action-save-package-data.conf` for the
  auto-reporting setting. (Fixed: the probe reads `AutoreportingEnabled` in
  `/etc/abrt/abrt.conf`, as documented by the ABRT configuration manual.
  Only an explicit `yes` is enabled. `no`, a missing key, a comment, and a
  missing file stay unknown, because the desktop session setting is separate
  and the package-data file does not govern upload.)
- [x] FreeDesktop thumbnail caching treats a missing cache directory as
  disabled. (Fixed: the thumbnail standard says that directory is where
  generated previews are stored. Absence, and a directory with no preview
  files, stay unknown. Preview bytes remain drift.)
- [x] KDE user feedback treats `~/.config/KDE/UserFeedback.conf` and a missing
  `FeedbackLevel` as telemetry off. (Fixed: that file is neither
  `PlasmaUserFeedback` nor the administrator force-off file. A level of 0,
  any other level, and a missing file stay unknown. A denied read keeps its
  own reason. The documented default is off, and a user can still enable
  telemetry in applications, so absence is not a pass.)
- [x] Debian popularity-contest treats a missing
  `/etc/popularity-contest.conf`, a missing participation key, or
  `PARTICIPATE=no` in one file alone as opted out. (Fixed: popularity-contest
  1.79 exits when `/usr/sbin/popularity-contest` is absent, and otherwise
  unsets participation, sources `/usr/share/popularity-contest/default.conf`,
  `/etc/popularity-contest.conf`, and `/etc/popularity-contest.d/*.conf`, and
  submits unless the merged value is `no` or empty. A single file without
  those layers stays unknown; a denied, malformed, or unsupported read keeps
  its own reason.)
- [x] `systemd.fstrim.timer` treats any `timers.target.wants` symlink as the
  timer running. (Fixed: systemd treats an empty unit file, including a
  link to `/dev/null`, as masked, and a masked unit cannot start. The probe
  reads the unit search path before the wants symlinks. An empty winning
  file is drift. A non-empty unit with a wants symlink can still pass. An
  unread unit path stays unknown.)
- [x] `avahi.mdns.publishing` treats a stopped, failed, or stopping
  `avahi-daemon` as publishing off. (Fixed: `systemctl is-active` prints
  whether the unit is running. `inactive` means stopped and `failed` means
  the unit failed. `disable-publishing` defaults to no and
  `publish-addresses` defaults to yes, so those process states stay
  unknown. Merged settings that turn announcements off can still pass. An
  active daemon with the defaults stays drift.)
- [ ] Linux controls run without the ordered environment detection, dconf lock,
  and live-session checks that 0.4.0 requires first.

## Delivery waves

The waves below sequence the open issues and existing milestone gates. Accept
each change through a focused pull request on green `main`. Publish a source
maintenance tag from the exact passing commit after a locked build and CLI
smoke test. Native validation evidence controls promotion to supported status.

### Wave 1: Maintenance baseline and read-only reliability

- Pinned in the v0.1.15 maintenance update: Rust 1.100.1 locally and Ubuntu 26.04 in CI,
  preserving protected check names. Continue testing on current stable across all three platforms and
  keep dependency policy and the 80 percent line-coverage gate. Ubuntu 26.04
  was already in the v0.1.14 CI run.
  [Rust release notes](https://doc.rust-lang.org/releases.html#version-11001-2026-11-27),
  [GitHub runner migration](https://blog.github.com/changelog/2026-09-17-ubuntu-26-generally-available-and-latest-migration/),
  [#83](https://github.com/blisspixel/privr/issues/83).
- Journal-root validation reports typed failures and actionable local
  diagnostics. Read-only audits continue with a warning, and journal
  consumers and strict audits fail closed. JSON and MCP diagnostics omit
  machine-specific paths.
  [XDG Base Directory Specification](https://specifications.freedesktop.org/basedir/latest/),
  [#85](https://github.com/blisspixel/privr/issues/85),
  [#87](https://github.com/blisspixel/privr/issues/87).
- CLI and MCP plan reports now include completeness from the selected evidence.
  Recorded Linux evidence validates unresolved-only and mixed scopes. Text names
  unresolved control IDs, and zero planned changes can coexist with drift
  accepted by an active exception.
  [#74](https://github.com/blisspixel/privr/issues/74),
  [#75](https://github.com/blisspixel/privr/issues/75).

### Wave 2: Cleanup and MCP contract corrections

- Derive category help, refusals, and MCP schemas from the compiled targets.
  Give preview its own affected counts and keep actual removals distinct using
  an explicit schema compatibility plan. Make text count grammar, examined
  targets, and cleanup mode consistent. Test zero, singular, partial, and
  interrupted outcomes with disposable roots.
  [#79](https://github.com/blisspixel/privr/issues/79),
  [#80](https://github.com/blisspixel/privr/issues/80),
  [#81](https://github.com/blisspixel/privr/issues/81).
- Test discovery and document the actual tool surface with and without
  `--allow-apply`. Annotate each exported tool conservatively wherever its
  arguments can enable mutation. Use tool results for actionable validation
  and permission refusals and JSON-RPC errors for malformed requests and
  unknown tools. Treat 2026-07-28 stdio as a lifecycle change: implement
  `server/discover` and per-request metadata with wire tests for modern and
  legacy clients, keeping the current legacy initialization path.
  [MCP tools specification](https://modelcontextprotocol.io/specification/2026-07-28/server/tools),
  [MCP protocol migration](https://ts.sdk.modelcontextprotocol.io/v2/migration/support-2026-07-28),
  [#76](https://github.com/blisspixel/privr/issues/76),
  [#77](https://github.com/blisspixel/privr/issues/77),
  [#78](https://github.com/blisspixel/privr/issues/78).
- Debian 13 playtest retests are complete for the tracker findings. The
  v0.1.22 retest covered #74 to #81, #85, and #87 with an unprivileged
  process, isolated home, and networking disabled. The v0.1.23 release tree
  was then verified under those conditions in a container for #100 and #101.
  Native Windows and macOS cancellation, elevated rollback, and populated
  desktop scenarios still require their own evidence.
  [#82](https://github.com/blisspixel/privr/issues/82),
  [#86](https://github.com/blisspixel/privr/issues/86).

### Wave 3: Supported Windows read-only release

Next checkpoint: capture redacted Windows Pro evidence for diagnostic-data
edition coercion. Record the release family, build, edition, policy source,
configured value, and effective state. Replay it alongside synthetic
unreadable and conflicting-source cases before extending the matrix to
Home and managed editions.

- Complete the 0.1.0 gates. Inventory each control against the control standard
  and replay redacted native evidence for applicable, managed, denied,
  malformed, stale, and unsupported inputs. Cover Home, Pro, and an applicable
  managed edition, with Windows versions and architectures declared per
  control. Microsoft lists 26H1 as build 28000 and 26H2 as 26300, so prove
  applicability per release family before widening a numeric review ceiling.
  Cross-check the diagnostic-data example against Settings and current policy
  documentation. Publish the validated read-only support matrix and verify
  normal workflows offline.
  [Windows release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information),
  [Windows diagnostic data](https://learn.microsoft.com/en-us/windows/privacy/configure-windows-diagnostic-data-in-your-organization).

### Wave 4: Verified Windows changes and scoped cleanup consent

- Exit 0.2.0 only after the reviewed operation, privilege, and journal gates
  below. Prove exact restoration for absent and present values, external-change
  refusal, fresh-state verification, restart behavior, and interruption recovery
  in disposable VMs. Validate the requesting-user boundary when elevation uses
  different credentials. Ship signed and timestamped artifacts with provenance,
  checksums, and an SBOM before distributing elevation support.
- With modern MCP transport and the Decision 8 amendment in place, add elicitation
  only for ordinary residue cleanup. Bind approval to the exact reviewed
  preview, reject changed, forged, or replayed confirmation state, and test
  refusal and cancellation in actual supporting hosts. Preserve the operator
  gate and existing consent boundaries for apply, rollback, history purge,
  and TRIM. Confirm the legacy compatibility path during the decision review.
  Preview totals alone cannot identify the reviewed files. Carry a private
  candidate snapshot from inspection to execution and test replacement by
  a different file with the same size, plus new files arriving after review.
  Keep native paths out of the continuation payload and use short-lived,
  single-use state scoped to the running stdio process.
  Treat returned continuation state as untrusted. Use it only to look up
  server-held approval state and consume the entry before execution.
  Keep approval state ephemeral and reject unknown or expired references.
  [MCP elicitation specification](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation),
  [MCP continuation requests](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr),
  [#88](https://github.com/blisspixel/privr/issues/88).
- Validate session-only history in fresh PSReadLine hosts and verify persisted
  data before claiming bounded retention. Keep prediction controls separate.
  [PSReadLine options](https://learn.microsoft.com/en-us/powershell/module/psreadline/set-psreadlineoption).

### Wave 5: Native platform releases, then stable contracts

- For 0.3.0, test supported macOS releases on real hosts. Use documented
  preferences APIs and distinguish forced preferences from effective behavior.
  Keep unobservable settings in guided review. Exercise signing and notarization
  on the release path.
  [Core Foundation preferences](https://developer.apple.com/documentation/corefoundation/preferences-utilities),
  [Apple notarization](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution).
- For 0.4.0, validate GNOME, KDE, Fedora, Debian, and Ubuntu in named native
  environments. Require live session, schema, management, and service evidence
  as applicable. Include Ubuntu 26.04 fresh and upgraded installs and the
  system-wide Insights consent path in 26.10. Upgrades can still invoke Ubuntu
  Report, so verify both consent paths wherever they coexist.
  [Ubuntu 26.04 changes](https://documentation.ubuntu.com/release-notes/26.04/changes-since-previous-interim/),
  [Ubuntu 26.10 notes](https://documentation.ubuntu.com/release-notes/26.10/).
- For 0.5.0, promote remediation by control and admit cleanup targets only
  after local-only scope, retention, preservation, cancellation, and performance
  tests pass. Apply the media sanitization guidance when reviewing deletion
  and TRIM claims. Package each supported platform after its validation gates.
  [NIST SP 800-88 Rev. 2](https://csrc.nist.gov/pubs/sp/800/88/r2/final).
- For 1.0.0, lock compatibility contracts and support lifecycles, exercise
  artifact verification and release recovery, and establish named platform
  ownership, a control budget, and human-reviewed citation and staleness
  maintenance.

### Implementation checkpoints for the open playtest issues

1. **Journal diagnostics (#85, implemented).** Keep the existing ancestor acceptance rules.
   Return the failing component and typed reason for owner mismatch, unsafe
   mode, non-directory or symlink, inaccessible metadata, and a missing child
   of a sticky ancestor. Reuse one formatter for remediation guidance. Show
   escaped paths in local stderr and use redacted identifiers in JSON and MCP.
   Preserve permission failures for an existing legacy journal as well as the
   current root. Linux may surface an unmapped owner's overflow UID. Compare
   ownership in the process's namespace and report the mismatch without
   claiming to know its host UID.
   [XDG state directory](https://specifications.freedesktop.org/basedir/latest/),
   [Linux user namespaces](https://man7.org/linux/man-pages/man7/user_namespaces.7.html).
2. **Read-only dispatch (#87, implemented).** Make journal requirements explicit by command.
   Check, plan, recommend, and simulate can report a storage warning and keep
   their normal exit status. Doctor should include unsupported storage in its
   health report. History and mutation still require validated storage. Guard
   every interactive transition from check to apply, including default entry
   and the section approval path. Test strict mode, default entry, JSON
   comparison, both roots, and disposable canaries proving that refusal creates
   neither a journal nor a change.
3. **Cleanup contracts (#79 to #81, implemented).** CLI help, validation, and
   MCP discovery share the compiled platform category list. Schema 1 previews
   expose affected counts with compatibility aliases. Execution summaries
   count changed and attempted targets, and history text uses the display mode.
   Retest with disposable roots for zero, singular, and interrupted cleanup.
4. **MCP contracts (#76 to #78).** The documented discovery surface reflects
   both launch modes. Stdio negotiates the 2025-11-25 handshake revision
   alongside 2024-11-05. Discovery annotations reflect whether
   every exposed action is read-only in that launch mode. Tool parameter
   and permission refusals return `isError` results. Malformed tool-call
   envelopes and unknown tools retain JSON-RPC errors. Stdio supports
   2026-07-28 discovery and validates modern version and capabilities on
   each request while preserving legacy handshake state.
   Verify #88 in a host that renders and returns the consent form under the
   Decision 8 amendment.
   [Handshake lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle),
   [Tool annotations](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/),
   [Modern protocol versioning](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning).
5. **Tracker closure (#82 and #86, verified).** The Debian playtest retest
   and journal parity follow-up are recorded in Wave 2. The earlier #50,
   #51, #59, and #62 scenarios were outside that retest. Keep destructive
   and elevated cases in disposable environments and record their separate
   validation status.

## Current milestone: researched concept

Status: in progress

Completed foundations:

- [x] Rust CLI skeleton with `check`, `plan`, `apply`, and `rollback`.
- [x] Honest incomplete-report behavior for the concept build.
- [x] Product, CLI, policy, result, safety, threat, and architecture contracts.
- [x] Windows-first and cross-platform control research.
- [x] Control contribution and maturity standard.
- [x] Cross-platform tests, lint, dependency policy, MSRV, and coverage gates.
- [x] Repository-wide professional writing and attribution rules.
- [x] Consolidated design decision record.
- [x] Pin CI actions to reviewed full commit identifiers.
- [x] Raise the minimum supported Rust version to what the platform crates
  require, and adopt the split Windows API crates.
- [x] Fix process exit to flush and unwind, and handle a closed pipe cleanly.
- [x] Define the shared observation, evidence, and host-fact types against the
  hardest case on all three platforms before implementing any adapter.
- [x] Implement tri-state applicability with a closed predicate set.
- [x] Implement the evaluation engine as a pure function.
- [x] Implement Windows discovery without collecting stable identifiers.
- [x] Implement typed read-only registry probing that keeps absent, denied, and
  malformed apart.
- [x] Implement seven read-only Windows controls end to end.
- [x] Grow the Windows catalogue to 23 read-only controls. Complete fixtures are
  still owed; see Known issues.
- [x] Implement `check`, `explain`, and `list`.
- [x] Implement terminal presentation: colour, progress, wrapping, and explicit
  coverage alongside completeness.
- [x] Prove the edition-gating case on a real machine.
- [x] Type the ways a configured value is not the value in effect.

Required before the first useful release:

- [ ] Implement the catalogue as data rather than Rust constants: three-token
  binding, closed-set predicates, and the compiled adapter registry.
- [ ] Capture redacted fixtures per control and replay them in CI, so
  correctness stops depending on the machine the tests run on.
- [x] Implement the profile ladder, so `baseline`, `strict`, and `restrictive`
  select different control sets rather than all controls being enforced.
- [x] Implement review staleness against a real reviewed-version range (precision ceiling comparisons and dynamic catalogue facts).
- [x] Implement `doctor` against real discovery.
- [ ] Reach fifteen documented controls. The catalogue exceeds that count;
  what remains is the documentation and fixtures each needs under the control
  standard. See [Current state](#current-state) for counts.
- [ ] Reserve the crate name, or decide on a different one.

## Naming

The name is provisional. `privr.co.uk` hosts a marketing page for an unrelated
business access-management product, and `privr.io` is registered but serves
nothing. The categories barely overlap and no registered mark has been found,
so this is not treated as blocking.

Two options, and the decision is deferred until closer to a stable release:
reserve the crate name and keep it, or rename before 1.0 while the cost is a
find and replace. Reserving costs nothing and prevents the name being taken
meanwhile. Searching the trademark registers is a prerequisite either way.

Exit criterion: every control produces truthful text and JSON results across
compliant, drift, managed, denied, malformed, and unsupported fixtures, without
requiring a particular host to run the tests on.

## 0.1.0: Windows read-only release

The target user is a person on a machine they own, running whichever edition
came with it. A standard user can:

1. run `privr check` without elevation or network access, and get a useful
   answer on Home and Pro, not only on Enterprise;
2. receive accurate results for at least 15 documented Windows controls;
3. inspect sources, supported builds, management source, risk, reversibility,
   and remediation mode for every result;
4. use stable text and versioned JSON output with verbosity tiers;
5. distinguish drift, review, unknown, not applicable, not selected, and not
   checked;
6. select exact control IDs, documented prefixes, or sections;
7. point an agent harness at `privr` and have it inspect the machine safely.

Engineering work:

- [ ] Discover Windows version, build, edition, architecture, and registry view.
- [ ] Detect local policy, Group Policy, and MDM without collecting tenant,
  enrollment, account, or policy object identifiers.
- [ ] Implement typed, read-only registry and policy adapters.
- [ ] Resolve effective state per control rather than assuming one universal
  policy precedence rule.
- [ ] Report a policy value that cannot take effect on this edition as not
  applicable, never as compliant.
- [ ] Add the first low-breakage diagnostic, personalization, activity, search,
  clipboard, and delivery controls, binding the ordinary setting value as the
  primary source and treating the policy form as a secondary source consulted
  for precedence, so a control is not inert on Home and Pro.
- [ ] Prefer user-scope controls, so an unelevated check is already worth
  running on a personal machine.
- [ ] Research PowerShell session-only history with runtime evidence and
  guided review where effective state cannot be observed. See
  [the proposal](#powershell-session-only-history-planned).
- [ ] Add `explain`, `list` as a capability manifest, and stable fixtures.
- [ ] Group results into sections as a reporting structure, with aggregates that
  exclude what could not be evaluated.
- [x] Implement the `baseline`, `strict`, and `restrictive` profile ladder, with
  security tradeoffs held outside it.
- [ ] Implement review staleness so a control past its reviewed platform range
  degrades to unknown and audit-only.
- [ ] Implement the read-only agent server over stdio, with mutating tools
  absent from discovery.
- [ ] Enforce network isolation by dependency allowlist, lint, import-table
  assertion, and runtime proof.
- [ ] Fail closed on unknown builds, denied reads, malformed values, and partial
  reports.

Exit criterion: `privr check` is useful and safe even if mutation never ships,
and an agent can drive it without being able to change anything.

## 0.2.0: Windows plan, apply, and rollback

Apply and rollback are implemented, but release requirements remain unmet;
see [Current state](#current-state) for coverage and resolved defects.

Product requirements:

- [ ] Define the minimum custom-policy schema before mutation ships. This stays
  minimal: a person tuning their own machine selects a profile and adjusts a few
  controls rather than authoring policy files.
- [ ] Produce a deterministic, read-only plan from fresh observations.
- [ ] Show risks, privilege, dependencies, mitigations, and pending restart
  effects.
- [x] Group the plan into sections and request approval section by section.
- [x] Treat an intentional stop after approving some sections as success.
- [ ] Split consent into `--yes`, `--force`, and per-control `--accept-risk`.
- [ ] Store mutation transactions by ID in fixed, permission-restricted roots.
- [ ] Restore exact preimages only when current state still equals the recorded
  postimage, at whole-transaction and section granularity.
- [x] Add `history purge` so an operator can destroy their own record. (`privr history --purge`).
- [ ] Enable mutating agent tools only behind an explicit flag, with a
  confirmation token that cannot be obtained through a tool call.
- [ ] After the transaction prerequisites are met, offer reviewed PowerShell
  history configuration, initially guided. Automatic profile edits require
  exact rollback and independent effective-state verification first.

Privilege and transaction requirements:

- [ ] Split user-scope and machine-scope subplans.
- [ ] Add a short-lived Windows elevated helper, not a service.
- [ ] Split the workspace so the helper depends only on the operation and IPC
  crates, and no data-format parser runs elevated.
- [ ] Keep privileged adapter behavior compiled into the signed binary.
- [ ] Use a bounded, local-only named-pipe protocol with explicit access control.
- [ ] Rebuild the machine plan inside the helper from fresh state.
- [ ] Compare immediately before every write and verify immediately afterward.
- [ ] Journal `prepared`, `applied`, `failed`, and rollback states durably, with
  unwinding panics so an interrupted apply can flush.
- [ ] Reject caller-selected journal paths, reparse points, generic registry
  writes, arbitrary commands, and unknown operation IDs.
- [ ] Stop on the first conflict or failed verification and report honestly
  whether anything changed.

Release trust requirements:

- [ ] Sign and timestamp Windows binaries before any public release that asks
  for elevation.
- [ ] Publish checksums, an SBOM, provenance, and artifact attestations.
- [ ] Ship one-line installers and package manager entries. The installer places
  an unprivileged binary and never elevates.
- [ ] Use protected release credentials and two-person approval for privileged
  component changes.

Exit criterion: disposable machine tests prove apply, idempotence, reboot,
conflict-aware rollback, section-granular rollback, crash recovery, and
over-the-shoulder elevation safety.

### PowerShell session-only history (planned)

Recommend session-only history at baseline: keep command recall in the current
shell while stopping persistent PSReadLine history. Local command retention is
a privacy concern even without vendor transmission. Disclose the loss of
cross-session recall in the reviewed plan and let users retain persistence
deliberately. Treat the change as workflow-altering friction, never as zero
workflow disruption. Existing history is not erased by this setting.

- [x] Research `windows.shell.history-persistence` with semantic states
  `session-only` and `persistent`, under the control standard. Establish the
  supported Windows PowerShell, PowerShell, PSReadLine, and host versions with
  primary sources and fixtures before catalogue inclusion.
- [x] Observe `Get-PSReadLineOption` in the relevant interactive session. A
  separate child shell cannot attest to its parent; profile text, an absent
  history file, or an unloaded module must never prove a pass. Guided manual
  review reports the honest uncertainty with exact configuration instructions.
- [x] Guide `HistorySaveStyle = SaveNothing` and verify it before interactive
  input in a fresh shell. Distinguish current-session behavior from startup
  configuration, profile load order, `-NoProfile`, blocked profiles, host-specific
  profiles, Windows PowerShell versus PowerShell, and already-open shells.
- [ ] Keep `PredictionSource = None` an independent optional choice, gated by
  PSReadLine support. Tab completion and PATH command discovery remain usable.
- [ ] Research a bounded-retention alternative for users who want recent
  cross-session recall. Verify the bound on persisted data, not just the recall
  buffer; `MaximumHistoryCount` alone must not be presented as on-disk cleanup.
- [x] Resolve the ordinary-history scope decision: decision 13 includes supported
  saved recall in default `clean`, separately from configuration `apply`.
- [ ] Validate open-writer behavior and additional PSReadLine hosts and custom
  paths. The existing target covers the default ConsoleHost history file only.
  It cannot establish removal of in-memory history or prevent recreation.
- [ ] Never execute arbitrary profile code to audit it, change execution policy,
  weaken transcription or security logging, or read command history contents
  into evidence. Record only allowlisted settings and non-identifying version
  and host facts.
- [ ] Require exact preimages, conflict-aware rollback, and fresh-session
  verification before automatic configuration. Fixtures must guard against
  startup overrides, unsupported options, denied reads, and ineffective edits.
  Rollback restores configuration only; it cannot recover unsaved commands.

Primary sources, behavior details, and manual configuration are in
[Privacy residue: shell command histories](docs/PRIVACY_RESIDUE.md#shell-command-histories).

## 0.3.0: macOS read-only release

Experimental discovery and controls exist. They do not yet meet the
requirements below; see [Current state](#current-state).

- [ ] Support the current and two prior supported macOS releases.
- [ ] Read through the preferences API, never by shelling to `defaults` and
  never by parsing preference files directly.
- [ ] Use the forced-value API as the management source signal.
- [ ] Detect architecture, enrollment, supervision, and profile management
  without exposing identifiers.
- [ ] Check analytics, personalized advertising, Siri and Dictation sharing,
  location, and relevant protected permissions.
- [ ] Report unmanaged settings that lack a stable public read interface as
  review, and say plainly that unmanaged macOS is largely a guided-review
  product.
- [ ] Never infer compliance from the presence of a management payload, and
  never write the permissions database.
- [ ] Sign and notarize public binaries before mutating support is introduced.

Exit criterion: no control claims a pass from a preference that no longer
governs the visible setting, and no control claims a pass because an enforcing
profile exists.

## 0.4.0: named Linux environments

Experimental discovery and controls exist. They do not yet meet the
requirements below; see [Current state](#current-state).

Initial targets:

- Ubuntu LTS and current Ubuntu with GNOME;
- Fedora Workstation with GNOME;
- Debian with optional popularity-contest;
- KDE Plasma where user feedback is present.

Requirements:

- [ ] Implement the ordered environment detection sequence, where each stage can
  only downgrade confidence, never raise it.
- [ ] Detect distribution, release, write model, init system, desktop, session
  type, schema presence, dconf lock state, and a live user session before
  evaluating a control.
- [ ] Check GNOME usage and history settings, Ubuntu Insights, Fedora ABRT,
  Debian popularity-contest, and KDE user feedback.
- [ ] Distinguish local diagnostics from remote submission everywhere.
- [ ] Apply settings in the intended user's live session, never a root session
  created only for elevation.
- [ ] Verify every write out of band, because a write can report success while
  changing nothing.
- [ ] Ship audit-first, promoting controls to remediation individually on
  evidence rather than by platform.
- [ ] Report unsupported environments truthfully.

Exit criterion: a generic or unsupported Linux environment never receives a
false pass, and no control reports success from an uncommitted write.

## 0.5.0: cross-platform remediation and residue

- [ ] Promote only controls with verified audit maturity and exact rollback.
- [ ] Add macOS managed-profile remediation where Apple documents it.
- [ ] Add named Linux adapters with version-specific fixtures.
- [ ] Add custom policy inheritance, explicit exceptions, and expiry dates.
- [x] Add `clean` / `purge` for local privacy residue with separate browser cache,
  AI agent residue, developer cache, and recent activity categories, local-only scope checks,
  metadata-only evidence, and independent post-state verification.
- [x] Default cleanup includes supported caches, temporary residue, recent activity,
  and ConsoleHost history with one confirmation and disclosed tradeoffs.
  `--polite` offers reduced scope.
- [ ] Add validated local-only cookie, browsing-history, and session-residue
  adapters to thorough cleanup. Disclose sign-outs and isolate unsynced user
  content; current browser adapters clear caches only.
- [ ] Research supported disposable temporary-file categories alongside privacy
  caches. Preserve vendor age and in-use rules, autosave, recovery data, and
  active work; report verified removal without claiming media sanitization.
- [ ] Require per-target admission evidence, preservation tests in disposable
  VMs, truthful cancellation and timeout handling, and measured preview,
  execution, and verification timings. Treat routine cleanup within one minute
  on a documented reference desktop as a provisional goal, not a shipped claim.
- [ ] Add local transaction history and machine-change comparison.
- [ ] Add an interactive terminal interface in the same signed binary, adding no
  capability the non-interactive commands lack.
- [ ] Package through WinGet, a Homebrew tap, and selected Linux formats after
  their platform support is stable.
- [ ] Publish an agent skill and plugin specification.

## 1.0.0: stable contracts

- [ ] Stable control ID, policy, report, and transaction schemas.
- [ ] Documented support matrix with release and deprecation policy.
- [ ] Signed non-executable catalogue update format with rollback protection,
  where downloaded content can narrow compiled capability but never widen it.
- [ ] Scheduled maintenance runs that re-verify citations and detect platform
  change, proposing pull requests that a human reviews. Nothing merges
  automatically.
- [ ] A published control budget, so catalogue growth is bounded by what can be
  re-verified.
- [ ] Reproducible builds where practical, release provenance, and SBOMs.
- [ ] Platform ownership and two-review gates for new elevated operation types.
- [ ] Compatibility testing tied to supported operating-system lifecycles.

## Deferred and explicit non-goals

- Mobile operating systems.
- Remote administration or a hosted control plane.
- A resident privileged service.
- Browser-extension management.
- VPN, DNS, firewall, or hosts-file blocklists.
- Debloating, application removal, or generic hardening.
- Broad disk optimization or deletion of arbitrary old or large user files.
  Documented disposable temporary-file categories are separate purge research;
  temporary location alone is not evidence that a file is safe to remove.
- Erasing security/audit logs or cloud data, and generic anti-forensic scrubbing.
  Ordinary command recall and recent activity are admitted cleanup targets under
  decision 13. Future-retention configuration remains separate from erasure.
- Disabling updates, encryption, or core malware protection in any profile in
  the default ladder.
- Direct permissions-database writes, undocumented platform state, or raw dconf
  edits.
- Saved executable plans.
- A self-updater.
- A single privacy score.
- A webview, browser engine, or JavaScript runtime in any shipped component.
- A promise to ship three native desktop applications.
- Any paid tier, hosted service, bundled offer, or product telemetry.
- A claim that a compliant operating-system configuration proves every
  application is private, or that a configured machine is unobserved.

## Open research questions

1. Which Windows controls remain reliable on Home when policy UI and effective
   enforcement differ?
2. Which unmanaged macOS controls can be observed through stable public APIs?
3. Which Ubuntu release transitions require simultaneous legacy and Insights
   consent checks?
4. What is the minimum useful KDE and non-systemd support matrix?
5. Where is the boundary between a bounded named predicate and an expression
   language, for controls that need a value rather than a boolean?
6. Which future high-risk policy packs are useful enough to justify their review
   and support burden?
7. Can documented shell-history mechanisms support bounded local retention and
   deliberate cleanup without weakening security logging or collecting command
   contents? Decision 13 admits ordinary history cleanup; bounded retention and additional
   host/path validation remain open.
