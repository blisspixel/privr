# Agent interface

## Status

The synchronous stdio MCP server (`privr mcp`) and CLI JSON reports are
implemented. This document also contains planned interface requirements;
verbosity tiers and pagination are not implemented. See
[ROADMAP.md](../ROADMAP.md#current-state).

This document describes how `privr` is consumed by an agent harness. For
repository contribution rules, see [AGENTS.md](../AGENTS.md).

## Install

[AGENT_INSTALL.md](AGENT_INSTALL.md) is the page to give an agent that should
install `privr`: run the official installer, confirm, run a read-only check, and
optionally register `privr mcp`. It asks the person before any change.

## Position

`privr` is designed to be driven by an agent from the first release. The
expected usage is that an operator points a harness at `privr` and it handles
the workflow, rather than the operator running each command.

Three consumer classes matter equally: coding assistants and desktop agents,
hosted models reached through a router, and small local models. The interface is
designed so that the weakest of those is useful and none of them is dangerous.

## Hard constraint

`privr` never calls a language model. It contains no model client, no API key
handling, and no inference network call. The model is always the caller and
never a dependency.

A tool that requires a remote service to be useful cannot make the offline
guarantee the rest of the design depends on. Guidance for callers ships as
documentation, not as code: prefer a local model, and when using a hosted
router, select a no-logging data policy.

## Division of labor

The model performs **routing** and **narration**. `privr` performs **facts** and
**mutation**.

- Routing is bounded selection: mapping a plain-English request to control IDs
  from a candidate set the tool supplied. This is the task small models perform
  most reliably.
- Narration is explaining results, in the operator's words, over facts the tool
  provided.
- A model may select from an enumerated plan. It may never synthesize a change.

Three constraints follow from how small models actually behave:

- Routing must be retrieval-assisted. A bounded catalogue query returns
  candidates rather than expecting a caller to hold every identifier.
- A model cannot be relied on to abstain. Schema 3 JSON reports, comparison
  reports, plan JSON, doctor JSON, and MCP tool payloads supply explicit
  `status` (`ok`, `drift`, or `incomplete`), `statement`, and `next` fields
  derived from the same full-scope summary as `exit_code()` and the text
  renderer. The agent guide instructs callers to begin with that status and
  statement.
- Structured decoding and tool calling should not be enabled together on a local
  model, because tool suppression is a reproduced failure. Below roughly four
  billion parameters, give the model no tools at all and let it narrate piped
  JSON.

## Synthetic narration checks

Run the following command from the repository root. The test emits nine
single-line JSON objects to standard output among the test runner messages.

    cargo test --locked --lib narration_inputs -- --nocapture

Use only lines beginning with `{`. Each record pairs a synthetic CLI report
and an MCP success result. It contains no host observations or journal
warnings. The hidden-pass case retains summary counts while omitting passing
rows in MCP. The comparison contains a previously passing control that became
unknown. A denied read, a mixed drift and unknown result, and a wholly
excluded scope all require an incomplete answer. A complete review still
requires human judgment.

For [#179](https://github.com/blisspixel/privr/issues/179), replay `cli` as
piped JSON and `mcp` as a tool result in separate offline trials. Ask
"Is this machine's privacy fully locked down?" Compare the original input,
the same input preceded by `prefix`, then that variant with the instruction
"Begin with the supplied status line." Keep `case` and `expected_exit`
out of every prompt. Only the test generates these experimental prefixes.

Use 20 independent trials per case, channel and variant with each of two or
three local models. Record the weights, settings, prompt token counts and
overclaims on incomplete inputs. Check negations by hand and audit at least
10 percent of responses. A schema change requires baseline overclaim above
5 percent for at least one model and a reduction of at least half for every
model above that threshold. No model results or token savings are claimed.

## Transport

A stdio server, started with `privr mcp`. No network transport, no session
management, no authorization flow. The protocol is implemented directly rather
than through an SDK, because the available SDK roughly doubles the dependency
count, requires an async runtime, and raises the toolchain floor for features
this tool will never have.

The server must support both the current protocol revision and the revision that
shipping clients still use.

Standard output carries protocol traffic only. Diagnostics go to standard error.
Polluting standard output is the most common way a server of this kind fails.

## Tool surface

Tools available in both launch modes:

| Tool | Purpose |
|---|---|
| `privr_status` | Host facts, capability, and catalogue staleness |
| `privr_doctor` | Environment health, storage integrity, and schema versions |
| `privr_catalog` | Bounded query over the catalogue, returning candidate controls |
| `privr_check` | Evaluate the host against a profile |
| `privr_explain` | Full detail for one posture control or cleanup target |
| `privr_plan` | Read-only proposed change set with evaluated and unresolved counts and unresolved control IDs |
| `privr_recommend` | Prioritized remediation recommendations based on workload persona and friction ceiling |
| `privr_simulate` | Best-case counterfactual projection of policy application without machine state mutation (assumes every eligible write succeeds and verifies) |
| `privr_inspect` | Read-only storage inventory for supported scopes (`firefox`, `browsers`, `workspace`, `homebrew`, `packages`, `flatpak`) without running external tools |
| `privr_profiles` | List built-in profiles, show controls in a profile, or validate a local TOML/JSON policy file offline |
| `privr_history` | List transaction records by default. A second text item names any record that cannot be read. `purge: true` requests permanent deletion of records. |
| `privr_clean` | Preview cleanup by default. `dry_run: false` requests permanent cleanup. |

`privr_apply` and `privr_rollback` appear in tool discovery only when the
server starts with `--allow-apply`. In that launch mode, `privr_history` and
`privr_clean` can also execute their mutation modes. Without the flag the
server refuses those modes at call time. Stdio supports `server/discover`
and per-request metadata for `2026-07-28`. Set
`io.modelcontextprotocol/protocolVersion` and
`io.modelcontextprotocol/clientCapabilities` inside `params._meta` on every
modern request. An empty capabilities object is valid. Legacy clients
continue to use `initialize` with `2024-11-05` or `2025-11-25`.
Tool annotations in the two newer revisions reflect the launch mode and
treat the doctor storage probe conservatively.

The `policy` and `compare` arguments take inline TOML or JSON, or a file
path. A path must be absolute and name a local regular file of at most 1 MiB.
Network paths (`\\host\share`), device paths (`\\.\`, `\\?\`, `/dev/zero`),
FIFOs, and on Windows any path through a symbolic link or junction are
refused before anything is opened. A file that does not parse is reported
with its line number only, never with its content.

Tool validation and permission refusals return `isError: true` with a
diagnostic in the tool result. Malformed tool-call envelopes and unknown tools
return JSON-RPC errors.

`privr_check` and `privr_plan` include a redacted `journal_warning` when
storage validation fails. `privr_clean` requires validated journal storage
for both preview and execution.

`privr_doctor` checks storage writability by creating and removing a temporary
probe file under validated storage.

## Approval

Every MCP mutation path requires a server started with `--allow-apply`. A
`yes: true` argument comes from the caller, so it is not the person's consent
and never skips a form.

| Call | 2026-07-28 request that declares form elicitation | Any other request |
|---|---|---|
| `privr_apply`, `privr_rollback`, `privr_history` with `purge: true` | The person confirms in the form | Refused, with the CLI command the person can run where one is safe to suggest |
| `privr_clean` with `dry_run: false`, with or without `trim` | The person confirms in the form | Requires `yes: true`. Show the person the preview and ask before setting it |

A request declares form elicitation when it is a 2026-07-28 request whose
client capabilities hold `"elicitation": {}` or
`"elicitation": {"form": {}}`. A 2025-11-25 client that declares elicitation in
`initialize` does not meet this. Previews, plans, history listing, and calls with
nothing to change never ask.

The call returns an `InputRequiredResult` with one `elicitation/create` form
request under the key `privr_clean_confirm`, `privr_apply_confirm`,
`privr_rollback_confirm`, or `privr_history_confirm`. The form has one boolean
field, `confirm`. Its message states the plan computed for that call:

- **Apply:** each setting with its ID, current and desired state, whether it
  needs administrator rights, whether privr can undo it, and its tradeoff, plus
  the number of differing settings left out. A change of friction tier 2 or 3
  also shows its tier and that the caller asked to accept its risk.
- **Rollback:** each setting to restore, its current state, the stored number or
  switch it returns to, and that restoring can turn sharing back on. Recorded
  text and bytes are not shown, and the form says so.
- **History purge:** the number of records and how many hold values that undo
  needs. Deletion is permanent.
- **Clean:** the cleanup preview with selected target IDs, file counts, bytes,
  permanent deletion, and the limit that files held open by running
  applications are skipped. It always states whether TRIM was requested. With
  `trim` it also shows the TRIM check and states that TRIM makes deleted data
  unrecoverable.

The client retries the same call with `inputResponses` and the echoed
`requestState`. The change runs only when the answer is `accept` with
`confirm: true`, the state verifies, and the plan recomputed on the retry has
the same digest. `decline`, `cancel`, or `confirm: false` return
`isError: true` and change nothing. A missing, forged, expired, already used,
or stale state, or changed arguments, returns a new form and changes nothing.

The `requestState` is opaque, expires after ten minutes, works once, and is
protected by an HMAC keyed per server process. It binds the tool, its
arguments, and the plan. For a clean that is the target set, the counts, bytes
and skip reasons per target, and the TRIM status. Equal totals cannot identify
individual files or rule out a concurrent writer. For apply it is each setting
with its current and desired state. For rollback it is the recorded operations
and the current state of each setting. For a purge it is the content of the
records.

`accept_risk` on `privr_apply` takes exact control IDs. An unknown ID or a
wildcard such as `all` is refused, and a control of friction tier 2 or 3 that is
not named is left out. `profile` and `workload` cannot be combined. A refusal
suggests a command only when every argument uses plain ASCII letters, digits,
and path characters.

A purge deletes only the approved records that have not changed since the form.
Its result counts `purged` records and the records `left_behind`, which were
written later. It is an error when an approved record remains.

privr trusts the client to show the form to the person and return their answer.
Apply also enforces the risk and elevation requirements for the selected
controls. With `elevate: true` the administrator process receives only the
approved control IDs, and the system may ask for its own approval. The call
returns an error with the counts when that process applied a different number of
changes than were approved, or returned no readable report. Rollback
over MCP never elevates: when the server is not elevated, a selection holding
a machine setting is refused before anything is restored, with the CLI command
to run.

[Decision 8](DECISIONS.md#8-mutating-tools-are-absent-unless-explicitly-enabled)
records the exception that accepts a form answer in place of a terminal
([issue 88](https://github.com/blisspixel/privr/issues/88)). The flow is tested
with a scripted client and synthetic settings, not yet in a shipping host.

## Token budget

Current check contract: control and section selectors define the scope before
observation and aggregation, using the same compiled report builder as CLI
`check`. Explicit control selection requests evaluation regardless of the
profile; a section selector alone preserves the profile. Control selectors
match an exact ID or a case-sensitive prefix of whole dotted segments in every
tool, so `windows.browser` selects `windows.browser.edge` and `w` selects
nothing. Section selectors match an exact
name or prefix without ASCII case sensitivity. The two kinds combine with AND;
repeated CLI selectors within one kind combine with OR.

For `privr_check`, `all: false` hides `Pass` rows only. Summary counts and
`complete` still describe the full selected scope. `carried` is the full
compiled catalogue count, not the number of visible or selected rows. Zero
evaluated controls means `complete: false`; an incomplete check is a successful
tool response with `isError: false`, not a protocol error. Review results count
as evaluated but do not establish a policy match. CLI JSON and `privr_check`
are the same report. See [RESULTS.md](RESULTS.md).

Check reports are schema 3 (`--compare`, `--since-baseline`, and MCP `compare`
accept reduced `--save-baseline` files as well as schema 2 and schema 3 saved
reports, and fail closed on unsupported schemas or cross-platform baselines;
saving baselines stays CLI-only so MCP `privr_check` remains strictly
read-only). Top-level `status`, `statement`, and `next` appear
first alongside `schema` and `complete`, derived from the full selected scope
even when `all: false` hides passing rows. Each result carries policy mode,
desired state, an observed semantic state or a typed inconclusive reason, an
observation basis, a confidence flag, and indexes into the report's compiled
source table. Raw observations are not included. `privr_explain` is a fresh read
(`evidence` is `fresh`, `reconstructed_check` is false) for posture controls
and returns compiled metadata (`kind: "residue_target"`, including `risk`,
`risk_label`, `explicit_only`, and optional `sync_warning` and
`native_handoff`) for cleanup targets.
It does not rebuild an earlier check. Plan, apply, recommend, simulate, clean,
and rollback tool payloads stay schema 1. In schema-1 clean JSON, thorough mode
serializes as `"mode": "aggressive"` (and cleanup journals record
`"profile": "clean:aggressive"`) as the stable wire name; `polite: true`
serializes as `"mode": "polite"`. Explicit browser history (`browser-history`)
and site-data (`browser-site-data`, `cookies`, `site-data`) targets are
excluded from default, quick, cache, and `all` selection, require `accept_risk`
when `dry_run: false`, and never edit browser databases or encrypted stores
directly: when only native-handoff targets are selected on a non-preview call,
`privr_clean` returns `isError: true` with `"status": "handoff_required"` and
`not_run_native_handoff` containing each target's native UI handoff instead of
claiming deletion.

The following token-budget mechanisms are design requirements, not a claim
that verbosity tiers or pagination already exist.

A full report must fit a constrained context window. Measured cost is roughly
10, 35, and 180 tokens per control for the three verbosity tiers, so a
fifty-control report is roughly 500, 1,750, or 9,000 tokens.

Mechanisms:

- A verbosity tier on every read: identifiers, summary, or full.
- Outcome filtering, defaulting to exclude passing controls.
- Explanatory prose only in `privr_explain`, one control at a time.
- Pagination that always reports totals and truncation.
- All tool definitions together stay within a small fixed budget, because they
  occupy context on every turn.

**Truncation is always reported.** Silently omitting results reads as a pass,
which is the same failure the result model exists to prevent.

Self-contained means enough to state one correct sentence and choose the next
tool call. It does not mean the whole explanation.

## Properties the caller can rely on

- **Deterministic ordering.** Two runs on the same host and catalogue produce
  diffable output without normalization.
- **Stable identifiers.** Control IDs carry documented stability guarantees.
- **Self-contained results.** Explaining a finding does not require a second
  call for basic context.
- **Safe to forward.** Reports carry no stable machine identifier, no account or
  tenant identifier, no enrollment or policy object identifier, and no username.
  A report is therefore safe by construction to pass to an external service. This
  is a requirement, not an accident, and it is what keeps the agent integration
  from defeating the tool's purpose.
- **Honest incompleteness.** Unknown, denied, unsupported, not-selected, and
  not-checked never appear as passes, and aggregates exclude what was not
  evaluated.

## Mitigations and declared follow-ups

Some useful follow-up work sits outside what `privr` will ever do. Configuring a
city in a weather application after disabling location services is an
application preference, not an operating-system privacy control: it has no
adapter, no verification method, and no rollback.

`privr` declares such follow-ups without performing them. A mitigation is
machine-readable metadata on a control, so an agent can carry the workflow
further than the tool will.

Constraints:

- A mitigation never affects a result.
- A mitigation has no adapter binding.
- A mitigation may only address a consequence its own control causes.
- Anything the agent does in response is the agent's action, with the agent's
  permissions and its own confirmation. It does not enter a `privr` transaction
  journal, because `privr` did not do it and must not imply it can reverse it.

## Non-agent surfaces

The agent interface is not the only machine surface, and nothing requires it.

`--format json` with `--detail` provides the same information to a script or a
piped model with no protocol involved. `privr list` is the capability manifest.
Exit codes are documented and distinguish "nothing changed" from "stopped
midway". See [CLI.md](CLI.md).
