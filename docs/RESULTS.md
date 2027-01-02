# Results and drift

## Design rule

Evaluation outcome, platform support, management source, remediation ability,
reversibility, pending effect, and policy exception are independent facts. They
must not be compressed into one ambiguous status.

When a new fact appears, it becomes a new dimension rather than a new outcome
value. Adding outcome values that encode two facts at once is how comparable
tools lose the ability to distinguish "we could not check" from "there is
nothing to fix".

## Evaluation outcome

| Outcome | Meaning |
|---|---|
| `pass` | Effective state matches an enforce-mode desired value |
| `drift` | Effective state differs from an enforce-mode desired value |
| `review` | The policy asks the operator to review a contextual choice |
| `unknown` | Effective state cannot be determined confidently |
| `not_applicable` | The control does not apply to this host |
| `not_selected` | The control applies but the selected profile does not include it |
| `not_checked` | The control applies and was selected, but was not evaluated |
| `error` | Observation or evaluation failed |

`not_applicable`, `not_selected`, and `not_checked` are three different facts.
A control that was selected and never evaluated must never be reported as not
applying to the host, and must never be counted as a pass.

Unknown, unreadable, malformed, unsupported, denied, not-selected, and
not-checked states never become `pass`.

For Linux coredump and journald storage, the existing `note` describes bounded
configured intent under systemd v262 standard paths. It is not a loaded-state
observation: even `Storage=none` or `Storage=volatile` remains `unknown`, makes
the selected check incomplete and yields CLI exit 3. Adverse file settings are
also unknown, rather than observed drift. MCP `privr_check` returns the same
report with `isError: false`; `privr_explain` retains its null state and existing
schema. The full check and CLI explanation carry the qualification. See
[systemd evidence](SYSTEMD_EVIDENCE.md) for version and retention limits.

Effective state is what is evaluated. The presence of an enforcement mechanism,
such as a policy object or a management payload, is not evidence that the
setting itself holds. Where only the enforcement mechanism is readable, the
outcome is `review`.

## Independent dimensions

### Management source

`user`, `local_policy`, `group_policy`, `mdm`, `configuration_profile`,
`default`, or `unknown`.

A managed control can pass or drift. `privr` reports the authoritative source
and does not fight an external manager.

### Remediation

`automatic`, `guided`, `audit_only`, or `none`.

An automatically readable control may still be guided or audit-only because a
safe write interface, exact rollback, or acceptable tradeoff is unavailable.

When remediation is `none`, a `remediation_reason` is required, drawn from a
closed set: `platform_limitation`, `irreversible_once_set`, `no_safe_write`,
`no_exact_rollback`, `managed_externally`, or `excluded_by_policy`.

This is how a control that is observable, confirmed non-compliant, and not
fixable on this platform is expressed: outcome `drift`, remediation `none`, with
the reason naming why. It is not a separate outcome, because the outcome and the
fixability are two facts.

### Support

`verified`, `unverified`, or `unsupported`.

Verified support is tied to an operating-system version, build, edition,
architecture, management mode, desktop, and adapter revision where relevant.

Support degrades automatically when the host has moved beyond its last reviewed
platform range or when the host version is unknown. Age-based review staleness
is planned and tracked separately. A control whose support is not `verified`
cannot report `pass` and its remediation is forced to `audit_only`.

### Reversibility

`exact`, `irreversible`, or `remote_effect`.

`exact` means a prior value can be restored byte-for-byte, subject to conflict
checks. `irreversible` means the change cannot be undone by `privr` and the
transaction records that fact. `remote_effect` means the change requests action
outside this machine and cannot be recalled.

### Maturity

`automated`, `partial`, or `manual`.

Maturity is a fact about the control, not about this host. It says whether the
control can be evaluated programmatically at all. Keeping it separate from the
outcome preserves the ability to state that a check is manual and has not been
performed.

### Effect

`active`, `pending_signout`, `pending_restart`, or `pending_reboot`.

The effect field describes when a verified write becomes effective. It does not
replace the evaluation outcome.

### Exception

`none`, `active`, or `expired`.

An exception may change the remediation decision and any aggregate presentation.
It never changes the finding. A control that drifts still reports `drift` while
exempted. Active exceptions name the accepted state, carry an expiry, and remain
visible in reports.

## Sections

Every control belongs to exactly one section. Sections are topical groupings
used for reporting and, once mutation ships, for stepwise approval. Section
membership is part of the result so that text, JSON, and agent output group
identically.

Sections appear in the read-only release as a reporting structure before they
carry any approval semantics.

## Aggregates

Any summary, per section or overall, excludes controls that were not evaluated
rather than counting them.

Comparisons and any published summary must never improve because visibility
decreased. When ranking or comparing posture vectors (`pareto_compare`), privr
uses the lower bound `compliant / (compliant + drift + review + concealed)` so
turning an established result into `unknown` can never rank higher. A summary
that rises when the tool can see less is the scoring form of a false pass.

`privr` publishes no single privacy score.
The printed per-dimension percentage in text output covers evaluated controls
only and is always qualified beside its unknown count, so that figure can rise
when visibility falls while the accompanying unknown count discloses the lost
visibility. It is not a whole-machine privacy rating. Unknown, error, and
not-checked counts stay in the headline even when no control was evaluated; in
that case posture is unavailable rather than an established zero percent.

## Drift definition

Policy drift means exactly:

> The effective observed value differs from an enforce-mode desired value in
> the selected policy.

History is not required to detect policy drift. A matching but unenforced user
preference can be `pass` with management source `user`; output may warn that it
is more likely to drift.

Machine changes and policy changes are separate comparisons. Neither is silently
relabeled as policy drift.

## Completeness

Every report has `complete: true` or `complete: false`.

A report is incomplete when a selected applicable control cannot be observed
because of denied access, an unknown build, missing required capability,
malformed evidence, adapter failure, or another uncertainty that could hide
drift. Unsupported controls remain visible but only make the report incomplete
when the selected policy expected them to be evaluated on that host.

A scope with no evaluated controls is also incomplete. A nonempty set of only
`not_applicable` and `not_selected` results establishes no policy compliance.
Evaluated counts `pass`, `drift`, and `review`; review still requires operator
judgment and does not mean policy matches. Completeness and exit codes use the
selected scope before passing rows are hidden. `carried` counts the entire
compiled catalogue, while summary counts describe the requested scope.

Truncation for output size is always reported explicitly. Silently omitting
results reads as a pass.

The current build reports `complete: true` only when at least one control was
evaluated and no selected result conceals state. Some Linux and macOS probes can report a determined state from
insufficient evidence; see [ROADMAP.md](../ROADMAP.md#current-state).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success. A complete check with no enforce-mode drift, a successful informational command, or an apply the operator intentionally stopped after approving some sections |
| `1` | Complete check with enforce-mode drift |
| `2` | Usage, policy parsing, or confirmation failure |
| `3` | Incomplete result from unknown state, unsupported scope, missing privilege, or failed observation |
| `4` | Apply or rollback failed or was interrupted, and state may be partially changed |
| `5` | Operation refused before any change was made, and nothing was changed |

Intentionally stopping partway through a sectioned apply is a success. The
operator approved some sections, declined or deferred the rest, and every
approved change was verified. That is not partial failure and does not exit `4`.

Code `5` covers a clean refusal: a conflict detected before writing, a plan that
no longer matches fresh state, or a failed precondition. It exists so that a
caller, human or agent, can distinguish "this stopped and changed nothing" from
"this stopped midway" without parsing prose.

If a check contains both drift and incomplete results, exit code `3` wins. JSON
still carries both counts.

### Change-only exit codes (`privr check --since-baseline <file>`)

When comparing against a saved opt-in baseline or report with
`--since-baseline`, exit codes signal changes since the baseline rather than
standing drift:

| Code | Meaning |
|---|---|
| `0` | Complete comparison with no new drift, zero lost visibility, and zero removed controls, even if standing drift (`unchanged_drift`) remains |
| `1` | One or more controls drift now that did not drift in the baseline: previously passing, or not established then (unknown, review, not applicable or absent) |
| `2` | Usage error, missing/unreadable/oversized (> 1 MiB)/malformed/tampered baseline, unsupported schema, or cross-platform baseline mismatch |
| `3` | Incomplete comparison from current unknown/error/not-checked controls, lost visibility, or removed prior controls |

Even on exit `0`, text and JSON output always report the current machine status
(`current_status`), standing drift count (`unchanged_drift` and
`current_drift`), and baseline age (`baseline_age_secs`) so standing drift never
reads as "private".

## Output determinism

Results are emitted in a stable, documented order that does not vary between
runs on the same input. Two reports from the same host and catalogue must be
diffable without normalization.

## Verbosity

Machine-readable output supports verbosity tiers so a full report fits a
constrained context window: identifiers only, summary, or full detail.
Explanatory prose lives in `explain`, retrieved one control at a time, rather
than being inlined into every result.

Tier selection changes how much of each result is emitted. It never changes
which controls are included, and it never changes an outcome.

## Check report schema 3

The check report `schema` field is 3. Schema 3 extends schema 2 with three
top-level verdict fields derived from the same full-scope summary as
`exit_code()` and the text renderer (`status`, `statement`, and `next`).
Schema 2 saved reports remain accepted by `--compare` and MCP `compare`;
schema 1 and unsupported future versions are rejected.

| Field | Meaning |
|---|---|
| `status` | Explicit machine-readable status mirroring exit codes `0`, `1`, and `3`: `"ok"`, `"drift"`, or `"incomplete"`. `"incomplete"` always wins over `"drift"`. |
| `statement` | Grounded summary sentence derived from the full-scope summary counts, never claiming all-clear on incomplete, zero-evaluated, denied, or error checks. |
| `next` | Concise next-step guidance consistent with `status`. |
| `sources` | Compiled public `{url, claim, reviewed}` rows in first-seen catalogue order. Claims are whitespace-collapsed public text. |
| `policy_mode` | `enforce`, `review`, or `ignore`. |
| `desired` | Compiled preference. Not a claim about the host. |
| `observed` | Effective semantic state when a probe established one, or a beyond-support reading. Absent otherwise. |
| `observation_reason` | `denied`, `malformed`, `unsupported`, `undetermined`, or `enforcement_mechanism_only` when a probe was inconclusive. |
| `observation_basis` | `established`, `inconclusive`, `not_selected`, `not_applicable`, `applicability_undetermined`, or `beyond_reviewed_support`. |
| `confident` | False for a concealed outcome and for a beyond-support reading. A pass requires true. |
| `source_refs` | Indexes into `sources`. Empty on a result detached from a report. |

Not-selected, not-applicable, and undetermined-applicability results do not
run a probe and do not carry an observed value or a failed-observation reason.
An omitted consulted source stays `undetermined`. It is not recorded as absent.

The report does not include raw observations, registry contents, file bytes,
paths, command output, or local identifiers. Ordering is deterministic.

`explain` and MCP `privr_explain` take a fresh reading. They state that they
do not reconstruct an earlier check. Terminal check output stays a short view
of the same report.

Journal records stay schema 1. Plan, apply, rollback, recommend, simulate, and
the doctor envelope stay schema 1. The doctor's nested `schemas.report` follows
the check schema.

Not in this schema, and not built: a second evidence database, a comparison
command, verbosity tiers, and per-section apply approval.

## JSON envelope

A machine-readable report includes:

- report schema and tool version;
- catalogue version and digest;
- policy ID, version, and digest;
- non-identifying platform, build, edition, and management-mode metadata;
- completeness, truncation state, and summary counts;
- result dimensions for each selected control;
- section membership;
- evidence source URLs and last verified platform versions;
- warnings and redaction metadata.

It excludes stable machine identifiers, account identifiers, usernames, tenant
identifiers, enrollment identifiers, security identifiers, policy object
identifiers, recovery material, raw command output, and unreviewed local paths.

Because a report carries no stable machine identifier, it is safe by
construction to pass to an external tool or model. That property is a
requirement, not a side effect.

## Illustrative result

```json
{
  "schema": 1,
  "complete": true,
  "truncated": false,
  "policy": {
    "id": "baseline",
    "version": "0.1",
    "digest": "sha256:example"
  },
  "results": [
    {
      "id": "windows.error-reporting.transmission",
      "section": "diagnostics",
      "outcome": "drift",
      "management_source": "local_policy",
      "remediation": "automatic",
      "support": "verified",
      "reversibility": "exact",
      "maturity": "automated",
      "effect": "active",
      "exception": "none",
      "current": "send_automatically",
      "desired": "disabled"
    }
  ]
}
```

Values, digests, and versions above are illustrative, not the live check
schema. The live check contract is schema 3 (backward-compatible with schema 2
baselines in `--compare`), described above. Plan, apply,
rollback, recommend, simulate, and journal documents remain schema 1.

## Cleanup progress (additive schema 1 fields)

Cleanup execution reports carry `status`, `transaction_id`, and an optional
`journal_error`. Status is `completed`, `interrupted`, or `failed`. Preview
reports omit these execution fields. Existing item counts and the serialized
mode names remain unchanged.

A transaction may carry an optional `cleanup` object. Configuration transactions
omit it. It contains an overall `status`, a `targets` array, and optional hardware
`trim` status. Each target stores its compiled `id`, `status`, `files_removed`,
`bytes_removed`, and `files_retained`. No deleted paths, filenames, command
contents, or local identifiers are recorded.

Target states are `pending`, `running`, `completed`, `interrupted`, and `failed`.
Intent is persisted before deletion and target results afterward. `running`
means the operation was started but completion is unverified. After a hard kill,
counts for that target may understate actual removal; completed earlier targets
retain their durable counts. Never infer completion from an empty `operations`
array, a transaction ID, or the presence of a journal file.

Older schema 1 cleanup records omit `cleanup`; their outcome and counts remain
unknown. An interrupted or failed current report can include known removals even
if persisting the last checkpoint failed. `journal_error` makes that distinction
explicit. Cleanup receipts provide accounting, not rollback material or proof
of physical-media sanitization.

## Timestamps and history ordering

Audit reports and transaction journals record timestamps in RFC 3339 UTC format
(for example, `2026-11-03T14:10:27Z`). Deserialization accepts both RFC 3339
strings and legacy float epoch timestamps.

`privr history` renders human-readable dates in UTC (`YYYY-MM-DD HH:MM:SS UTC`).
History records are ordered chronologically (oldest to newest) in JSON output,
and newest-first in interactive text output to present recent activity first.
