---
name: privr
description: Check local privacy settings, explain findings and preview changes or cleanup on Windows, macOS and Linux via the CLI or MCP.
---

# privr

Start with a local, scoped check. A setting or cache observation cannot
establish what crossed the network, promise anonymity or rule out telemetry.
Keep reports local and avoid including personal paths or identifiers.

If `privr` is not installed, follow
https://raw.githubusercontent.com/blisspixel/privr/main/docs/AGENT_INSTALL.md.

## How to answer a check

Begin with the `status` and `statement` privr returns. MCP `isError: false`
means the tool returned a result, not that every setting passed. Inspect
`status`, `statement`, and `complete` before drawing conclusions.

- If `status` is `"incomplete"`, `complete` is false, or the CLI exits 3,
  state the supplied `statement` first ("The check is incomplete..."). Name
  the unknown, unchecked or failed controls where available. Mention any drift
  too. When zero controls were evaluated, state that the check established
  nothing about the machine. A comparison can lose visibility of a prior pass.
- On a complete check, report `"drift"` (exit 1) and any Review items separately.
  Even `"ok"` (exit 0) can require review. Limit matching claims to evaluated
  controls in the selected scope. Read the summary because MCP can hide passing
  rows.
- If a call fails or a result is missing, state what could not be verified.
  Never treat absent evidence as a pass.

## MCP tools

Start `privr mcp` without write access. Prefer the narrowest query.

### Available in both launch modes

- `privr_status` reports platform facts and catalogue size.
- `privr_doctor` checks health and storage. It may create and remove a temporary probe file.
- `privr_catalog` finds candidate controls by query and platform.
- `privr_check` evaluates a profile. Filter by control or section, request all rows or compare with a prior report.
- `privr_explain` explains a control or cleanup target by ID.
- `privr_plan` previews proposed changes and unresolved controls.
- `privr_recommend` ranks recommendations by workload and friction.
- `privr_simulate` estimates the effect of proposed changes. Treat projections as hypothetical.
- `privr_inspect` inventories a supported storage scope without deleting files.
- `privr_profiles` lists or shows profiles and validates local policy files.
- `privr_history` lists transaction records by default.
- `privr_clean` previews cleanup with `dry_run: true`.

### Additional tools with `--allow-apply`

- `privr_apply` applies supported changes and verifies their effective state.
- `privr_rollback` requests restoration of a recorded transaction by ID.

This launch mode also enables history purge and non-preview cleanup.
Show the exact plan or preview before requesting any mutation, including
elevation, permanent deletion or TRIM. Apply, rollback and history purge then
ask the person in the client's own confirmation form. The person must answer
it, and `yes: true` neither skips it nor counts as consent. Without form
support these calls are refused, usually with a command. Give that command to
the person to run. Do not run it for them. Name a control in `accept_risk` only
when the person asked for that control. It takes exact IDs, not `all`.
Cleanup uses the same form and needs `yes: true` only when the client has no
form support. Set it only after the person approves the preview. History purge
can remove rollback records.
Never promise that deleted files can be restored. Check results after changes.

## CLI alternatives

    privr check --all --format json
    privr list --query thumbnail --format json
    privr plan --format json
    privr clean --preview --format json
