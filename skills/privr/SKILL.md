---
name: privr
description: Local-first privacy posture auditing, forensic residue analysis, and verified remediation for Windows, macOS, and Linux. Use when an agent needs to inspect OS privacy settings, detect telemetry drift, explain forensic data residue, preview baseline plans, or interact via Model Context Protocol (MCP).
---

# privr: Privacy posture and residue toolkit

`privr` is a local-first privacy posture CLI and MCP server in Rust. It evaluates whether optional telemetry settings are active in practice, audits local forensic privacy residue, explains findings with citations to primary vendor documentation, and provides verified remediation with conflict-aware rollback.

## Core capabilities

1. **Telemetry in transit:** Audits whether operating system and browser telemetry, advertising identifiers, and crash submission daemons are transmitting data to vendor endpoints.
2. **Privacy residue at rest:** Audits unencrypted local forensic residue (thumbnail caches, push notification databases, memory crash dumps, pattern-of-life databases).
3. **Verified remediation:** Generates deterministic plans before mutation, writes to an exact transaction journal, and rolls back cleanly using recorded preimages.
4. **Honest evaluation:** Never guesses state. Undetermined, denied, and unsupported states are reported truthfully and never collapse into a compliant pass.

## MCP agent tool surface

When `privr` is loaded as an MCP server (`privr mcp`), the following tools are available:

### Read-only tools (always available)

- `privr_status`: Returns host platform, architecture, OS version, and catalogue count. Safe by construction; exposes no user or machine identifiers.
- `privr_doctor`: Evaluates host capability facts, privilege level, platform adapters, storage integrity, and schema versions.
- `privr_catalog`: Queries compiled controls in the catalogue. Accepts optional `query` and `platform` filters.
- `privr_check`: Evaluates host privacy posture against a profile (`baseline`, `strict`, `restrictive`). Accepts `all` boolean to include passing controls, `control` string to filter by ID or prefix, and `compare` path/JSON string to compare against prior reports for update regression analysis.
- `privr_explain`: Returns full privacy rationale, tradeoff, mitigation, and primary vendor documentation for a posture control identifier (e.g. `windows.storage.thumbnail-cache`), or scope, mode behavior, and tradeoffs for a cleanup target identifier (e.g. `windows.residue.temp`).
- `privr_plan`: Returns a dry-run report of proposed changes for drifted controls without modifying the host.
- `privr_recommend`: Returns prioritized, deterministic remediation recommendations based on workload persona (`general`, `developer`, `creative`, `mobile`, `high-assurance`), friction budget, and posture dimension.
- `privr_simulate`: Counterfactually simulates applying a profile or controls without modifying machine state, projecting posture vectors and friction breakdowns.
- `privr_history`: Displays recorded transaction journals.
- `privr_clean`: Inspects disposable caches, temporary files, activity residue, and SSD TRIM support (preview mode with `dry_run: true`).

### Mutation tools (gated behind `--allow-apply`)

- `privr_apply`: Applies and verifies supported changes for drifted controls. Requires explicit confirmation parameter (`yes: true`). Supports `elevate: true` to request native in-place elevation. Records all operations in a transaction journal.
- `privr_rollback`: Restores prior values recorded in a transaction journal. Requires `transaction_id` and explicit confirmation (`yes: true`).
- `privr_clean`: Purges selected disposable caches and optionally issues hardware TRIM when `dry_run: false`. On `2026-07-28` hosts that declare form elicitation, every non-preview clean (with or without `trim`) asks the person directly through a confirmation form and `yes: true` cannot skip it; on hosts without form elicitation, requires explicit confirmation (`yes: true`) after showing the preview.
- `privr_history`: Purges transaction records when `purge: true`. Requires explicit confirmation (`yes: true`).

## CLI workflow for agents

When driving `privr` directly via shell commands:

```bash
# Diagnostic capability and health verification
privr doctor --format json

# Non-destructive check with structured JSON output
privr check --format json

# Compare against a prior check report to detect update regressions
privr check --compare prior-report.json --format json

# Include passing controls
privr check --all --format json

# Workload-tailored deterministic recommendations
privr recommend --workload developer --format json

# Counterfactual simulation of policy application
privr simulate --profile strict --format json

# Explain a specific control
privr explain windows.storage.thumbnail-cache

# Search the catalogue
privr list --query thumbnail --format json

# Review a dry-run plan
privr plan --format json

# Preview disposable residue and SSD TRIM support
privr clean --preview --format json

# Clean disposable residue and issue hardware TRIM
privr clean --yes --trim --format json

# Apply verified daily-driver changes with in-place elevation
privr apply --yes --elevate --format json

# View transaction history
privr history --format json

# Roll back a recorded transaction
privr rollback <tx-id> --yes --format json
```

## Agent rules of engagement

- Never promise zero telemetry or complete anonymity when an operating system does not guarantee it.
- Never report an unverified or unknown state as compliant.
- Do not attempt to bypass confirmation requirements: mutation requires explicit confirmation tokens.
- All JSON outputs are machine-readable, schema-stable, and diffable without normalization.
