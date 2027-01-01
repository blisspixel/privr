//! Model Context Protocol (stdio) server implementation.
//!
//! Provides a direct, synchronous JSON-RPC 2.0 stdio server conforming to the
//! Model Context Protocol (MCP) and the Agent Plugins specification.
//! Adheres to decisions 2, 4, 7, and 8 in `docs/DECISIONS.md`:
//! - Direct implementation over `serde_json` without an asynchronous runtime.
//! - Standard output carries protocol traffic only; diagnostics go to stderr.
//! - Read-only tools are always present. Mutating tools are absent from tool
//!   discovery unless `--allow-apply` is explicitly passed.

use serde_json::{Value, json};
use std::io::{BufRead, Read, Write};

use crate::cli::Profile;
use crate::model::posture::{FrictionTier, WorkloadPersona};

mod clean_confirm;

const PROTOCOL_VERSION: &str = "2024-11-05";
const ANNOTATED_PROTOCOL_VERSION: &str = "2025-11-25";
const MODERN_PROTOCOL_VERSION: &str = "2026-07-28";
const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER_NAME: &str = "privr";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_MCP_LINE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Eq, PartialEq)]
enum ElevationDecision {
    NotRequired,
    Defer,
    Refuse,
}

fn automatic_elevation_decision(
    control: &crate::catalog::Control,
    result: &crate::model::outcome::ControlResult,
    elevated: bool,
    explicit: bool,
) -> ElevationDecision {
    use crate::model::outcome::{Outcome, Remediation};
    if elevated
        || !control.requires_elevation()
        || control.apply.is_none()
        || result.outcome != Outcome::Drift
        || result.remediation != Remediation::Automatic
    {
        ElevationDecision::NotRequired
    } else if explicit {
        ElevationDecision::Refuse
    } else {
        ElevationDecision::Defer
    }
}

/// Run the stdio MCP server loop until stdin closes or an unrecoverable IO error occurs.
pub fn run_stdio(allow_apply: bool, input: impl BufRead, out: impl Write, err: impl Write) -> i32 {
    run_stdio_with_check_context(allow_apply, input, out, err, None)
}

fn drain_until_newline(input: &mut impl BufRead) -> std::io::Result<()> {
    loop {
        let available = input.fill_buf()?;
        if available.is_empty() {
            return Ok(());
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            input.consume(pos + 1);
            return Ok(());
        }
        let len = available.len();
        input.consume(len);
    }
}

fn run_stdio_with_check_context(
    allow_apply: bool,
    mut input: impl BufRead,
    mut out: impl Write,
    mut err: impl Write,
    check_context: Option<&crate::catalog::Context>,
) -> i32 {
    let _ = writeln!(
        err,
        "privr: starting stdio MCP server (version {SERVER_VERSION}, allow_apply={allow_apply})"
    );

    let mut version = PROTOCOL_VERSION;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let read = match input
            .by_ref()
            .take((MAX_MCP_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
        {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let _ = writeln!(err, "privr: error reading stdin: {e}");
                return 1;
            }
        };

        let ends_with_newline = buf.last() == Some(&b'\n');
        if read > MAX_MCP_LINE_BYTES {
            if !ends_with_newline && let Err(e) = drain_until_newline(&mut input) {
                let _ = writeln!(err, "privr: error reading stdin: {e}");
                return 1;
            }
            let _ = writeln!(
                err,
                "privr: json-rpc input line exceeds maximum size of {MAX_MCP_LINE_BYTES} bytes"
            );
            let error_response = invalid_request(
                Value::Null,
                &format!(
                    "Invalid Request: message exceeds maximum size of {MAX_MCP_LINE_BYTES} bytes"
                ),
            );
            if let Err(e) = writeln!(out, "{error_response}") {
                let _ = writeln!(err, "privr: failed to write to stdout: {e}");
                return 2;
            }
            let _ = out.flush();
            continue;
        }

        let line = match std::str::from_utf8(&buf) {
            Ok(s) => s,
            Err(e) => {
                let _ = writeln!(err, "privr: error reading stdin: {e}");
                return 1;
            }
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let request: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let _ = writeln!(err, "privr: malformed json-rpc input: {e}");
                let error_response = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("Parse error: {e}")
                    }
                });
                let _ = writeln!(out, "{error_response}");
                let _ = out.flush();
                continue;
            }
        };

        let response = handle_message_with_check_context(
            &request,
            allow_apply,
            &mut err,
            check_context,
            &mut version,
        );
        if let Some(response) = response {
            if let Err(e) = writeln!(out, "{response}") {
                let _ = writeln!(err, "privr: failed to write to stdout: {e}");
                return 2;
            }
            let _ = out.flush();
        }
    }

    0
}

#[cfg(test)]
fn handle_message(req: &Value, allow_apply: bool, err: &mut impl Write) -> Option<Value> {
    let mut version = PROTOCOL_VERSION;
    handle_message_with_check_context(req, allow_apply, err, None, &mut version)
}

fn handle_message_with_check_context(
    req: &Value,
    allow_apply: bool,
    err: &mut impl Write,
    check_context: Option<&crate::catalog::Context>,
    version: &mut &'static str,
) -> Option<Value> {
    handle_message_with_host(
        req,
        allow_apply,
        err,
        check_context,
        version,
        &clean_confirm::LiveCleanHost,
    )
}

fn jsonrpc_id_or_null(id: Option<&Value>) -> Value {
    match id {
        Some(v @ (Value::String(_) | Value::Number(_) | Value::Null)) => v.clone(),
        _ => Value::Null,
    }
}

fn invalid_request(id: Value, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32600,
            "message": message
        }
    })
}

fn handle_message_with_host(
    req: &Value,
    allow_apply: bool,
    _err: &mut impl Write,
    check_context: Option<&crate::catalog::Context>,
    version: &mut &'static str,
    clean_host: &dyn clean_confirm::CleanHost,
) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(invalid_request(
            Value::Null,
            "Invalid Request: expected JSON object",
        ));
    };
    let id = obj.get("id");
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(invalid_request(
            jsonrpc_id_or_null(id),
            "Invalid Request: missing or unsupported 'jsonrpc' version",
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(invalid_request(
            jsonrpc_id_or_null(id),
            "Invalid Request: missing or non-string 'method'",
        ));
    };

    // If there is no id, it is a notification (e.g. notifications/initialized)
    let req_id = match id {
        None => return None,
        Some(v @ (Value::String(_) | Value::Number(_) | Value::Null)) => v.clone(),
        Some(_) => {
            return Some(invalid_request(
                Value::Null,
                "Invalid Request: 'id' must be a string, number, or null",
            ));
        }
    };

    let meta = &req["params"]["_meta"];
    let modern = method == "server/discover"
        || meta.get(VERSION_KEY).is_some()
        || meta.get(CAPABILITIES_KEY).is_some();
    if modern {
        let error = match meta[VERSION_KEY].as_str() {
            Some(requested) if requested != MODERN_PROTOCOL_VERSION => Some(json!({
                "code": -32022,
                "message": "Unsupported protocol version",
                "data": {"supported": [MODERN_PROTOCOL_VERSION], "requested": requested}
            })),
            Some(_) if meta[CAPABILITIES_KEY].is_object() => None,
            _ => Some(json!({
                "code": -32602,
                "message": "Modern requests require a protocol version and client capabilities in params._meta"
            })),
        };
        if let Some(error) = error {
            return Some(json!({"jsonrpc": "2.0", "id": req_id, "error": error}));
        }
    }

    let response_result = match method {
        "server/discover" => Ok(json!({
            "supportedVersions": [MODERN_PROTOCOL_VERSION],
            "capabilities": {"tools": {}}
        })),
        "initialize" if !modern => {
            *version = match req
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
            {
                None | Some(PROTOCOL_VERSION) => PROTOCOL_VERSION,
                Some(_) => ANNOTATED_PROTOCOL_VERSION,
            };
            Ok(handle_initialize(version))
        }
        "ping" => Ok(json!({})),
        "tools/list" => {
            let mut response = handle_tools_list(allow_apply);
            if modern || *version == ANNOTATED_PROTOCOL_VERSION {
                for tool in response["tools"].as_array_mut().expect("tool catalogue") {
                    let read_only = match tool["name"].as_str() {
                        Some("privr_history" | "privr_clean") => !allow_apply,
                        Some(
                            "privr_status" | "privr_catalog" | "privr_check" | "privr_explain"
                            | "privr_plan" | "privr_recommend" | "privr_simulate" | "privr_inspect"
                            | "privr_profiles",
                        ) => true,
                        _ => false,
                    };
                    tool["annotations"] = json!({
                        "readOnlyHint": read_only,
                        "destructiveHint": !read_only,
                        "idempotentHint": read_only,
                        "openWorldHint": false,
                    });
                }
            }
            Ok(response)
        }
        "tools/call" => handle_tools_call(
            req.get("params"),
            allow_apply,
            check_context,
            modern && clean_confirm::declares_form_elicitation(&meta[CAPABILITIES_KEY]),
            clean_host,
        ),
        "resources/list" if !modern => Ok(json!({ "resources": [] })),
        "prompts/list" if !modern => Ok(json!({ "prompts": [] })),
        other => Err((
            -32601,
            format!("The method {other} does not exist / is not implemented"),
        )),
    };

    match response_result {
        Ok(mut result) => {
            if modern {
                if result.get("resultType").is_none() {
                    result["resultType"] = json!("complete");
                }
                result["_meta"] = json!({
                    "io.modelcontextprotocol/serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION}
                });
                if matches!(method, "server/discover" | "tools/list") {
                    result["ttlMs"] = json!(0);
                    result["cacheScope"] = json!("private");
                }
            }
            Some(json!({"jsonrpc": "2.0", "id": req_id, "result": result}))
        }
        Err((code, message)) => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": code,
                "message": message
            }
        })),
    }
}

fn handle_initialize(version: &str) -> Value {
    json!({
        "protocolVersion": version,
        "capabilities": {
            "tools": {}
        },
        "serverInfo": {
            "name": SERVER_NAME,
            "version": SERVER_VERSION
        }
    })
}

fn handle_tools_list(allow_apply: bool) -> Value {
    let mut tools = vec![
        json!({
            "name": "privr_status",
            "description": "Inspect host operating system facts, architecture, platform capability, and catalogue status.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "privr_doctor",
            "description": "Report host facts, compiled adapters, and transaction storage checks. Compiled interfaces and successful storage checks do not attest live host capabilities.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "privr_catalog",
            "description": "Search and inspect compiled privacy controls in the catalogue. Returns candidate control IDs, titles, sections, and summaries without modifying state.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Optional search term to filter controls by ID, title, section, or summary"
                    },
                    "platform": {
                        "type": "string",
                        "description": "Platform to list: auto, windows, macos, or linux (defaults to auto)"
                    }
                }
            }
        }),
        json!({
            "name": "privr_check",
            "description": "Evaluate host privacy settings against a profile (baseline, strict, restrictive). Returns structured findings and drift state.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Policy profile to evaluate (baseline, strict, restrictive; default is strict)",
                        "enum": ["baseline", "strict", "restrictive"],
                        "default": "strict"
                    },
                    "all": {
                        "type": "boolean",
                        "description": "Include compliant controls alongside drifted controls (default is false)",
                        "default": false
                    },
                    "control": {
                        "type": "string",
                        "description": "Optional exact control ID or prefix filter"
                    },
                    "section": {
                        "type": "string",
                        "description": "Optional section filter"
                    },
                    "policy": {
                        "type": "string",
                        "description": "Optional absolute local file path (at most 1 MiB) or TOML/JSON string of a custom policy"
                    },
                    "compare": {
                        "type": "string",
                        "description": "Optional absolute local file path (at most 1 MiB) or JSON string of a saved prior report (schema 2 or 3) or reduced --save-baseline file to compare against and detect update regressions"
                    }
                }
            }
        }),
        json!({
            "name": "privr_explain",
            "description": "Retrieve detailed privacy rationale, evidence, risk, tradeoff, mitigation, and primary vendor documentation for a posture control, or scope, mode behavior, and tradeoffs for a cleanup residue target.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": {
                        "type": "string",
                        "description": "Exact posture control ID (e.g. windows.browser.edge.telemetry) or cleanup target ID (e.g. windows.residue.temp, browser.residue.firefox-cache)"
                    }
                },
                "required": ["id"]
            }
        }),
        json!({
            "name": "privr_plan",
            "description": "Show exact proposed changes for drifted controls without modifying machine state.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Policy profile to plan (baseline, strict, restrictive; default is strict)",
                        "enum": ["baseline", "strict", "restrictive"],
                        "default": "strict"
                    },
                    "workload": {
                        "type": "string",
                        "description": "Optional workload persona to plan recommendations for: general, developer, creative, mobile, or high-assurance",
                        "enum": ["general", "developer", "creative", "mobile", "high-assurance"]
                    },
                    "max_friction": {
                        "type": "string",
                        "description": "Optional maximum tolerable friction tier: tier0-transparent, tier1-cosmetic, tier2-workflow-altering, or tier3-incompatible-or-tradeoff",
                        "enum": ["tier0-transparent", "tier1-cosmetic", "tier2-workflow-altering", "tier3-incompatible-or-tradeoff"]
                    },
                    "control": {
                        "type": "string",
                        "description": "Optional exact control ID or prefix filter"
                    },
                    "section": {
                        "type": "string",
                        "description": "Optional section filter"
                    },
                    "policy": {
                        "type": "string",
                        "description": "Optional absolute local file path (at most 1 MiB) or TOML/JSON string of a custom policy"
                    }
                }
            }
        }),
        json!({
            "name": "privr_recommend",
            "description": "Recommend confirmed drift across the full eligible compiled catalogue and all profiles, filtered by workload, optional friction ceiling, and dimension. An empty list does not establish compliance; unknown, unchecked, and filtered controls remain unverified.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workload": {
                        "type": "string",
                        "description": "Workload persona: general, developer, creative, mobile, or high-assurance (default: general)",
                        "enum": ["general", "developer", "creative", "mobile", "high-assurance"],
                        "default": "general"
                    },
                    "max_friction": {
                        "type": "string",
                        "description": "Optional maximum tolerable friction tier: tier0-transparent, tier1-cosmetic, tier2-workflow-altering, or tier3-incompatible-or-tradeoff",
                        "enum": ["tier0-transparent", "tier1-cosmetic", "tier2-workflow-altering", "tier3-incompatible-or-tradeoff"]
                    },
                    "dimension": {
                        "type": "string",
                        "description": "Optional posture dimension to restrict recommendations to: behavioral-commercial, forensic-residue, network-exposure, diagnostic-crash, or ambient-sensor",
                        "enum": ["behavioral-commercial", "forensic-residue", "network-exposure", "diagnostic-crash", "ambient-sensor"]
                    }
                }
            }
        }),
        json!({
            "name": "privr_simulate",
            "description": "Counterfactually simulate applying a profile or controls without modifying machine state. Returns projected posture vector, friction breakdown, and reboot/signout requirements.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Policy profile to simulate (baseline, strict, restrictive; default is strict)",
                        "enum": ["baseline", "strict", "restrictive"],
                        "default": "strict"
                    },
                    "policy": {
                        "type": "string",
                        "description": "Optional absolute local file path (at most 1 MiB) or TOML/JSON string of a custom policy"
                    },
                    "control": {
                        "type": "string",
                        "description": "Optional exact control ID or prefix filter"
                    },
                    "section": {
                        "type": "string",
                        "description": "Optional section name filter"
                    }
                }
            }
        }),
        json!({
            "name": "privr_inspect",
            "description": "Read-only storage inventory for supported scopes (firefox, browsers, workspace, homebrew, packages, flatpak). Runs no external tools and deletes nothing.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scope": {
                        "type": "string",
                        "description": "Inventory scope to measure",
                        "enum": ["firefox", "browsers", "workspace", "homebrew", "packages", "flatpak"]
                    }
                },
                "required": ["scope"]
            }
        }),
        json!({
            "name": "privr_profiles",
            "description": "List built-in privacy profiles, show controls in a profile, or validate a local TOML/JSON policy file offline.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "description": "Profile operation (list, show, validate; default is list)",
                        "enum": ["list", "show", "validate"],
                        "default": "list"
                    },
                    "name": {
                        "type": "string",
                        "description": "Profile name for action=show (baseline, strict, restrictive)",
                        "enum": ["baseline", "strict", "restrictive"]
                    },
                    "policy_file": {
                        "type": "string",
                        "description": "Path to a local TOML or JSON policy file for action=validate"
                    }
                }
            }
        }),
        json!({
            "name": "privr_history",
            "description": "Show chronological transaction history of applied changes, or purge transaction records.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "purge": {
                        "type": "boolean",
                        "description": "Purge and destroy all saved transaction history files (requires --allow-apply and 'yes': true)",
                        "default": false
                    },
                    "yes": {
                        "type": "boolean",
                        "description": "Explicit confirmation to purge transaction history"
                    }
                }
            }
        }),
        json!({
            "name": "privr_clean",
            "description": "Preview or clean disposable caches, temporary files, activity residue, and issue hardware SSD TRIM. Safe browser cache cleanup (-c browser / browser-cache) preserves logins, cookies, history, and site data; browser history (-c browser-history) and site data (-c browser-site-data) are explicit-only, risk-labeled native handoff targets that never edit browser databases directly. Before a non-preview clean, show the person the preview and ask them. When the client declares form elicitation, a non-preview clean with or without TRIM asks the person to confirm in the client and removes nothing until they accept.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dry_run": {
                        "type": "boolean",
                        "description": "Preview targets, file counts, and byte sizes without mutating (default is true)",
                        "default": true
                    },
                    "polite": {
                        "type": "boolean",
                        "description": "Retain disruptive or costly-to-rebuild caches such as thumbnail cache and recent items",
                        "default": false
                    },
                    "category": {
                        "type": "string",
                        "description": format!(
                            "Filter by residue category. Comma-separated values are accepted. Valid categories: {}.",
                            crate::catalog::residue::available_category_names(
                                &crate::catalog::residue::compiled_residue_targets()
                            )
                        )
                    },
                    "control": {
                        "type": "string",
                        "description": "Optional residue target ID or dotted-segment prefix filter, for example 'windows.browser'. Comma-separated values are accepted."
                    },
                    "trim": {
                        "type": "boolean",
                        "description": "Check TRIM support or execute hardware TRIM/Deallocate on solid-state drives",
                        "default": false
                    },
                    "yes": {
                        "type": "boolean",
                        "description": "Explicit confirmation to purge residue. Required when dry_run is false and the client does not declare form elicitation. When it does, the person always confirms in the client, TRIM included, and this flag cannot skip that."
                    },
                    "accept_risk": {
                        "type": "string",
                        "description": "Optional comma-separated list of residue target IDs to accept risk"
                    }
                }
            }
        }),
    ];

    if allow_apply {
        tools.push(json!({
            "name": "privr_apply",
            "description": "Apply and verify supported changes for drifted controls, recording prior values in the transaction journal.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Policy profile to apply (baseline, strict, restrictive; default is strict)",
                        "enum": ["baseline", "strict", "restrictive"],
                        "default": "strict"
                    },
                    "workload": {
                        "type": "string",
                        "description": "Optional workload persona to apply recommendations for: general, developer, creative, mobile, or high-assurance",
                        "enum": ["general", "developer", "creative", "mobile", "high-assurance"]
                    },
                    "max_friction": {
                        "type": "string",
                        "description": "Optional maximum tolerable friction tier: tier0-transparent, tier1-cosmetic, tier2-workflow-altering, or tier3-incompatible-or-tradeoff",
                        "enum": ["tier0-transparent", "tier1-cosmetic", "tier2-workflow-altering", "tier3-incompatible-or-tradeoff"]
                    },
                    "policy": {
                        "type": "string",
                        "description": "Optional absolute local file path (at most 1 MiB) or TOML/JSON string of a custom policy"
                    },
                    "accept_risk": {
                        "type": "string",
                        "description": "Optional comma-separated list of control IDs or 'all' to accept risk for high-friction controls"
                    },
                    "yes": {
                        "type": "boolean",
                        "description": "Explicit confirmation to apply changes"
                    },
                    "control": {
                        "type": "string",
                        "description": "Optional exact control ID or prefix filter"
                    },
                    "section": {
                        "type": "string",
                        "description": "Optional section filter"
                    },
                    "elevate": {
                        "type": "boolean",
                        "description": "Request elevation (UAC on Windows, sudo on Unix) to apply machine-scope changes in-place"
                    }
                },
                "required": ["yes"]
            }
        }));

        tools.push(json!({
            "name": "privr_rollback",
            "description": "Restore prior settings recorded in a transaction journal.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "transaction_id": {
                        "type": "string",
                        "description": "Transaction identifier recorded in history"
                    },
                    "section": {
                        "type": "string",
                        "description": "Optional section name or prefix to filter rollback operations"
                    },
                    "yes": {
                        "type": "boolean",
                        "description": "Explicit confirmation to rollback"
                    }
                },
                "required": ["transaction_id", "yes"]
            }
        }));
    }

    json!({ "tools": tools })
}

#[cfg(test)]
fn handle_tools_call_with_check_context(
    params: Option<&Value>,
    allow_apply: bool,
    _err: &mut impl Write,
    check_context: Option<&crate::catalog::Context>,
) -> Result<Value, (i64, String)> {
    handle_tools_call(
        params,
        allow_apply,
        check_context,
        false,
        &clean_confirm::LiveCleanHost,
    )
}

fn handle_tools_call(
    params: Option<&Value>,
    allow_apply: bool,
    check_context: Option<&crate::catalog::Context>,
    form_elicitation: bool,
    clean_host: &dyn clean_confirm::CleanHost,
) -> Result<Value, (i64, String)> {
    let params = params.ok_or((-32602, "Missing params".to_owned()))?;
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or((-32602, "Missing tool name".to_owned()))?;
    let arguments = match params.get("arguments") {
        Some(value) if value.is_object() => value.clone(),
        Some(_) => return Err((-32602, "Tool arguments must be an object".to_owned())),
        None => json!({}),
    };
    let responses = match params.get("inputResponses") {
        None => None,
        Some(Value::Object(responses)) => Some(responses),
        Some(_) => return Err((-32602, "inputResponses must be an object".to_owned())),
    };
    let state = match params.get("requestState") {
        None => None,
        Some(Value::String(state)) => Some(state.as_str()),
        Some(_) => return Err((-32602, "requestState must be a string".to_owned())),
    };
    let elicitation = clean_confirm::Elicitation {
        form: form_elicitation,
        responses,
        state,
    };

    match dispatch_tool(
        name,
        arguments,
        allow_apply,
        check_context,
        elicitation,
        clean_host,
    ) {
        Err((-32600 | -32602, message)) => tool_error(message),
        response => response,
    }
}

fn dispatch_tool(
    name: &str,
    arguments: Value,
    allow_apply: bool,
    check_context: Option<&crate::catalog::Context>,
    elicitation: clean_confirm::Elicitation<'_>,
    clean_host: &dyn clean_confirm::CleanHost,
) -> Result<Value, (i64, String)> {
    match name {
        "privr_status" => {
            let host = crate::platform::discover();
            let all_controls = crate::catalog::all();
            let arch_str = match host.architecture.known() {
                Some(crate::model::host::Architecture::X86) => "x86",
                Some(crate::model::host::Architecture::X86_64) => "x86_64",
                Some(crate::model::host::Architecture::Aarch64) => "aarch64",
                Some(crate::model::host::Architecture::Other) => "other",
                None => "unknown",
            };
            let status = json!({
                "platform": host.platform.as_str(),
                "architecture": arch_str,
                "version": host.version.known().map(|v| v.display.as_str()).unwrap_or("unknown"),
                "edition": host.edition.known().map(|e| e.as_str()).unwrap_or("unknown"),
                "catalogue_controls_count": all_controls.len(),
                "offline_guarantee": true
            });
            tool_success(serde_json::to_string_pretty(&status).unwrap_or_default())
        }
        "privr_doctor" => {
            let host = crate::platform::discover();
            let report = crate::doctor::diagnose(&host);
            tool_success(serde_json::to_string_pretty(&report).unwrap_or_default())
        }
        "privr_catalog" => {
            if let Some(platform_arg) = optional_str(&arguments, "platform")? {
                let trimmed = platform_arg.trim();
                let current = crate::model::host::Platform::current().as_str();
                if !trimmed.is_empty()
                    && !trimmed.eq_ignore_ascii_case("auto")
                    && !trimmed.eq_ignore_ascii_case(current)
                {
                    return tool_error(format!(
                        "Unsupported or non-local platform '{trimmed}'. This build serves the '{current}' catalogue."
                    ));
                }
            }
            let query = optional_str(&arguments, "query")?;
            let manifest = crate::manifest::Manifest::build(query);
            tool_success(serde_json::to_string_pretty(&manifest).unwrap_or_default())
        }
        "privr_check" => {
            let profile_str = optional_str(&arguments, "profile")?.unwrap_or("strict");
            let profile = parse_profile(profile_str)?;
            let controls: Vec<String> = optional_str(&arguments, "control")?
                .map(|s| vec![s.to_owned()])
                .unwrap_or_default();
            let sections: Vec<String> = optional_str(&arguments, "section")?
                .map(|s| vec![s.to_owned()])
                .unwrap_or_default();
            let loaded_policy = optional_str(&arguments, "policy")?
                .map(load_mcp_policy)
                .transpose()?;
            let compare_arg = optional_str(&arguments, "compare")?;
            let show_all = optional_bool(&arguments, "all")?.unwrap_or(false);
            let mut report = if let Some(pol) = &loaded_policy {
                let host = crate::platform::discover();
                let context = crate::catalog::Context::live(&host);
                crate::report::Report::build_with_policy(&context, pol, &controls, &sections)
            } else if let Some(context) = check_context {
                crate::report::Report::build_with_context(
                    context,
                    Some(profile.as_str()),
                    None,
                    &controls,
                    &sections,
                )
            } else {
                let host = crate::platform::discover();
                crate::report::Report::build_filtered(&host, profile.as_str(), &controls, &sections)
            };
            if let Some(compare_val) = compare_arg {
                let prior_report = load_mcp_comparison(compare_val)?;
                crate::baseline::validate_compatible_platform(&prior_report, &report)
                    .map_err(|e| (-32602, e))?;
                let comparison = crate::report::compare_reports(&prior_report, &report);
                return audit_tool_result(&comparison);
            }

            filter_check_rows(&mut report, show_all);

            audit_tool_result(&report)
        }
        "privr_explain" => {
            let id = optional_str(&arguments, "id")?
                .ok_or((-32602, "Missing required argument 'id'".to_owned()))?;

            if let Ok(control) = crate::explain::find(id) {
                let host = crate::platform::discover();
                let resolution = control.observe(&crate::catalog::Context::live(&host));
                let explanation = json!({
                    "id": control.spec.id,
                    "title": control.title,
                    "section": control.spec.section,
                    "profile": control.spec.min_profile.as_str(),
                    "summary": control.summary,
                    "rationale": control.rationale,
                    "tradeoff": control.tradeoff,
                    "mitigation": control.mitigation,
                    "state": resolution.state.map(|s| s.0),
                    "evidence": "fresh",
                    "reconstructed_check": false,
                    "note": "This is a fresh reading of the machine. It does not reconstruct an earlier check.",
                    "sources": control.sources.iter().map(|s| json!({
                        "url": s.url,
                        "claim": s.claim,
                        "reviewed": s.reviewed
                    })).collect::<Vec<_>>()
                });
                tool_success(serde_json::to_string_pretty(&explanation).unwrap_or_default())
            } else if let Some(spec) = crate::explain::find_residue(id) {
                let mut explanation = json!({
                    "kind": "residue_target",
                    "id": spec.id,
                    "title": spec.title,
                    "category": spec.category,
                    "risk": spec.risk,
                    "risk_label": spec.risk.display_label(),
                    "explicit_only": spec.explicit_only,
                    "description": spec.description,
                    "tradeoff": spec.trade_off,
                    "polite_retained": spec.polite_retained,
                    "requires_elevation": spec.requires_elevation,
                    "requires_risk_ack": spec.requires_risk_ack,
                    "reversibility": "irreversible"
                });
                if let Some(sync_warning) = &spec.sync_warning {
                    explanation["sync_warning"] = json!(sync_warning);
                }
                if let Some(native_handoff) = &spec.native_handoff {
                    explanation["native_handoff"] = json!(native_handoff);
                }
                tool_success(serde_json::to_string_pretty(&explanation).unwrap_or_default())
            } else {
                let suggestions = crate::explain::explain_suggestions(id);
                let err_msg = if suggestions.is_empty() {
                    format!("Control or cleanup target '{id}' not found.")
                } else {
                    format!(
                        "Control or cleanup target '{id}' not found. Did you mean: {}?",
                        suggestions.join(", ")
                    )
                };
                tool_error(err_msg)
            }
        }
        "privr_plan" => {
            let filter = optional_str(&arguments, "control")?;
            let section_filter = optional_str(&arguments, "section")?;
            let workload = optional_str(&arguments, "workload")?
                .map(parse_workload)
                .transpose()?;
            let max_friction = optional_str(&arguments, "max_friction")?
                .map(parse_max_friction)
                .transpose()?;
            let profile_str = optional_str(&arguments, "profile")?.unwrap_or("strict");
            let profile = parse_profile(profile_str)?;
            let loaded_policy = optional_str(&arguments, "policy")?
                .map(load_mcp_policy)
                .transpose()?;

            let discovered_host;
            let live_context;
            let (host, context) = if let Some(ctx) = check_context {
                (ctx.host, ctx)
            } else {
                discovered_host = crate::platform::discover();
                live_context = crate::catalog::Context::live(&discovered_host);
                (&discovered_host, &live_context)
            };
            let all_controls = crate::catalog::all();

            let recommended_ids: Option<std::collections::BTreeSet<String>> = workload.map(|w| {
                all_controls
                    .iter()
                    .filter(|c| {
                        crate::engine::recommend::is_control_recommended_for_workload(
                            &c.spec,
                            w,
                            max_friction,
                        )
                    })
                    .map(|c| c.spec.id.clone())
                    .collect()
            });

            let plan_profile = if let Some(pol) = &loaded_policy {
                pol.extends
            } else {
                profile
            };
            let today = crate::policy::today_iso();

            let mut planned = Vec::new();
            let mut unautomated_drift = 0;
            let mut managed_withheld = 0;
            let mut requires_elevation_drift = 0;
            let mut scope = crate::report::PlanScope::default();
            for c in &all_controls {
                if !control_selected(&c.spec.id, filter) {
                    continue;
                }
                if let Some(s) = section_filter
                    && !c.spec.section.eq_ignore_ascii_case(s)
                    && !c
                        .spec
                        .section
                        .to_ascii_lowercase()
                        .starts_with(&s.to_ascii_lowercase())
                {
                    continue;
                }
                let mut spec_clone = c.spec.clone();
                let override_opt = loaded_policy
                    .as_ref()
                    .and_then(|pol| pol.controls.get(&c.spec.id));
                crate::policy::apply_desired_override(&mut spec_clone, override_opt);
                let mode = if let Some(ov) = override_opt
                    && let Some(m) = ov.mode
                {
                    m
                } else if filter.is_some()
                    || recommended_ids
                        .as_ref()
                        .is_some_and(|recs| recs.contains(&c.spec.id))
                    || (recommended_ids.is_none() && c.spec.min_profile <= plan_profile)
                {
                    crate::engine::evaluate::Mode::Enforce
                } else {
                    crate::engine::evaluate::Mode::Ignore
                };
                let resolution = if mode == crate::engine::evaluate::Mode::Ignore
                    || spec_clone.applicability.resolve(host).applies
                        != crate::model::applicability::Applies::Yes
                {
                    crate::engine::evaluate::Resolution::skipped()
                } else {
                    c.observe(context)
                };

                let exception = if let Some(pol) = &loaded_policy {
                    if let Some(ex) = pol.exceptions.iter().find(|e| e.control == c.spec.id) {
                        if resolution.state.as_ref().map(|s| s.0.as_str()) == Some(&ex.accepted) {
                            ex.status(&today)
                        } else {
                            crate::model::outcome::Exception::None
                        }
                    } else {
                        crate::model::outcome::Exception::None
                    }
                } else {
                    crate::model::outcome::Exception::None
                };

                let eval = crate::engine::evaluate::evaluate(
                    &spec_clone,
                    mode,
                    &resolution,
                    host,
                    exception,
                );
                scope.record(&eval);
                if eval.outcome == crate::model::outcome::Outcome::Drift {
                    if eval.exception == crate::model::outcome::Exception::Active {
                        continue;
                    }
                    if eval.remediation == crate::model::outcome::Remediation::Automatic
                        && c.apply.is_some()
                    {
                        if c.spec.requires_elevation
                            && host.elevated == crate::model::host::Fact::Known(false)
                        {
                            requires_elevation_drift += 1;
                        }
                        let current_str = resolution
                            .state
                            .map(|s| s.0)
                            .unwrap_or_else(|| "drift".to_owned());
                        planned.push(json!({
                            "id": c.spec.id,
                            "title": c.title,
                            "section": c.spec.section,
                            "current": current_str,
                            "desired": spec_clone.desired.0,
                            "requires_elevation": c.spec.requires_elevation
                        }));
                    } else {
                        unautomated_drift += 1;
                        if crate::report::withheld_by_management(&eval) {
                            managed_withheld += 1;
                        }
                    }
                }
            }

            let profile_name = if let Some(pol) = &loaded_policy {
                format!("custom (extends {})", pol.extends)
            } else if let Some(w) = workload {
                format!("workload:{}", w.as_str())
            } else {
                profile.as_str().to_owned()
            };

            let verdict =
                crate::report::Verdict::for_plan(&scope.summary, planned.len(), unautomated_drift);
            let mut report = json!({
                "schema": 1,
                "complete": scope.summary.is_complete(),
                "status": verdict.status,
                "statement": verdict.statement,
                "next": verdict.next,
                "profile": profile_name,
                "workload": workload.map(|w| w.as_str()),
                "platform": host.platform.as_str(),
                "planned_changes": planned.len(),
                "evaluated": scope.summary.evaluated(),
                "could_not_be_established": scope.summary.concealed(),
                "unresolved_controls": scope.unresolved_controls,
                "unautomated_drift": unautomated_drift,
                "requires_elevation_drift": requires_elevation_drift,
                "changes": planned
            });
            if let Value::Object(fields) = &mut report {
                fields.extend(crate::report::management_fields(host, managed_withheld));
            }
            audit_tool_result(&report)
        }
        "privr_apply" => {
            if !allow_apply {
                return tool_error(
                    "Tool 'privr_apply' is not available. The server must be launched with --allow-apply.".to_owned(),
                );
            }
            let confirmed = optional_bool(&arguments, "yes")?.unwrap_or(false);
            if !confirmed {
                return tool_error(
                    "Confirmation required: 'yes': true must be provided to apply changes."
                        .to_owned(),
                );
            }
            let filter = optional_str(&arguments, "control")?;
            let section_filter = optional_str(&arguments, "section")?;
            let elevate = optional_bool(&arguments, "elevate")?.unwrap_or(false);
            let policy_arg = optional_str(&arguments, "policy")?;
            let inline_policy = policy_arg.is_some_and(is_inline_policy);
            let loaded_policy = policy_arg.map(load_mcp_policy).transpose()?;
            let accept_risk = optional_string_list(&arguments, "accept_risk")?;

            let profile_arg = optional_str(&arguments, "profile")?;
            let workload_arg = optional_str(&arguments, "workload")?;
            let has_profile_arg = profile_arg.is_some();
            let has_workload_arg = workload_arg.is_some();

            let workload = workload_arg.map(parse_workload).transpose()?;
            let max_friction = optional_str(&arguments, "max_friction")?
                .map(parse_max_friction)
                .transpose()?;

            let (workload, max_friction) =
                if !has_profile_arg && !has_workload_arg && loaded_policy.is_none() {
                    (Some(WorkloadPersona::General), max_friction)
                } else {
                    (workload, max_friction)
                };

            let profile_val = if let Some(pol) = &loaded_policy {
                pol.extends
            } else {
                parse_profile(profile_arg.unwrap_or("strict"))?
            };

            let discovered_host;
            let host = match check_context {
                Some(ctx) => ctx.host,
                None => {
                    discovered_host = crate::platform::discover();
                    &discovered_host
                }
            };
            let is_elevated = host.elevated == crate::model::host::Fact::Known(true);
            let default_context = crate::catalog::Context::live(host);
            let context = check_context.unwrap_or(&default_context);
            let all_controls = crate::catalog::all();

            let profile_name = if let Some(pol) = &loaded_policy {
                format!("custom (extends {})", pol.extends)
            } else if let Some(w) = workload {
                format!("workload:{}", w.as_str())
            } else {
                profile_val.as_str().to_owned()
            };

            let today = crate::policy::today_iso();

            let recommended_ids: Option<std::collections::BTreeSet<String>> = workload.map(|w| {
                all_controls
                    .iter()
                    .filter(|c| {
                        crate::engine::recommend::is_control_recommended_for_workload(
                            &c.spec,
                            w,
                            max_friction,
                        )
                    })
                    .map(|c| c.spec.id.clone())
                    .collect()
            });

            let requires_elevation = all_controls.iter().any(|c| {
                if !control_selected(&c.spec.id, filter) {
                    return false;
                }
                if let Some(s) = section_filter
                    && !c.spec.section.eq_ignore_ascii_case(s)
                    && !c
                        .spec
                        .section
                        .to_ascii_lowercase()
                        .starts_with(&s.to_ascii_lowercase())
                {
                    return false;
                }
                if !c.spec.requires_elevation || c.apply.is_none() {
                    return false;
                }
                let override_opt = loaded_policy
                    .as_ref()
                    .and_then(|pol| pol.controls.get(&c.spec.id));
                let mut spec_clone = c.spec.clone();
                crate::policy::apply_desired_override(&mut spec_clone, override_opt);
                let mode = if let Some(ov) = override_opt
                    && let Some(m) = ov.mode
                {
                    m
                } else if filter.is_some()
                    || recommended_ids
                        .as_ref()
                        .is_some_and(|recs| recs.contains(&c.spec.id))
                    || (recommended_ids.is_none() && c.spec.min_profile <= profile_val)
                {
                    crate::engine::evaluate::Mode::Enforce
                } else {
                    crate::engine::evaluate::Mode::Ignore
                };
                if mode == crate::engine::evaluate::Mode::Ignore
                    || spec_clone.applicability.resolve(host).applies
                        != crate::model::applicability::Applies::Yes
                {
                    return false;
                }
                let resolution = c.observe(context);
                let exception = if let Some(pol) = &loaded_policy {
                    if let Some(ex) = pol.exceptions.iter().find(|e| e.control == c.spec.id) {
                        if resolution.state.as_ref().map(|s| s.0.as_str()) == Some(&ex.accepted) {
                            ex.status(&today)
                        } else {
                            crate::model::outcome::Exception::None
                        }
                    } else {
                        crate::model::outcome::Exception::None
                    }
                } else {
                    crate::model::outcome::Exception::None
                };
                let eval = crate::engine::evaluate::evaluate(
                    &spec_clone,
                    mode,
                    &resolution,
                    host,
                    exception,
                );
                eval.outcome == crate::model::outcome::Outcome::Drift
                    && eval.exception != crate::model::outcome::Exception::Active
                    && eval.remediation == crate::model::outcome::Remediation::Automatic
            });

            let requests_elevation = elevate && !is_elevated && requires_elevation;
            if requests_elevation && inline_policy {
                return tool_error(
                    "Elevated apply does not support inline policies; write the custom policy to a file and pass its path as 'policy'."
                        .to_owned(),
                );
            }

            #[cfg(test)]
            assert!(
                check_context.is_none(),
                "recorded MCP apply tests must stop before elevation or journal creation"
            );

            let journal_root = match crate::journal::transactions_dir() {
                Ok(root) => root,
                Err(error) => return tool_error(error.to_string()),
            };

            if requests_elevation {
                let temp_file =
                    crate::platform::elevation::generate_elevated_output_path("privr-mcp-elev");

                let owned_args = build_elevated_mcp_apply_args(
                    workload,
                    max_friction,
                    policy_arg,
                    has_profile_arg.then_some(profile_val),
                    &accept_risk,
                    filter,
                    section_filter,
                );
                let child_args: Vec<&str> = owned_args.iter().map(String::as_str).collect();

                let res = crate::platform::elevation::run_elevated(&child_args, Some(&temp_file));
                let _ = std::fs::remove_file(&temp_file);

                match res {
                    crate::platform::elevation::ElevationResult::Success { exit_code, output } => {
                        if exit_code == 0 {
                            return tool_success(output);
                        }
                        return tool_error(format!(
                            "Elevated apply exited with code {exit_code}: {output}"
                        ));
                    }
                    crate::platform::elevation::ElevationResult::Cancelled => {
                        return tool_error("Elevation request was cancelled by user.".to_owned());
                    }
                    crate::platform::elevation::ElevationResult::Failed(e) => {
                        return tool_error(format!("Elevation failed: {e}"));
                    }
                }
            }

            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            let timestamp = crate::report::format_rfc3339_utc(std::time::SystemTime::now());
            let tx_id = format!("tx-{}-{}", now.as_nanos(), std::process::id());
            let mut journal = crate::journal::TransactionJournal {
                schema: crate::journal::JOURNAL_SCHEMA,
                cleanup: None,
                transaction_id: tx_id.clone(),
                timestamp: timestamp.clone(),
                platform: host.platform.as_str().to_owned(),
                profile: profile_name.clone(),
                operations: Vec::new(),
            };

            // Verify journal storage is writable before mutating system state.
            if let Err(e) = crate::journal::initialize_transaction(&journal_root, &journal) {
                return tool_error(format!("Failed to initialize transaction journal: {e}"));
            }

            let mut unautomated_drift = 0;
            let mut managed_withheld = 0;
            let mut requires_elevation_drift = 0;

            for c in &all_controls {
                if !control_selected(&c.spec.id, filter) {
                    continue;
                }
                if let Some(s) = section_filter
                    && !c.spec.section.eq_ignore_ascii_case(s)
                    && !c
                        .spec
                        .section
                        .to_ascii_lowercase()
                        .starts_with(&s.to_ascii_lowercase())
                {
                    continue;
                }
                let override_opt = loaded_policy
                    .as_ref()
                    .and_then(|pol| pol.controls.get(&c.spec.id));
                let mut spec_clone = c.spec.clone();
                crate::policy::apply_desired_override(&mut spec_clone, override_opt);
                let mode = if let Some(ov) = override_opt
                    && let Some(m) = ov.mode
                {
                    m
                } else if filter.is_some()
                    || recommended_ids
                        .as_ref()
                        .is_some_and(|recs| recs.contains(&c.spec.id))
                    || (recommended_ids.is_none() && c.spec.min_profile <= profile_val)
                {
                    crate::engine::evaluate::Mode::Enforce
                } else {
                    crate::engine::evaluate::Mode::Ignore
                };
                let resolution = if mode == crate::engine::evaluate::Mode::Ignore
                    || spec_clone.applicability.resolve(host).applies
                        != crate::model::applicability::Applies::Yes
                {
                    crate::engine::evaluate::Resolution::skipped()
                } else {
                    c.observe(context)
                };
                let exception = if let Some(pol) = &loaded_policy {
                    if let Some(ex) = pol.exceptions.iter().find(|e| e.control == c.spec.id) {
                        if resolution.state.as_ref().map(|s| s.0.as_str()) == Some(&ex.accepted) {
                            ex.status(&today)
                        } else {
                            crate::model::outcome::Exception::None
                        }
                    } else {
                        crate::model::outcome::Exception::None
                    }
                } else {
                    crate::model::outcome::Exception::None
                };
                let eval = crate::engine::evaluate::evaluate(
                    &spec_clone,
                    mode,
                    &resolution,
                    host,
                    exception,
                );
                if eval.outcome == crate::model::outcome::Outcome::Drift {
                    if eval.exception == crate::model::outcome::Exception::Active {
                        continue;
                    }
                    let is_risk_accepted =
                        accept_risk.iter().any(|r| r == "all" || r == &c.spec.id);
                    if c.spec.friction >= FrictionTier::Tier2WorkflowAltering && !is_risk_accepted {
                        unautomated_drift += 1;
                        continue;
                    }
                    if eval.remediation == crate::model::outcome::Remediation::Automatic
                        && c.apply.is_some()
                    {
                        match automatic_elevation_decision(c, &eval, is_elevated, filter.is_some())
                        {
                            ElevationDecision::Refuse => {
                                if journal.operations.is_empty()
                                    && let Ok(root) = crate::journal::transactions_dir()
                                {
                                    let _ =
                                        std::fs::remove_file(root.join(format!("{tx_id}.json")));
                                }
                                let how = if cfg!(windows) {
                                    "run privr as Administrator"
                                } else {
                                    "run privr with sudo"
                                };
                                return tool_error(format!(
                                    "Control '{}' requires administrative privileges ({how}).",
                                    c.spec.id
                                ));
                            }
                            ElevationDecision::Defer => {
                                requires_elevation_drift += 1;
                                continue;
                            }
                            ElevationDecision::NotRequired => {}
                        }

                        if let Err(e) = journal.apply_operation(
                            &c.spec.id,
                            crate::journal::save_transaction,
                            |prepare| c.apply_verified(context, prepare),
                        ) {
                            return tool_error(format!(
                                "Failed to apply {}: {e}. Applied {} prior changes (tx: {}).",
                                c.spec.id,
                                journal.operations.iter().filter(|op| op.verified).count(),
                                tx_id
                            ));
                        }
                    } else {
                        unautomated_drift += 1;
                        if crate::report::withheld_by_management(&eval) {
                            managed_withheld += 1;
                        }
                    }
                }
            }

            if journal.operations.is_empty()
                && let Ok(root) = crate::journal::transactions_dir()
            {
                let _ = std::fs::remove_file(root.join(format!("{tx_id}.json")));
            }

            let mut report = json!({
                "schema": 1,
                "profile": profile_name,
                "workload": workload.map(|w| w.as_str()),
                "platform": host.platform.as_str(),
                "transaction_id": if journal.operations.is_empty() { "" } else { &tx_id },
                "applied_changes": journal.operations.len(),
                "unautomated_drift": unautomated_drift,
                "requires_elevation_drift": requires_elevation_drift
            });
            if let Value::Object(fields) = &mut report {
                fields.extend(crate::report::management_fields(host, managed_withheld));
            }
            tool_success(serde_json::to_string_pretty(&report).unwrap_or_default())
        }
        "privr_rollback" => {
            if !allow_apply {
                return tool_error(
                    "Tool 'privr_rollback' is not available. The server must be launched with --allow-apply.".to_owned(),
                );
            }
            let confirmed = optional_bool(&arguments, "yes")?.unwrap_or(false);
            if !confirmed {
                return tool_error(
                    "Confirmation required: 'yes': true must be provided to rollback transaction."
                        .to_owned(),
                );
            }
            let tx_id = optional_str(&arguments, "transaction_id")?
                .ok_or((-32602, "Missing transaction_id".to_owned()))?;
            let section_filter = optional_str(&arguments, "section")?;

            if !crate::journal::is_valid_transaction_id(tx_id) {
                return tool_error(format!("Invalid transaction identifier '{tx_id}'."));
            }

            let journal = match crate::journal::load_transaction(tx_id) {
                Ok(j) => j,
                Err(e) => {
                    return tool_error(format!("Transaction '{tx_id}' not found: {e}"));
                }
            };

            if journal.operations.is_empty() {
                if journal.profile.starts_with("clean:") {
                    return tool_error(format!(
                        "Transaction '{tx_id}' is an irreversible residue clean and cannot be rolled back."
                    ));
                }
                return tool_error(format!(
                    "Transaction '{tx_id}' contains no operations to roll back."
                ));
            }

            let host = crate::platform::discover();
            if journal.platform != host.platform.as_str() {
                return tool_error(format!(
                    "Transaction '{tx_id}' was recorded on '{}' and cannot be rolled back on '{}'.",
                    journal.platform,
                    host.platform.as_str()
                ));
            }
            let context = crate::catalog::Context::live(&host);
            let all_controls = crate::catalog::all();

            let matching_ops: Vec<&crate::journal::OperationJournal> =
                if let Some(sec) = section_filter {
                    journal
                        .operations
                        .iter()
                        .filter(|op| {
                            all_controls
                                .iter()
                                .find(|c| c.spec.id == op.control_id)
                                .map(|c| {
                                    c.spec.section.eq_ignore_ascii_case(sec)
                                        || c.spec
                                            .section
                                            .to_ascii_lowercase()
                                            .starts_with(&sec.to_ascii_lowercase())
                                })
                                .unwrap_or(false)
                        })
                        .collect()
                } else {
                    journal.operations.iter().collect()
                };

            if matching_ops.is_empty()
                && let Some(sec) = section_filter
            {
                return tool_error(format!(
                    "No operations in transaction '{tx_id}' match section '{sec}'."
                ));
            }

            let mut restored = 0;

            for op in matching_ops.iter().rev() {
                if let Some(c) = all_controls
                    .iter()
                    .find(|item| item.spec.id == op.control_id)
                {
                    match c.rollback(&context, op) {
                        Some(Ok(changed)) => {
                            restored += usize::from(changed);
                        }
                        Some(Err(e)) => {
                            return tool_error(format!(
                                "Conflict during rollback of {}: {e}. Restored {} operations.",
                                c.spec.id, restored
                            ));
                        }
                        None => {}
                    }
                }
            }

            let mut report = json!({
                "schema": 1,
                "transaction_id": tx_id,
                "restored_changes": restored
            });
            if let Some(sec) = section_filter {
                report["section"] = json!(sec);
            }
            tool_success(serde_json::to_string_pretty(&report).unwrap_or_default())
        }
        "privr_recommend" => {
            let workload_str = optional_str(&arguments, "workload")?.unwrap_or("general");
            let workload = match workload_str.to_ascii_lowercase().as_str() {
                "general" => crate::model::posture::WorkloadPersona::General,
                "developer" => crate::model::posture::WorkloadPersona::Developer,
                "creative" => crate::model::posture::WorkloadPersona::Creative,
                "mobile" => crate::model::posture::WorkloadPersona::Mobile,
                "high-assurance" | "high_assurance" => {
                    crate::model::posture::WorkloadPersona::HighAssurance
                }
                other => {
                    return tool_error(format!(
                        "Invalid workload '{other}'; must be general, developer, creative, mobile, or high-assurance"
                    ));
                }
            };

            let max_friction = match optional_str(&arguments, "max_friction")? {
                Some(s) => match s.to_ascii_lowercase().as_str() {
                    "tier0-transparent" | "tier0" | "transparent" => {
                        Some(crate::model::posture::FrictionTier::Tier0Transparent)
                    }
                    "tier1-cosmetic" | "tier1" | "cosmetic" => {
                        Some(crate::model::posture::FrictionTier::Tier1Cosmetic)
                    }
                    "tier2-workflow-altering" | "tier2" | "workflow-altering" => {
                        Some(crate::model::posture::FrictionTier::Tier2WorkflowAltering)
                    }
                    "tier3-incompatible-or-tradeoff" | "tier3" | "incompatible" => {
                        Some(crate::model::posture::FrictionTier::Tier3IncompatibleOrTradeoff)
                    }
                    other => {
                        return tool_error(format!(
                            "Invalid max_friction '{other}'; must be tier0-transparent, tier1-cosmetic, tier2-workflow-altering, or tier3-incompatible-or-tradeoff"
                        ));
                    }
                },
                None => None,
            };

            let dimension = match optional_str(&arguments, "dimension")? {
                Some(s) => match s.to_ascii_lowercase().as_str() {
                    "behavioral-commercial" | "behavioral" => {
                        Some(crate::model::posture::PostureDimension::BehavioralCommercial)
                    }
                    "forensic-residue" | "forensic" => {
                        Some(crate::model::posture::PostureDimension::ForensicResidue)
                    }
                    "network-exposure" | "network" => {
                        Some(crate::model::posture::PostureDimension::NetworkExposure)
                    }
                    "diagnostic-crash" | "diagnostic" => {
                        Some(crate::model::posture::PostureDimension::DiagnosticCrash)
                    }
                    "ambient-sensor" | "ambient" => {
                        Some(crate::model::posture::PostureDimension::AmbientSensor)
                    }
                    other => {
                        return tool_error(format!(
                            "Invalid dimension '{other}'; must be behavioral-commercial, forensic-residue, network-exposure, diagnostic-crash, or ambient-sensor"
                        ));
                    }
                },
                None => None,
            };

            let host = crate::platform::discover();
            let context = crate::catalog::Context::live(&host);
            let all_controls = crate::catalog::all();
            let recommendations = crate::engine::recommend::generate_recommendations(
                &all_controls,
                &context,
                &host,
                workload,
                max_friction,
                dimension,
            );

            let report = json!({
                "schema": 1,
                "platform": host.platform.as_str(),
                "workload": workload.as_str(),
                "max_friction": max_friction.map(|f| f.as_str()),
                "dimension": dimension.map(|d| d.as_str()),
                "recommendations_count": recommendations.len(),
                "recommendations": recommendations
            });
            tool_success(serde_json::to_string_pretty(&report).unwrap_or_default())
        }
        "privr_simulate" => {
            let profile_str = optional_str(&arguments, "profile")?.unwrap_or("strict");
            let profile = parse_profile(profile_str)?;
            let control_filter = optional_str(&arguments, "control")?
                .map(|s| vec![s.to_owned()])
                .unwrap_or_default();
            let section_filter = optional_str(&arguments, "section")?
                .map(|s| vec![s.to_owned()])
                .unwrap_or_default();

            let loaded_policy = optional_str(&arguments, "policy")?
                .map(load_mcp_policy)
                .transpose()?;

            let host = crate::platform::discover();
            let context = crate::catalog::Context::live(&host);
            let all_controls = crate::catalog::all();
            let simulation = if let Some(pol) = &loaded_policy {
                crate::engine::simulate::simulate_with_policy(
                    &all_controls,
                    &context,
                    &host,
                    pol,
                    &control_filter,
                    &section_filter,
                )
            } else {
                crate::engine::simulate::simulate_profile(
                    &all_controls,
                    &context,
                    &host,
                    profile,
                    &control_filter,
                    &section_filter,
                )
            };

            let report = json!({
                "schema": 1,
                "platform": host.platform.as_str(),
                "profile": simulation.profile,
                "simulated_changes": simulation.simulated_changes,
                "unautomated_drift": simulation.unautomated_drift,
                "current_posture": simulation.current_posture,
                "simulated_posture": simulation.simulated_posture,
                "friction_breakdown": simulation.friction_breakdown,
                "pending_restart_required": simulation.pending_restart_required,
                "pending_signout_required": simulation.pending_signout_required,
                "simulated_control_ids": simulation.simulated_control_ids
            });
            tool_success(serde_json::to_string_pretty(&report).unwrap_or_default())
        }
        "privr_inspect" => {
            let scope_str = optional_str(&arguments, "scope")?.unwrap_or("");
            let scope = match scope_str {
                "firefox" => crate::Inspection::Firefox,
                "browsers" => crate::Inspection::Browsers,
                "workspace" => crate::Inspection::Workspace,
                "homebrew" => crate::Inspection::Homebrew,
                "packages" => crate::Inspection::Packages,
                "flatpak" => crate::Inspection::Flatpak,
                _ => {
                    return tool_error(
                        "Invalid or missing scope. Expected one of: firefox, browsers, workspace, homebrew, packages, flatpak."
                            .to_owned(),
                    );
                }
            };
            let report = crate::platform::inventory::inspect(scope);
            tool_success(serde_json::to_string_pretty(&report).unwrap_or_default())
        }
        "privr_profiles" => {
            use crate::model::profile::Profile;
            let action = optional_str(&arguments, "action")?.unwrap_or("list");
            match action {
                "list" => {
                    let controls = crate::catalog::all();
                    let entries: Vec<Value> =
                        [Profile::Baseline, Profile::Strict, Profile::Restrictive]
                            .into_iter()
                            .map(|p| {
                                let count =
                                    controls.iter().filter(|c| c.spec.min_profile <= p).count();
                                json!({
                                    "name": p.as_str(),
                                    "default": p == Profile::Strict,
                                    "controls": count,
                                })
                            })
                            .collect();
                    let payload = json!({
                        "schema": 1,
                        "platform": crate::model::host::Platform::current().as_str(),
                        "profiles": entries,
                    });
                    tool_success(serde_json::to_string_pretty(&payload).unwrap_or_default())
                }
                "show" => {
                    let name = optional_str(&arguments, "name")?.unwrap_or("");
                    let Ok(profile) = Profile::parse(name) else {
                        return tool_error(
                            "Invalid or missing profile name. Expected baseline, strict, or restrictive."
                                .to_owned(),
                        );
                    };
                    let controls: Vec<Value> = crate::catalog::all()
                        .into_iter()
                        .filter(|c| c.spec.min_profile <= profile)
                        .map(|c| {
                            json!({
                                "id": c.spec.id,
                                "title": c.title,
                                "section": c.spec.section,
                                "min_profile": c.spec.min_profile.as_str(),
                                "desired": c.spec.desired.0,
                            })
                        })
                        .collect();
                    let payload = json!({
                        "schema": 1,
                        "platform": crate::model::host::Platform::current().as_str(),
                        "profile": profile.as_str(),
                        "control_count": controls.len(),
                        "controls": controls,
                    });
                    tool_success(serde_json::to_string_pretty(&payload).unwrap_or_default())
                }
                "validate" => {
                    let Some(path_str) = optional_str(&arguments, "policy_file")? else {
                        return tool_error("Missing policy_file for action=validate.".to_owned());
                    };
                    let path = std::path::Path::new(path_str);
                    match crate::policy::CustomPolicy::from_file(path)
                        .and_then(|p| p.validate().map(|()| p))
                    {
                        Ok(policy) => {
                            let payload = json!({
                                "schema": 1,
                                "valid": true,
                                "extends": policy.extends,
                                "overrides": policy.controls.len(),
                                "exceptions": policy.exceptions.len(),
                            });
                            tool_success(serde_json::to_string_pretty(&payload).unwrap_or_default())
                        }
                        Err(err) => tool_error(format!("Invalid policy file: {err}")),
                    }
                }
                other => tool_error(format!(
                    "Unknown action '{other}'. Expected list, show, or validate."
                )),
            }
        }
        "privr_history" => {
            let purge = optional_bool(&arguments, "purge")?.unwrap_or(false);
            let yes = optional_bool(&arguments, "yes")?.unwrap_or(false);
            if purge {
                if !allow_apply {
                    return Err((
                        -32600,
                        "privr_history purge requires server launched with --allow-apply"
                            .to_owned(),
                    ));
                }
                if !yes {
                    return Err((
                        -32602,
                        "Explicit confirmation 'yes': true required to purge transaction history"
                            .to_owned(),
                    ));
                }
                match crate::journal::purge_transactions() {
                    Ok(count) => {
                        let res = json!({
                            "purged": count
                        });
                        tool_success(serde_json::to_string_pretty(&res).unwrap_or_default())
                    }
                    Err(e) => Err((-32603, format!("Failed to purge transaction history: {e}"))),
                }
            } else {
                match crate::journal::list_transactions() {
                    Ok(txs) => tool_success(serde_json::to_string_pretty(&txs).unwrap_or_default()),
                    Err(error) => tool_error(error.to_string()),
                }
            }
        }
        "privr_clean" => {
            clean_confirm::clean_tool(&arguments, allow_apply, elicitation, clean_host)
        }
        unknown => Err((-32601, format!("Unknown tool '{unknown}'"))),
    }
}

/// Whether a control ID is in scope for an optional `control` argument. The
/// selector matches an exact ID or whole dotted segments, as the CLI does, so
/// `w` selects nothing and `windows` selects every `windows.` control.
fn control_selected(id: &str, filter: Option<&str>) -> bool {
    filter.is_none_or(|selector| crate::model::id_selector_matches(id, selector))
}

/// Whether a `policy` argument is an inline policy rather than a file path.
fn is_inline_policy(arg: &str) -> bool {
    arg.trim_start().starts_with('{') || arg.contains("schema =")
}

/// Load a client-supplied `policy` argument: inline text or a local file.
///
/// Inline text belongs to the client, so its parse errors are returned as
/// they are. A file belongs to this machine: it is read only through
/// [`mcp_local_file`] and [`crate::policy::read_bounded_text`], and its parse
/// errors never repeat its content.
fn load_mcp_policy(arg: &str) -> Result<crate::policy::CustomPolicy, (i64, String)> {
    if is_inline_policy(arg) {
        return arg
            .parse::<crate::policy::CustomPolicy>()
            .map_err(|e| (-32602, e));
    }
    let content = read_mcp_file(arg, "policy file")?;
    content
        .parse::<crate::policy::CustomPolicy>()
        .map_err(|error| {
            (
                -32602,
                redacted_parse_error(
                    "policy file is not a valid privr policy (TOML or JSON)",
                    &error,
                ),
            )
        })
}

/// Load a client-supplied `compare` argument: inline JSON or a local file
/// (either a full schema 2/3 check report or a reduced `--save-baseline` file).
fn load_mcp_comparison(arg: &str) -> Result<crate::report::Report, (i64, String)> {
    let is_inline = arg.trim_start().starts_with('{');
    let content = if is_inline {
        arg.to_owned()
    } else {
        read_mcp_file(arg, "comparison report file")?
    };

    let parsed = crate::baseline::parse_comparison_input(&content).map_err(|err| {
        use crate::baseline::ComparisonLoadError;
        match err {
            ComparisonLoadError::UnsupportedReportSchema(schema) => (
                -32602,
                format!(
                    "Unsupported comparison report schema {schema} (expected schema {} or {})",
                    crate::report::MIN_COMPARE_SCHEMA,
                    crate::report::SCHEMA
                ),
            ),
            ComparisonLoadError::UnsupportedBaselineSchema(schema) => (
                -32602,
                format!(
                    "Unsupported comparison baseline schema {schema} (expected schema {})",
                    crate::baseline::BASELINE_SCHEMA
                ),
            ),
            ComparisonLoadError::MalformedJson { message, line } => {
                if is_inline {
                    (-32602, format!("Malformed comparison report JSON: {message}"))
                } else {
                    (
                        -32602,
                        format!(
                            "comparison report file is not a valid privr report or baseline (JSON) at line {line}"
                        ),
                    )
                }
            }
            ComparisonLoadError::InvalidBaseline { message, line } => {
                if is_inline {
                    (-32602, format!("Invalid comparison baseline JSON: {message}"))
                } else {
                    (
                        -32602,
                        format!(
                            "comparison report file is not a valid privr baseline (JSON) at line {line}"
                        ),
                    )
                }
            }
            ComparisonLoadError::InvalidReport { message, line } => {
                if is_inline {
                    (-32602, format!("Malformed comparison report JSON: {message}"))
                } else {
                    (
                        -32602,
                        format!(
                            "comparison report file is not a valid privr report (JSON) at line {line}"
                        ),
                    )
                }
            }
        }
    })?;
    Ok(parsed.report)
}

fn read_mcp_file(arg: &str, what: &str) -> Result<String, (i64, String)> {
    let path = mcp_local_file(arg).map_err(|e| (-32602, format!("{what} {e}")))?;
    crate::policy::read_bounded_text(&path, crate::policy::MAX_INPUT_FILE_BYTES)
        .map_err(|e| (-32602, format!("{what} {e}")))
}

/// Keep only the line number of a parse error about a local file.
///
/// Parser messages quote keys, values, and fragments of the input. A client
/// that names an arbitrary local file must not learn its content that way.
fn redacted_parse_error(summary: &str, error: &str) -> String {
    let line = error.find("line ").and_then(|start| {
        let digits: String = error[start + 5..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        digits.parse::<u64>().ok()
    });
    match line {
        Some(line) => format!("{summary} at line {line}"),
        None => summary.to_owned(),
    }
}

/// Accept a client-supplied file path only when it names a local regular
/// file.
///
/// An MCP client is a program, not the operator. It must not be able to
/// make privr open a network path (a UNC path sends the user's NTLM
/// credentials to the named host and breaks offline operation), a device
/// (`\\.\`, `\\?\`, `/dev/zero`), or a FIFO. The path must be absolute, must
/// not start with two separators, and on Windows must start with a drive
/// letter and pass through no symbolic link or junction, since one can point
/// at a share. Metadata is checked before anything is opened.
fn mcp_local_file(arg: &str) -> Result<std::path::PathBuf, String> {
    let bytes = arg.as_bytes();
    if bytes.len() >= 2 && matches!(bytes[0], b'\\' | b'/') && matches!(bytes[1], b'\\' | b'/') {
        return Err("must be a local path, not a network or device path".to_owned());
    }
    let path = std::path::Path::new(arg);
    if !path.is_absolute() {
        return Err("must be an absolute path".to_owned());
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        match path.components().next() {
            Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_)) => {}
            _ => return Err("must be a local path, not a network or device path".to_owned()),
        }
        let mut current = std::path::PathBuf::new();
        for component in path.components() {
            current.push(component);
            if matches!(component, Component::Prefix(_) | Component::RootDir) {
                continue;
            }
            let metadata = std::fs::symlink_metadata(&current).map_err(|e| e.to_string())?;
            if metadata.file_type().is_symlink() {
                return Err("must not pass through a symbolic link or junction".to_owned());
            }
        }
    }
    let metadata = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !metadata.is_file() {
        return Err("is not a regular file".to_owned());
    }
    Ok(path.to_path_buf())
}

fn filter_check_rows(report: &mut crate::report::Report, show_all: bool) {
    if !show_all {
        report
            .results
            .retain(|r| r.outcome != crate::model::outcome::Outcome::Pass);
    }
}

// Exercise the normal successful response shape without probing journal storage.
#[cfg(test)]
pub(crate) fn synthetic_check_result(mut report: crate::report::Report, show_all: bool) -> Value {
    filter_check_rows(&mut report, show_all);
    success_json(&json!(report)).unwrap()
}

fn audit_tool_result(report: &impl serde::Serialize) -> Result<Value, (i64, String)> {
    let mut report = serde_json::to_value(report).map_err(|e| (-32603, e.to_string()))?;
    if let Err(error) = crate::journal::transactions_dir() {
        report["journal_warning"] = json!(crate::journal::storage_warning(&error));
    }
    success_json(&report)
}

pub(crate) fn success_json(report: &Value) -> Result<Value, (i64, String)> {
    tool_success(serde_json::to_string_pretty(report).map_err(|e| (-32603, e.to_string()))?)
}

fn build_elevated_mcp_apply_args(
    workload: Option<WorkloadPersona>,
    max_friction: Option<FrictionTier>,
    policy: Option<&str>,
    profile: Option<Profile>,
    accept_risk: &[String],
    filter: Option<&str>,
    section_filter: Option<&str>,
) -> Vec<String> {
    let mut args = vec![
        "apply".to_owned(),
        "--yes".to_owned(),
        "--format".to_owned(),
        "json".to_owned(),
    ];
    if let Some(w) = workload {
        args.push("--workload".to_owned());
        let val = clap::ValueEnum::to_possible_value(&w)
            .map(|pv| pv.get_name().to_owned())
            .unwrap_or_else(|| w.as_str().to_owned());
        args.push(val);
    }
    if let Some(f) = max_friction {
        args.push("--max-friction".to_owned());
        let val = clap::ValueEnum::to_possible_value(&f)
            .map(|pv| pv.get_name().to_owned())
            .unwrap_or_else(|| f.as_str().to_owned());
        args.push(val);
    }
    if let Some(p_arg) = policy {
        args.push("--policy".to_owned());
        args.push(p_arg.to_owned());
    } else if let Some(prof) = profile {
        args.push("--profile".to_owned());
        let val = clap::ValueEnum::to_possible_value(&prof)
            .map(|pv| pv.get_name().to_owned())
            .unwrap_or_else(|| prof.as_str().to_owned());
        args.push(val);
    }
    for r in accept_risk {
        args.push("--accept-risk".to_owned());
        args.push(r.clone());
    }
    if let Some(f) = filter {
        args.push("--control".to_owned());
        args.push(f.to_owned());
    }
    if let Some(s) = section_filter {
        args.push("--section".to_owned());
        args.push(s.to_owned());
    }
    args
}

fn optional_str<'a>(arguments: &'a Value, key: &str) -> Result<Option<&'a str>, (i64, String)> {
    match arguments.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err((-32602, format!("Argument '{key}' must be a string"))),
    }
}

fn optional_bool(arguments: &Value, key: &str) -> Result<Option<bool>, (i64, String)> {
    match arguments.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err((-32602, format!("Argument '{key}' must be a boolean"))),
    }
}

fn optional_string_list(arguments: &Value, key: &str) -> Result<Vec<String>, (i64, String)> {
    Ok(optional_str(arguments, key)?
        .map(|s| s.split(',').map(|item| item.trim().to_owned()).collect())
        .unwrap_or_default())
}

fn tool_success(text: String) -> Result<Value, (i64, String)> {
    Ok(json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": false
    }))
}

fn tool_error(text: String) -> Result<Value, (i64, String)> {
    Ok(json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": true
    }))
}

fn parse_profile(p: &str) -> Result<Profile, (i64, String)> {
    match p.to_ascii_lowercase().as_str() {
        "baseline" => Ok(Profile::Baseline),
        "strict" => Ok(Profile::Strict),
        "restrictive" => Ok(Profile::Restrictive),
        other => Err((
            -32602,
            format!("Invalid profile '{other}'; must be baseline, strict, or restrictive"),
        )),
    }
}

fn parse_workload(s: &str) -> Result<crate::model::posture::WorkloadPersona, (i64, String)> {
    match s.to_ascii_lowercase().as_str() {
        "general" => Ok(crate::model::posture::WorkloadPersona::General),
        "developer" => Ok(crate::model::posture::WorkloadPersona::Developer),
        "creative" => Ok(crate::model::posture::WorkloadPersona::Creative),
        "mobile" => Ok(crate::model::posture::WorkloadPersona::Mobile),
        "high-assurance" | "high_assurance" => {
            Ok(crate::model::posture::WorkloadPersona::HighAssurance)
        }
        other => Err((
            -32602,
            format!(
                "Invalid workload '{other}'; must be general, developer, creative, mobile, or high-assurance"
            ),
        )),
    }
}

fn parse_max_friction(s: &str) -> Result<crate::model::posture::FrictionTier, (i64, String)> {
    match s.to_ascii_lowercase().as_str() {
        "tier0-transparent" | "tier0" | "transparent" => {
            Ok(crate::model::posture::FrictionTier::Tier0Transparent)
        }
        "tier1-cosmetic" | "tier1" | "cosmetic" => {
            Ok(crate::model::posture::FrictionTier::Tier1Cosmetic)
        }
        "tier2-workflow-altering" | "tier2" | "workflow-altering" => {
            Ok(crate::model::posture::FrictionTier::Tier2WorkflowAltering)
        }
        "tier3-incompatible-or-tradeoff" | "tier3" | "incompatible" => {
            Ok(crate::model::posture::FrictionTier::Tier3IncompatibleOrTradeoff)
        }
        other => Err((
            -32602,
            format!(
                "Invalid max_friction '{other}'; must be tier0-transparent, tier1-cosmetic, tier2-workflow-altering, or tier3-incompatible-or-tradeoff"
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handle_message(req: &Value, allow_apply: bool, err: &mut impl Write) -> Option<Value> {
        let params = &req["params"];
        let confirmed_mutation = allow_apply
            && ((matches!(
                params["name"].as_str(),
                Some("privr_apply" | "privr_rollback")
            ) && params["arguments"]["yes"] == true)
                || (params["name"].as_str() == Some("privr_history")
                    && params["arguments"]["purge"] == true
                    && params["arguments"]["yes"] == true)
                || (params["name"].as_str() == Some("privr_clean")
                    && params["arguments"]["dry_run"] == false
                    && (params["arguments"]["yes"] == true
                        || params.get("inputResponses").is_some())));
        assert!(
            !confirmed_mutation,
            "unit tests must not execute confirmed live mutations"
        );
        super::handle_message(req, allow_apply, err)
    }

    #[test]
    #[should_panic(expected = "unit tests must not execute confirmed live mutations")]
    fn test_dispatch_refuses_a_confirmed_live_mutation_before_host_access() {
        let request = json!({"method":"tools/call", "params":{"name":"privr_apply", "arguments":{"yes":true}}});
        let _ = handle_message(&request, true, &mut Vec::new());
    }

    #[test]
    #[should_panic(expected = "unit tests must not execute confirmed live mutations")]
    fn test_dispatch_refuses_a_confirmed_live_rollback_before_host_access() {
        let request = json!({"method":"tools/call", "params":{"name":"privr_rollback", "arguments":{"yes":true, "transaction_id":"tx-fake"}}});
        let _ = handle_message(&request, true, &mut Vec::new());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue18_mcp_file_only_storage_is_successful_but_unknown() {
        use crate::platform::linux::systemd::ConfigurationFamily;
        for (family, selector, bytes) in [
            (
                ConfigurationFamily::Coredump,
                "systemd.coredump",
                b"[Coredump]\nStorage=none\n".as_slice(),
            ),
            (
                ConfigurationFamily::Journald,
                "systemd.journald",
                b"[Journal]\nStorage=volatile\n".as_slice(),
            ),
        ] {
            let host = crate::test_context::host("arch", "hyprland");
            let reader = crate::test_context::configuration_reader(family, bytes);
            let context = crate::test_context::context(&host, &reader);
            let (response, report) =
                recorded_check(json!({"control":selector,"all":true}), &context);
            assert_eq!(response["result"]["isError"], false);
            assert_eq!(report["complete"], false);
            assert_eq!(report["summary"]["unknown"], 1);
            assert_eq!(report["summary"]["pass"], 0);
            assert!(report["results"][0]["note"].as_str().unwrap().contains(
                if family == ConfigurationFamily::Coredump {
                    "temporary writes"
                } else {
                    "existing history"
                }
            ));
            assert!(
                report["results"][0]["note"]
                    .as_str()
                    .unwrap()
                    .contains("Loaded storage is unverified")
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn recorded_check(arguments: Value, context: &crate::catalog::Context) -> (Value, Value) {
        let request = json!({"jsonrpc":"2.0","id":42,"method":"tools/call", "params":{"name":"privr_check","arguments":arguments}});
        let input = format!("{request}\n");
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_stdio_with_check_context(
                false,
                input.as_bytes(),
                &mut out,
                &mut err,
                Some(context)
            ),
            0
        );
        let response: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(response["id"], 42);
        assert!(response.get("error").is_none(), "{response}");
        assert_eq!(response["result"]["isError"], false);
        let report =
            serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        (response, report)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn plan_reports_recorded_evidence_completeness() {
        let host = crate::test_context::host("arch", "hyprland");
        let reader = crate::test_context::reader([]);
        let context = crate::test_context::context(&host, &reader);
        let args = json!({
            "name": "privr_plan",
            "arguments": {"control": "freedesktop.thumbnails.caching"}
        });
        let response = super::handle_tools_call_with_check_context(
            Some(&args),
            false,
            &mut Vec::new(),
            Some(&context),
        )
        .unwrap();
        let report: Value =
            serde_json::from_str(response["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(report["schema"], 1);
        assert_eq!(report["planned_changes"], 0);
        assert_eq!(report["evaluated"], 0);
        assert_eq!(report["could_not_be_established"], 1);
        assert_eq!(report["complete"], false);
        assert_eq!(
            report["unresolved_controls"],
            json!(["freedesktop.thumbnails.caching"])
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_analytics_mcp_retains_unknown_and_incomplete_scope() {
        let host = crate::model::host::HostFacts::unknown(crate::model::host::Platform::Macos);
        let context = crate::catalog::Context { host: &host };
        let (_, report) = recorded_check(
            json!({"control":"macos.analytics.share-mac", "all":true}),
            &context,
        );
        assert_eq!(report["complete"], false);
        assert_eq!(report["summary"]["unknown"], 1);
        assert_eq!(report["summary"]["pass"], 0);
        assert_eq!(report["results"][0]["management_source"], "unknown");
        assert!(
            report["results"][0]["note"]
                .as_str()
                .unwrap()
                .contains("unverified")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue19_mcp_selected_scope_is_aggregated_before_presentation() {
        let host = crate::test_context::host("debian", "hyprland");
        let reader = crate::test_context::reader(crate::test_context::fstrim_enabled());
        let context = crate::test_context::context(&host, &reader);
        let (_, report) = recorded_check(
            json!({"section":"SyStEmD","all":true,"profile":"baseline"}),
            &context,
        );
        assert_eq!(report["results"].as_array().unwrap().len(), 5);
        assert_eq!(report["summary"]["pass"], 0);
        assert_eq!(report["summary"]["not_selected"], 3);
        assert_eq!(report["complete"], false);
        assert_eq!(report["carried"], 17);
        assert!(reader.requested().is_empty());

        let (_, shown) = recorded_check(
            json!({"control":"systemd.fstrim", "all":true, "profile":"baseline"}),
            &context,
        );
        let (_, hidden) = recorded_check(
            json!({"control":"systemd.fstrim", "all":false, "profile":"baseline"}),
            &context,
        );
        assert_eq!(shown["summary"]["pass"], 1);
        assert_eq!(shown["summary"], hidden["summary"]);
        assert_eq!(shown["complete"], true);
        assert_eq!(hidden["complete"], true);
        assert_eq!(shown["results"].as_array().unwrap().len(), 1);
        assert!(hidden["results"].as_array().unwrap().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn issue19_mcp_explicit_control_enforces_and_empty_scopes_stay_incomplete() {
        use crate::platform::linux::systemd::ConfigurationFamily;
        let host = crate::test_context::host("arch", "hyprland");
        let reader = crate::test_context::configuration_reader(
            ConfigurationFamily::Coredump,
            b"[Coredump]\nStorage=none\n",
        );
        let context = crate::test_context::context(&host, &reader);
        for (arguments, rows, not_applicable, not_selected) in [
            (json!({"all":true,"profile":"baseline"}), 17, 7, 7),
            (
                json!({"control":"missing","all":true,"profile":"baseline"}),
                0,
                0,
                0,
            ),
            (
                json!({"section":"UbU","all":true,"profile":"baseline"}),
                2,
                2,
                0,
            ),
            (
                json!({"control":"systemd", "section":"ubuntu","all":true,"profile":"baseline"}),
                0,
                0,
                0,
            ),
            (
                json!({"control":"Systemd","all":true,"profile":"baseline"}),
                0,
                0,
                0,
            ),
        ] {
            let (_, report) = recorded_check(arguments, &context);
            assert_eq!(report["results"].as_array().unwrap().len(), rows);
            assert_eq!(report["summary"]["not_applicable"], not_applicable);
            assert_eq!(report["summary"]["not_selected"], not_selected);
            assert_eq!(report["complete"], false);
            assert_eq!(report["carried"], 17);
        }
        assert!(reader.requested().is_empty());
        assert!(reader.requested_configurations().is_empty());
        let (_, report) =
            recorded_check(json!({"control":"systemd.coredump","all":true}), &context);
        assert_eq!(report["summary"]["pass"], 0);
        assert_eq!(report["summary"]["unknown"], 1);
        assert!(
            report["results"][0]["note"]
                .as_str()
                .unwrap()
                .contains("Storage=none")
        );
        assert_eq!(report["summary"]["not_selected"], 0);
        assert_eq!(report["complete"], false);
        assert!(reader.requested().is_empty());
        assert_eq!(
            reader.requested_configurations(),
            vec![ConfigurationFamily::Coredump]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mcp_check_matches_the_shared_report_for_the_same_recording() {
        use crate::platform::linux::evidence::Target;
        let host = crate::test_context::host("fedora", "hyprland");
        let reader = crate::test_context::reader([(
            Target::FedoraAbrt,
            crate::test_context::text(b"AutoreportingEnabled = yes\n# /home/secret-user\n"),
        )]);
        let context = crate::test_context::context(&host, &reader);
        let report = crate::report::Report::build_with_context(
            &context,
            Some("baseline"),
            None,
            &["fedora".to_owned()],
            &[],
        );
        let (_, mcp) = recorded_check(
            json!({"control": "fedora", "all": true, "profile": "baseline"}),
            &context,
        );
        let cli: Value = serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
        let mut mcp_no_ts = mcp.clone();
        let mut cli_no_ts = cli.clone();
        mcp_no_ts["timestamp"] = Value::Null;
        cli_no_ts["timestamp"] = Value::Null;
        assert_eq!(mcp_no_ts, cli_no_ts);
        assert!(mcp["timestamp"].is_string());
        assert!(cli["timestamp"].is_string());
        assert_eq!(mcp["schema"], crate::report::SCHEMA);
        assert_eq!(mcp["complete"], true);
        assert_eq!(mcp["status"], "drift");
        assert!(mcp["statement"].is_string());
        assert!(mcp["next"].is_string());
        assert_eq!(mcp["results"][0]["observed"], "enabled");
        assert_eq!(mcp["results"][0]["policy_mode"], "enforce");
        assert!(mcp["results"][0]["confident"].as_bool().unwrap());
        let rendered = mcp.to_string();
        assert!(!rendered.contains("/home/secret-user"));
        assert!(!rendered.contains("PARTICIPATE"));
    }

    #[test]
    fn initialize_returns_protocol_version_and_tools_capability() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05"
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&req, false, &mut err).expect("response");
        assert_eq!(resp["id"], 1);
        assert_eq!(resp["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(resp["result"]["serverInfo"]["name"], SERVER_NAME);
    }

    #[test]
    fn modern_stdio_dispatches_by_request_without_resetting_legacy_version() {
        let meta = json!({VERSION_KEY: MODERN_PROTOCOL_VERSION, CAPABILITIES_KEY: {}});
        let messages = [
            json!({"jsonrpc":"2.0", "id":1, "method":"initialize", "params":{"protocolVersion":PROTOCOL_VERSION}}),
            json!({"jsonrpc":"2.0", "id":2, "method":"server/discover", "params":{"_meta":meta}}),
            json!({"jsonrpc":"2.0", "id":3, "method":"tools/list", "params":{"_meta":meta}}),
            json!({"jsonrpc":"2.0", "id":4, "method":"tools/list"}),
            json!({"jsonrpc":"2.0", "id":5, "method":"tools/call", "params":{"_meta":{
                VERSION_KEY:"2099-01-01", CAPABILITIES_KEY:{}
            }, "name":"privr_check"}}),
            json!({"jsonrpc":"2.0", "id":6, "method":"ping", "params":{"_meta":{
                VERSION_KEY:MODERN_PROTOCOL_VERSION
            }}}),
            json!({"jsonrpc":"2.0", "id":7, "method":"tools/call", "params":{"_meta":meta,
                "name":"privr_check", "arguments":{"profile":"invalid"}
            }}),
        ];
        let input = messages
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        let mut output = Vec::new();
        assert_eq!(
            super::run_stdio(false, input.as_bytes(), &mut output, Vec::new()),
            0
        );
        let output = String::from_utf8(output).unwrap();
        let replies: Vec<Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(replies.len(), messages.len());
        assert_eq!(replies[0]["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(
            replies[1]["result"]["supportedVersions"],
            json!([MODERN_PROTOCOL_VERSION])
        );
        assert_eq!(replies[1]["result"]["resultType"], "complete");
        assert_eq!(replies[2]["result"]["cacheScope"], "private");
        assert_eq!(replies[2]["result"]["ttlMs"], 0);
        assert!(replies[2]["result"]["tools"][0]["annotations"].is_object());
        assert!(replies[3]["result"].get("resultType").is_none());
        assert!(
            replies[3]["result"]["tools"][0]
                .get("annotations")
                .is_none()
        );
        assert_eq!(replies[4]["error"]["code"], -32022);
        assert_eq!(replies[4]["error"]["data"]["requested"], "2099-01-01");
        assert_eq!(replies[5]["error"]["code"], -32602);
        assert_eq!(replies[6]["result"]["resultType"], "complete");
        assert_eq!(replies[6]["result"]["isError"], true);
    }

    #[test]
    fn stdio_discovery_uses_negotiated_version_and_launch_mode() {
        for (requested, selected) in [
            (PROTOCOL_VERSION, PROTOCOL_VERSION),
            (ANNOTATED_PROTOCOL_VERSION, ANNOTATED_PROTOCOL_VERSION),
            ("2099-01-01", ANNOTATED_PROTOCOL_VERSION),
        ] {
            for allow_apply in [false, true] {
                let input = format!(
                    "{}\n{}\n",
                    json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":requested}}),
                    json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
                );
                let mut out = Vec::new();
                assert_eq!(
                    run_stdio(allow_apply, input.as_bytes(), &mut out, Vec::new()),
                    0
                );
                let messages: Vec<Value> = String::from_utf8(out)
                    .unwrap()
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect();
                assert_eq!(messages[0]["result"]["protocolVersion"], selected);
                let tools = messages[1]["result"]["tools"].as_array().unwrap();
                assert_eq!(tools.len(), if allow_apply { 14 } else { 12 });
                for tool in tools {
                    if selected == PROTOCOL_VERSION {
                        assert!(tool.get("annotations").is_none());
                        continue;
                    }
                    let read_only = match tool["name"].as_str().unwrap() {
                        "privr_doctor" | "privr_apply" | "privr_rollback" => false,
                        "privr_clean" | "privr_history" => !allow_apply,
                        _ => true,
                    };
                    assert_eq!(
                        tool["annotations"],
                        json!({
                            "readOnlyHint": read_only, "destructiveHint": !read_only,
                            "idempotentHint": read_only, "openWorldHint": false,
                        })
                    );
                }
            }
        }
    }

    #[test]
    fn skill_lists_the_tools_for_each_launch_mode() {
        let skill = include_str!("../skills/privr/SKILL.md");
        let (normal, _) = skill.split_once("### Additional tools").unwrap();
        for allow_apply in [false, true] {
            let listed = if allow_apply { skill } else { normal };
            let mut expected: Vec<_> = listed
                .lines()
                .filter_map(|line| line.strip_prefix("- `privr_"))
                .map(|name| format!("privr_{}", name.split_once('`').unwrap().0))
                .collect();
            expected.sort();
            let tools = handle_tools_list(allow_apply);
            let mut actual: Vec<_> = tools["tools"]
                .as_array()
                .unwrap()
                .iter()
                .map(|tool| tool["name"].as_str().unwrap())
                .collect();
            actual.sort();
            assert_eq!(expected, actual);
        }
    }

    #[test]
    fn tools_list_hides_mutating_tools_when_disallowed() {
        let tools = handle_tools_list(false);
        let list = tools["tools"].as_array().expect("tools array");
        let names: Vec<&str> = list
            .iter()
            .map(|t| t["name"].as_str().expect("name"))
            .collect();
        assert!(names.contains(&"privr_status"));
        assert!(names.contains(&"privr_doctor"));
        assert!(names.contains(&"privr_catalog"));
        assert!(names.contains(&"privr_check"));
        assert!(names.contains(&"privr_explain"));
        assert!(names.contains(&"privr_plan"));
        assert!(names.contains(&"privr_inspect"));
        assert!(names.contains(&"privr_profiles"));
        assert!(!names.contains(&"privr_apply"));
        assert!(!names.contains(&"privr_rollback"));
    }

    #[test]
    fn privr_inspect_and_profiles_work_read_only() {
        let call = |name: &str, args: Value| {
            let params = json!({"name": name, "arguments": args});
            handle_tools_call(
                Some(&params),
                false,
                None,
                false,
                &clean_confirm::LiveCleanHost,
            )
            .unwrap()
        };

        let inspect_res = call("privr_inspect", json!({"scope": "flatpak"}));
        assert_eq!(inspect_res["isError"], false);
        let inspect_json: Value =
            serde_json::from_str(inspect_res["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(inspect_json["schema"], 1);

        let bad_scope = call("privr_inspect", json!({"scope": "invalid"}));
        assert_eq!(bad_scope["isError"], true);

        let list_res = call("privr_profiles", json!({"action": "list"}));
        assert_eq!(list_res["isError"], false);
        let list_json: Value =
            serde_json::from_str(list_res["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(list_json["profiles"].as_array().unwrap().len(), 3);

        let show_res = call(
            "privr_profiles",
            json!({"action": "show", "name": "strict"}),
        );
        assert_eq!(show_res["isError"], false);
        let show_json: Value =
            serde_json::from_str(show_res["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(show_json["profile"], "strict");

        let bad_show = call(
            "privr_profiles",
            json!({"action": "show", "name": "nonexistent"}),
        );
        assert_eq!(bad_show["isError"], true);
    }

    #[test]
    fn tools_list_exposes_mutating_tools_when_allowed() {
        let tools = handle_tools_list(true);
        let list = tools["tools"].as_array().expect("tools array");
        let names: Vec<&str> = list
            .iter()
            .map(|t| t["name"].as_str().expect("name"))
            .collect();
        assert!(names.contains(&"privr_apply"));
        assert!(names.contains(&"privr_rollback"));
        let apply_tool = list
            .iter()
            .find(|t| t["name"] == "privr_apply")
            .expect("apply tool");
        assert!(apply_tool["inputSchema"]["properties"]["elevate"].is_object());
    }

    #[test]
    fn explain_tool_returns_structured_sources_and_rationale() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {
                "name": "privr_catalog",
                "arguments": {
                    "query": "thumbnail"
                }
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&req, false, &mut err).expect("response");
        assert_eq!(resp["id"], 42);
        let content_text = resp["result"]["content"][0]["text"].as_str().expect("text");
        assert!(content_text.contains("thumbnail"));
    }

    #[test]
    fn privr_status_returns_facts() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "privr_status"
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&req, false, &mut err).expect("response");
        assert_eq!(resp["id"], 2);
        let text = resp["result"]["content"][0]["text"].as_str().expect("text");
        assert!(text.contains("platform"));
    }

    #[test]
    fn privr_doctor_returns_health_report() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "privr_doctor"
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&req, false, &mut err).expect("response");
        assert_eq!(resp["id"], 10);
        let text = resp["result"]["content"][0]["text"].as_str().expect("text");
        assert!(text.contains("\"healthy\": true"));
        assert!(text.contains("\"storage\""));
    }

    #[test]
    fn privr_check_evaluates_profiles() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "privr_check",
                "arguments": {
                    "profile": "baseline",
                    "all": true
                }
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&req, false, &mut err).expect("response");
        assert_eq!(resp["id"], 3);
        let text = resp["result"]["content"][0]["text"].as_str().expect("text");
        assert!(text.contains("results"));
    }

    #[test]
    fn privr_explain_is_a_fresh_read() {
        let id = if cfg!(windows) {
            "windows.advertising.id"
        } else if cfg!(target_os = "macos") {
            "macos.analytics.share-mac"
        } else {
            "debian.popularity-contest.participation"
        };
        let req = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "privr_explain",
                "arguments": { "id": id }
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&req, false, &mut err).expect("response");
        let text = resp["result"]["content"][0]["text"].as_str().expect("text");
        let value: Value = serde_json::from_str(text).expect("explain json");
        assert_eq!(value["evidence"], "fresh");
        assert_eq!(value["reconstructed_check"], false);
        assert!(
            value["note"]
                .as_str()
                .unwrap()
                .contains("does not reconstruct an earlier check")
        );
    }

    #[test]
    fn privr_explain_handles_unknown_id() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "privr_explain",
                "arguments": {
                    "id": "completely.unknown.control"
                }
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&req, false, &mut err).expect("response");
        assert_eq!(resp["id"], 4);
        assert_eq!(resp["result"]["isError"], true);
    }

    #[test]
    fn privr_explain_returns_structured_residue_target_and_suggests_near_misses() {
        let target_id = if cfg!(windows) {
            "windows.residue.temp"
        } else if cfg!(target_os = "macos") {
            "browser.residue.safari-cache"
        } else {
            "linux.residue.thumbnails"
        };
        let req = json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": {
                "name": "privr_explain",
                "arguments": { "id": target_id }
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&req, false, &mut err).expect("response");
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"].as_str().expect("text");
        let value: Value = serde_json::from_str(text).expect("residue explain json");
        assert_eq!(value["kind"], "residue_target");
        assert_eq!(value["id"], target_id);
        assert!(value["title"].is_string());
        assert!(value["category"].is_string());
        assert!(value["description"].is_string());
        assert!(value["tradeoff"].is_string());
        assert!(value["polite_retained"].is_boolean());
        assert!(value["requires_elevation"].is_boolean());
        assert!(value["requires_risk_ack"].is_boolean());
        assert_eq!(value["reversibility"], "irreversible");

        let near_miss = &target_id[..target_id.len() - 2];
        let req = json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {
                "name": "privr_explain",
                "arguments": { "id": near_miss }
            }
        });
        let resp = handle_message(&req, false, &mut err).expect("response");
        assert_eq!(resp["result"]["isError"], true);
        let msg = resp["result"]["content"][0]["text"].as_str().expect("text");
        assert!(msg.contains(target_id), "missing suggestion in: {msg}");
    }

    #[test]
    fn privr_plan_returns_change_set() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "privr_plan",
                "arguments": {
                    "profile": "strict"
                }
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&req, false, &mut err).expect("response");
        assert_eq!(resp["id"], 5);
        let text = resp["result"]["content"][0]["text"].as_str().expect("text");
        assert!(text.contains("planned_changes"));
    }

    #[test]
    fn control_filters_match_whole_dotted_segments_like_the_cli() {
        assert!(control_selected("windows.browser.edge", None));
        assert!(control_selected(
            "windows.browser.edge",
            Some("windows.browser.edge")
        ));
        assert!(control_selected("windows.browser.edge", Some("windows")));
        assert!(control_selected(
            "windows.browser.edge",
            Some("windows.browser.")
        ));
        for selector in ["w", "win", "windows.brow", "windows.browser.ed", "", "."] {
            assert!(
                !control_selected("windows.browser.edge", Some(selector)),
                "{selector}"
            );
        }
    }

    #[test]
    fn privr_plan_partial_segment_selectors_select_nothing() {
        let ids: Vec<String> = crate::catalog::all()
            .iter()
            .map(|c| c.spec.id.clone())
            .collect();
        let first = ids[0].split('.').next().unwrap();
        let partial = &first[..first.len() - 1];
        assert!(
            ids.iter().all(|id| id.split('.').next() != Some(partial)),
            "precondition: '{partial}' is not a whole segment"
        );
        for selector in [&first[..1], partial] {
            let req = json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "privr_plan", "arguments": {"control": selector}}
            });
            let resp = handle_message(&req, false, &mut Vec::new()).expect("response");
            assert_eq!(resp["result"]["isError"], false, "{resp}");
            let report: Value = serde_json::from_str(tool_text(&resp)).expect("plan json");
            assert_eq!(report["planned_changes"], 0, "{selector}: {report}");
            assert_eq!(report["evaluated"], 0, "{selector}: {report}");
            assert_eq!(
                report["could_not_be_established"], 0,
                "{selector}: {report}"
            );
            assert_eq!(report["changes"], json!([]), "{selector}");
        }
    }

    #[test]
    fn privr_apply_requires_allow_apply_and_confirmation() {
        // Disallowed
        let req = json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "privr_apply",
                "arguments": { "yes": true }
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&req, false, &mut err).expect("response");
        assert_eq!(resp["result"]["isError"], true);

        // Allowed but unconfirmed
        let req_unconfirmed = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "privr_apply",
                "arguments": { "yes": false }
            }
        });
        let resp2 = handle_message(&req_unconfirmed, true, &mut err).expect("response");
        assert_eq!(resp2["result"]["isError"], true);
    }

    #[test]
    fn privr_rollback_requires_allow_apply_and_confirmation() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "privr_rollback",
                "arguments": { "transaction_id": "tx-fake", "yes": true }
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&req, false, &mut err).expect("response");
        assert_eq!(resp["result"]["isError"], true);

        // Unconfirmed
        let req_unconfirmed = json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "privr_rollback",
                "arguments": { "transaction_id": "tx-fake", "yes": false }
            }
        });
        let resp2 = handle_message(&req_unconfirmed, true, &mut err).expect("response");
        assert_eq!(resp2["result"]["isError"], true);

        let text = resp2["result"]["content"][0]["text"]
            .as_str()
            .expect("confirmation error");
        assert!(text.contains("Confirmation required"));
        // Missing transactions are covered by isolated journal tests.
    }

    #[test]
    fn unknown_tool_returns_error() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "unknown_tool_name"
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&req, false, &mut err).expect("response");
        assert!(resp["error"].is_object());
    }

    #[test]
    fn protocol_notifications_and_methods() {
        let mut err = Vec::new();
        // ping
        let ping_req = json!({ "jsonrpc": "2.0", "id": 11, "method": "ping" });
        let resp = handle_message(&ping_req, false, &mut err).expect("response");
        assert_eq!(resp["result"], json!({}));

        // resources & prompts
        let res_req = json!({ "jsonrpc": "2.0", "id": 12, "method": "resources/list" });
        let resp_res = handle_message(&res_req, false, &mut err).expect("response");
        assert!(resp_res["result"]["resources"].is_array());

        let prompt_req = json!({ "jsonrpc": "2.0", "id": 13, "method": "prompts/list" });
        let resp_prompt = handle_message(&prompt_req, false, &mut err).expect("response");
        assert!(resp_prompt["result"]["prompts"].is_array());

        // notification without id
        let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        assert!(handle_message(&notif, false, &mut err).is_none());

        // unknown method
        let unk_req = json!({ "jsonrpc": "2.0", "id": 14, "method": "nonexistent" });
        let resp_unk = handle_message(&unk_req, false, &mut err).expect("response");
        assert!(resp_unk["error"].is_object());
    }

    #[test]
    fn parse_profile_validation() {
        assert_eq!(parse_profile("baseline").unwrap(), Profile::Baseline);
        assert_eq!(parse_profile("strict").unwrap(), Profile::Strict);
        assert_eq!(parse_profile("restrictive").unwrap(), Profile::Restrictive);
        assert!(parse_profile("invalid").is_err());
    }

    #[test]
    fn run_stdio_processes_lines() {
        let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\n{\"invalid json\n";
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_stdio(false, input.as_bytes(), &mut out, &mut err);
        assert_eq!(code, 0);
        let out_str = String::from_utf8(out).expect("utf8 stdout");
        assert!(out_str.contains("\"id\":1"));
        assert!(out_str.contains("Parse error"));
    }

    #[test]
    fn privr_recommend_evaluates_workloads_and_friction_budgets() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "privr_recommend",
                "arguments": {
                    "workload": "developer",
                    "max_friction": "tier1-cosmetic"
                }
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&req, false, &mut err).expect("response");
        assert_eq!(resp["id"], 20);
        let text = resp["result"]["content"][0]["text"].as_str().expect("text");
        assert!(text.contains("recommendations"));
        assert!(text.contains("developer"));
    }

    #[test]
    fn privr_simulate_evaluates_counterfactual_posture() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "privr_simulate",
                "arguments": {
                    "profile": "baseline"
                }
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&req, false, &mut err).expect("response");
        assert_eq!(resp["id"], 21);
        let text = resp["result"]["content"][0]["text"].as_str().expect("text");
        assert!(text.contains("simulated_changes"));
        assert!(text.contains("current_posture"));
        assert!(text.contains("simulated_posture"));
    }

    #[test]
    fn privr_check_and_plan_support_section_filter() {
        let check_req = json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "privr_check",
                "arguments": {
                    "profile": "baseline",
                    "section": "advertising",
                    "all": true
                }
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&check_req, false, &mut err).expect("response");
        assert_eq!(resp["id"], 22);
        let text = resp["result"]["content"][0]["text"].as_str().expect("text");
        assert!(text.contains("results"));

        let plan_req = json!({
            "jsonrpc": "2.0",
            "id": 23,
            "method": "tools/call",
            "params": {
                "name": "privr_plan",
                "arguments": {
                    "profile": "baseline",
                    "section": "advertising"
                }
            }
        });
        let plan_resp = handle_message(&plan_req, false, &mut err).expect("response");
        assert_eq!(plan_resp["id"], 23);
        let plan_text = plan_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text");
        assert!(plan_text.contains("planned_changes"));
    }

    #[test]
    fn privr_plan_supports_workload_and_max_friction() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "privr_plan",
                "arguments": {
                    "workload": "developer",
                    "max_friction": "tier1-cosmetic"
                }
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&req, false, &mut err).expect("response");
        assert_eq!(resp["id"], 30);
        let text = resp["result"]["content"][0]["text"].as_str().expect("text");
        let val: Value = serde_json::from_str(text).expect("json");
        assert_eq!(val["workload"], "developer");
        assert!(val["planned_changes"].as_u64().is_some());
    }

    #[test]
    fn privr_plan_accepts_workload_and_max_friction_without_mutation() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "privr_plan",
                "arguments": {
                    "workload": "developer",
                    "max_friction": "tier0-transparent"
                }
            }
        });
        let mut err = Vec::new();
        let resp = handle_message(&req, false, &mut err).expect("response");
        assert_eq!(resp["id"], 31);
        let text = resp["result"]["content"][0]["text"].as_str().expect("text");
        let val: Value = serde_json::from_str(text).expect("json");
        assert_eq!(val["workload"], "developer");
        assert!(val["planned_changes"].as_u64().is_some());
    }

    #[test]
    fn automatic_elevation_decision_uses_synthetic_capability_and_effective_privilege() {
        use crate::engine::evaluate::{Mode, Resolution, SemanticState, evaluate};
        use crate::model::host::{HostFacts, ManagementSource, Platform};
        use crate::model::outcome::{Exception, Outcome, Remediation, Reversibility};
        let host = HostFacts::unknown(Platform::current());
        let mut control = crate::catalog::all()
            .into_iter()
            .find(|control| control.requires_elevation())
            .expect("machine control");
        control.spec.applicability = Default::default();
        control.spec.verified_through = None;
        control.spec.reversibility = Reversibility::Exact;
        control.spec.remediation = Remediation::Automatic;
        control.spec.remediation_reason = None;
        control.apply = Some(|_, _| panic!("synthetic mutation must never execute"));
        let resolution = Resolution::determined(
            SemanticState::new("synthetic-different-state"),
            ManagementSource::User,
        );
        let mut result = evaluate(
            &control.spec,
            Mode::Enforce,
            &resolution,
            &host,
            Exception::None,
        );
        assert_eq!(result.outcome, Outcome::Drift);
        assert_eq!(result.remediation, Remediation::Automatic);
        assert_eq!(
            automatic_elevation_decision(&control, &result, false, true),
            ElevationDecision::Refuse
        );
        assert_eq!(
            automatic_elevation_decision(&control, &result, false, false),
            ElevationDecision::Defer
        );
        assert_eq!(
            automatic_elevation_decision(&control, &result, true, true),
            ElevationDecision::NotRequired
        );
        // Unknown privilege is reduced to false by the real dispatcher.
        assert_ne!(host.elevated, crate::model::host::Fact::Known(true));
        control.apply = None;
        assert_eq!(
            automatic_elevation_decision(&control, &result, false, true),
            ElevationDecision::NotRequired
        );
        control.apply = Some(|_, _| panic!("synthetic mutation must never execute"));
        result.remediation = Remediation::AuditOnly;
        assert_eq!(
            automatic_elevation_decision(&control, &result, false, true),
            ElevationDecision::NotRequired
        );
        result.remediation = Remediation::Automatic;
        result.outcome = Outcome::Unknown;
        assert_eq!(
            automatic_elevation_decision(&control, &result, false, true),
            ElevationDecision::NotRequired
        );
        result.outcome = Outcome::Drift;
        control.spec.requires_elevation = false;
        assert_eq!(
            automatic_elevation_decision(&control, &result, false, true),
            ElevationDecision::NotRequired
        );
    }

    #[test]
    fn mutation_argument_parsers_reject_invalid_workload_and_friction_without_host_access() {
        assert_eq!(parse_workload("developer"), Ok(WorkloadPersona::Developer));
        assert_eq!(
            parse_workload("high-assurance"),
            Ok(WorkloadPersona::HighAssurance)
        );
        assert_eq!(
            parse_max_friction("tier3-incompatible-or-tradeoff"),
            Ok(FrictionTier::Tier3IncompatibleOrTradeoff)
        );
        for invalid in ["", "unrecognized", "developer --yes"] {
            assert_eq!(
                parse_workload(invalid).expect_err("invalid workload").0,
                -32602
            );
            assert_eq!(
                parse_max_friction(invalid).expect_err("invalid friction").0,
                -32602
            );
        }
    }

    #[test]
    fn test_privr_history_and_clean_tools_in_tool_list() {
        let tools_val = handle_tools_list(false);
        let tools_arr = tools_val["tools"].as_array().expect("tools array");
        assert!(tools_arr.iter().any(|t| t["name"] == "privr_history"));
        assert!(tools_arr.iter().any(|t| t["name"] == "privr_clean"));
        assert!(tools_arr.iter().any(|t| t["name"] == "privr_check"));
    }

    #[test]
    fn test_privr_history_read_only_call() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "privr_history",
                "arguments": {}
            }
        });
        let res = super::handle_message(&req, false, &mut Vec::new()).expect("response");
        if let Some(err) = res.get("error") {
            panic!("Got error: {err:?}");
        }
        assert_eq!(res["result"]["isError"], false);
    }

    #[test]
    fn test_privr_check_and_plan_with_custom_policy_via_mcp() {
        let toml_policy = r#"
schema = 1
extends = "baseline"

[controls."windows.advertising.id"]
mode = "enforce"
desired = "disabled"

[[exceptions]]
control = "windows.advertising.id"
accepted = "enabled"
reason = "Accepted risk for test"
expires = "2029-01-01"
"#;
        let req = json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/call",
            "params": {
                "name": "privr_check",
                "arguments": {
                    "policy": toml_policy
                }
            }
        });
        let res = super::handle_message(&req, false, &mut Vec::new()).expect("response");
        assert_eq!(res["result"]["isError"], false);
        let text = res["result"]["content"][0]["text"].as_str().expect("text");
        let parsed: serde_json::Value = serde_json::from_str(text).expect("valid json report");
        assert_eq!(parsed["profile"], "custom (extends baseline)");

        // Plan with policy
        let plan_req = json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "privr_plan",
                "arguments": {
                    "policy": toml_policy
                }
            }
        });
        let plan_res =
            super::handle_message(&plan_req, false, &mut Vec::new()).expect("plan response");
        assert_eq!(plan_res["result"]["isError"], false);
        let plan_text = plan_res["result"]["content"][0]["text"]
            .as_str()
            .expect("plan text");
        let plan_parsed: serde_json::Value =
            serde_json::from_str(plan_text).expect("valid json plan");
        assert_eq!(plan_parsed["profile"], "custom (extends baseline)");
    }

    #[test]
    fn test_privr_history_purge_refuses_without_allow_apply() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "privr_history",
                "arguments": {
                    "purge": true,
                    "yes": true
                }
            }
        });
        let res = super::handle_message(&req, false, &mut Vec::new()).expect("response");
        assert_eq!(res["result"]["isError"], true);
        assert!(
            res["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("--allow-apply")
        );
    }

    #[test]
    fn test_privr_clean_preview_call() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "privr_clean",
                "arguments": {
                    "dry_run": true,
                    "polite": true
                }
            }
        });
        let host = clean_confirm::tests::DisposableHost::new("preview", &["test.residue.cache"]);
        let mut version = PROTOCOL_VERSION;
        let res = super::handle_message_with_host(
            &req,
            false,
            &mut Vec::new(),
            None,
            &mut version,
            &host,
        )
        .expect("response");
        if let Some(err) = res.get("error") {
            panic!("Got error: {err:?}");
        }
        assert_eq!(res["result"]["isError"], false);
        let text = res["result"]["content"][0]["text"].as_str().expect("text");
        let parsed: Value = serde_json::from_str(text).expect("valid json report");
        assert_eq!(parsed["dry_run"], true);
        assert_eq!(parsed["total_files_affected"], 2);
        assert_eq!(host.files_left(), 2);
        assert_eq!(host.executions.get(), 0);
    }

    fn form_capabilities() -> Value {
        json!({"elicitation": {"form": {}}})
    }

    /// A 2026-07-28 `tools/call` against a disposable clean host.
    fn modern_call(
        host: &clean_confirm::tests::DisposableHost,
        allow_apply: bool,
        capabilities: Value,
        name: &str,
        arguments: Value,
        retry: Value,
    ) -> Value {
        let mut params = json!({
            "_meta": {VERSION_KEY: MODERN_PROTOCOL_VERSION, CAPABILITIES_KEY: capabilities},
            "name": name,
            "arguments": arguments,
        });
        if let Value::Object(extra) = retry {
            for (key, value) in extra {
                params[key] = value;
            }
        }
        let request = json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": params});
        let mut version = PROTOCOL_VERSION;
        super::handle_message_with_host(
            &request,
            allow_apply,
            &mut Vec::new(),
            None,
            &mut version,
            host,
        )
        .expect("response")
    }

    fn accept(state: &Value, confirm: bool) -> Value {
        json!({
            "inputResponses": {"privr_clean_confirm": {"action": "accept", "content": {"confirm": confirm}}},
            "requestState": state,
        })
    }

    fn assert_form(response: &Value) -> Value {
        let result = &response["result"];
        assert_eq!(result["resultType"], "input_required", "{response}");
        assert!(result.get("isError").is_none());
        let request = &result["inputRequests"]["privr_clean_confirm"];
        assert_eq!(request["method"], "elicitation/create");
        assert_eq!(request["params"]["mode"], "form");
        assert_eq!(
            request["params"]["requestedSchema"]["properties"]["confirm"]["type"],
            "boolean"
        );
        assert_eq!(
            request["params"]["requestedSchema"]["required"],
            json!(["confirm"])
        );
        assert!(result["requestState"].is_string());
        result["requestState"].clone()
    }

    fn tool_text(response: &Value) -> &str {
        response["result"]["content"][0]["text"]
            .as_str()
            .expect("tool text")
    }

    #[test]
    fn elicited_clean_removes_nothing_until_the_person_accepts_and_confirms() {
        let host = clean_confirm::tests::DisposableHost::new("accept", &["test.a", "test.b"]);
        let clean = json!({"dry_run": false});
        let first = modern_call(
            &host,
            true,
            form_capabilities(),
            "privr_clean",
            clean.clone(),
            json!({}),
        );
        let state = assert_form(&first);
        let message = first["result"]["inputRequests"]["privr_clean_confirm"]["params"]["message"]
            .as_str()
            .unwrap();
        for expected in [
            "test.a (2 files",
            "test.b (2 files",
            "permanently",
            "held open",
        ] {
            assert!(message.contains(expected), "{expected} missing: {message}");
        }
        assert_eq!(host.files_left(), 4);

        // Refusals and unconfirmed accepts remove nothing.
        for (retry, said) in [
            (
                json!({"inputResponses": {"privr_clean_confirm": {"action": "decline"}}, "requestState": state}),
                "declined",
            ),
            (
                json!({"inputResponses": {"privr_clean_confirm": {"action": "cancel"}}}),
                "cancelled",
            ),
            (accept(&state, false), "not confirmed"),
        ] {
            let response = modern_call(
                &host,
                true,
                form_capabilities(),
                "privr_clean",
                clean.clone(),
                retry,
            );
            assert_eq!(response["result"]["isError"], true, "{response}");
            assert_eq!(response["result"]["resultType"], "complete");
            assert!(tool_text(&response).contains(said));
            assert!(tool_text(&response).contains("Nothing was removed"));
        }

        // Accepts without a state, with a forged state, or without a response
        // ask again. So does an agent-set "yes".
        for retry in [
            json!({"inputResponses": {"privr_clean_confirm": {"action": "accept", "content": {"confirm": true}}}}),
            accept(
                &json!(format!(
                    "v1.99999999999.{}.{}",
                    "0".repeat(64),
                    "0".repeat(64)
                )),
                true,
            ),
            json!({"inputResponses": {}, "requestState": state}),
            json!({"inputResponses": {"privr_clean_confirm": {"action": "allow"}}, "requestState": state}),
        ] {
            let response = modern_call(
                &host,
                true,
                form_capabilities(),
                "privr_clean",
                clean.clone(),
                retry,
            );
            assert_form(&response);
        }
        let with_yes = modern_call(
            &host,
            true,
            form_capabilities(),
            "privr_clean",
            json!({"dry_run": false, "yes": true}),
            json!({}),
        );
        assert_form(&with_yes);
        assert_eq!(host.files_left(), 4);
        assert_eq!(host.executions.get(), 0);

        let confirmed = modern_call(
            &host,
            true,
            form_capabilities(),
            "privr_clean",
            clean,
            accept(&state, true),
        );
        assert_eq!(confirmed["result"]["resultType"], "complete");
        assert_eq!(confirmed["result"]["isError"], false, "{confirmed}");
        assert_eq!(host.executions.get(), 1);
        assert_eq!(host.files_left(), 0);

        // A replayed confirmation asks again instead of cleaning twice.
        let replay = modern_call(
            &host,
            true,
            form_capabilities(),
            "privr_clean",
            json!({"dry_run": false}),
            accept(&state, true),
        );
        assert_form(&replay);
        assert_eq!(host.executions.get(), 1);
    }

    #[test]
    fn confirmation_rechecks_each_estimate_even_when_overall_totals_match() {
        let host = clean_confirm::tests::DisposableHost::new("estimates", &["test.a", "test.b"]);
        let call = |retry| {
            modern_call(
                &host,
                true,
                form_capabilities(),
                "privr_clean",
                json!({"dry_run": false}),
                retry,
            )
        };
        let first = call(json!({}));
        let state = assert_form(&first);
        assert!(
            first["result"]["inputRequests"]["privr_clean_confirm"]["params"]["message"]
                .as_str()
                .unwrap()
                .contains("TRIM is not requested")
        );
        // Total bytes and file count unchanged, both per-target estimates changed.
        std::fs::write(host.root.join("test.a/a.bin"), b"01234567").unwrap();
        std::fs::write(host.root.join("test.b/b.bin"), b"012345").unwrap();
        let next = assert_form(&call(accept(&state, true)));
        std::fs::write(host.root.join("test.a/empty"), b"").unwrap();
        let final_state = assert_form(&call(accept(&next, true)));
        assert_eq!(host.executions.get(), 0);
        assert_eq!(host.files_left(), 5);
        assert_eq!(call(accept(&final_state, true))["result"]["isError"], false);
        assert_eq!(host.files_left(), 0);
    }

    #[test]
    fn a_changed_target_set_or_filter_asks_again_instead_of_cleaning() {
        let mut host = clean_confirm::tests::DisposableHost::new("changed", &["test.a", "test.b"]);
        let first = modern_call(
            &host,
            true,
            form_capabilities(),
            "privr_clean",
            json!({"dry_run": false}),
            json!({}),
        );
        let state = assert_form(&first);

        // The same form cannot confirm a narrower filter.
        let narrowed = modern_call(
            &host,
            true,
            form_capabilities(),
            "privr_clean",
            json!({"dry_run": false, "control": "test.a"}),
            accept(&state, true),
        );
        let narrowed_state = assert_form(&narrowed);
        assert_ne!(narrowed_state, state);

        // A target that appears between preview and retry needs a new form.
        host.add_target("test.c");
        let grown = modern_call(
            &host,
            true,
            form_capabilities(),
            "privr_clean",
            json!({"dry_run": false}),
            accept(&state, true),
        );
        let fresh = assert_form(&grown);
        assert_ne!(fresh, state);
        assert!(
            grown["result"]["inputRequests"]["privr_clean_confirm"]["params"]["message"]
                .as_str()
                .unwrap()
                .contains("test.c")
        );
        assert_eq!(host.executions.get(), 0);
        assert_eq!(host.files_left(), 5);

        let confirmed = modern_call(
            &host,
            true,
            form_capabilities(),
            "privr_clean",
            json!({"dry_run": false}),
            accept(&fresh, true),
        );
        assert_eq!(confirmed["result"]["isError"], false, "{confirmed}");
        assert_eq!(host.files_left(), 0);
    }

    #[test]
    fn clients_without_form_elicitation_keep_the_yes_gate_and_error_shapes() {
        let host = clean_confirm::tests::DisposableHost::new("fallback", &["test.a"]);
        let legacy = super::handle_message(
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "privr_clean", "arguments": {"dry_run": false}
            }}),
            true,
            &mut Vec::new(),
        )
        .expect("response");
        let expected = "Explicit confirmation 'yes': true required to execute residue clean";
        assert_eq!(legacy["result"]["isError"], true);
        assert_eq!(tool_text(&legacy), expected);
        for capabilities in [
            json!({}),
            json!({"elicitation": {"url": {}}}),
            json!({"sampling": {}}),
        ] {
            let response = modern_call(
                &host,
                true,
                capabilities,
                "privr_clean",
                json!({"dry_run": false}),
                json!({}),
            );
            assert_eq!(response["result"]["resultType"], "complete");
            assert_eq!(response["result"]["isError"], true);
            assert_eq!(tool_text(&response), expected);
            assert!(response["result"].get("inputRequests").is_none());
        }
        // --allow-apply stays required even when the client can elicit.
        let disallowed = modern_call(
            &host,
            false,
            form_capabilities(),
            "privr_clean",
            json!({"dry_run": false}),
            json!({}),
        );
        assert_eq!(disallowed["result"]["isError"], true);
        assert!(tool_text(&disallowed).contains("--allow-apply"));
        assert!(disallowed["result"].get("inputRequests").is_none());
        // A preview never asks.
        let preview = modern_call(
            &host,
            true,
            form_capabilities(),
            "privr_clean",
            json!({"dry_run": true}),
            json!({}),
        );
        assert_eq!(preview["result"]["isError"], false);
        assert!(preview["result"].get("inputRequests").is_none());
        assert_eq!(host.executions.get(), 0);
        assert_eq!(host.files_left(), 2);
    }

    #[test]
    fn apply_rollback_and_history_purge_never_elicit() {
        let host = clean_confirm::tests::DisposableHost::new("never", &["test.a"]);
        for (name, arguments) in [
            ("privr_apply", json!({})),
            ("privr_rollback", json!({"transaction_id": "tx-fake"})),
            ("privr_history", json!({"purge": true})),
        ] {
            let response = modern_call(
                &host,
                true,
                form_capabilities(),
                name,
                arguments,
                accept(&json!("v1.0.x.y"), true),
            );
            assert_eq!(response["result"]["resultType"], "complete", "{name}");
            assert_eq!(response["result"]["isError"], true, "{name}: {response}");
            assert!(response["result"].get("inputRequests").is_none(), "{name}");
            assert!(tool_text(&response).contains("'yes': true"), "{name}");
        }
        assert_eq!(host.executions.get(), 0);
        assert_eq!(host.files_left(), 2);
    }

    #[test]
    fn a_skipped_trim_cannot_be_applied_after_form_approval() {
        let mut host = clean_confirm::tests::DisposableHost::new("unsupported-trim", &["test.a"]);
        host.trim_supported = false;
        let args = json!({"dry_run": false, "trim": true, "yes": true});
        let first = modern_call(
            &host,
            true,
            form_capabilities(),
            "privr_clean",
            args.clone(),
            json!({}),
        );
        let state = assert_form(&first);
        let message = first["result"]["inputRequests"]["privr_clean_confirm"]["params"]["message"]
            .as_str()
            .unwrap();
        assert!(message.contains("will be skipped"));
        assert!(!message.contains("TRIM is included"));
        assert_eq!(host.files_left(), 2);
        let result = modern_call(
            &host,
            true,
            form_capabilities(),
            "privr_clean",
            args,
            accept(&state, true),
        );
        assert_eq!(result["result"]["isError"], false);
        assert_eq!(host.files_left(), 0);
        assert_eq!(host.trims.get(), 0);
    }

    #[test]
    fn an_eliciting_client_confirms_a_trim_clean_in_the_form_even_with_yes() {
        let host = clean_confirm::tests::DisposableHost::new("trim", &["test.a"]);
        let trim_clean = json!({"dry_run": false, "trim": true, "yes": true});
        let first = modern_call(
            &host,
            true,
            form_capabilities(),
            "privr_clean",
            trim_clean.clone(),
            json!({}),
        );
        let state = assert_form(&first);
        let message = first["result"]["inputRequests"]["privr_clean_confirm"]["params"]["message"]
            .as_str()
            .unwrap();
        assert!(message.contains("TRIM is included"), "{message}");
        assert!(message.contains("unrecoverable"), "{message}");
        assert_eq!(host.executions.get(), 0);
        assert_eq!(host.trims.get(), 0);
        assert_eq!(host.files_left(), 2);

        // A form confirmed without TRIM cannot authorize a clean with TRIM,
        // and the reverse.
        let plain = modern_call(
            &host,
            true,
            form_capabilities(),
            "privr_clean",
            json!({"dry_run": false}),
            json!({}),
        );
        let plain_state = assert_form(&plain);
        assert!(
            !plain["result"]["inputRequests"]["privr_clean_confirm"]["params"]["message"]
                .as_str()
                .unwrap()
                .contains("TRIM is included")
        );
        let swapped = modern_call(
            &host,
            true,
            form_capabilities(),
            "privr_clean",
            trim_clean.clone(),
            accept(&plain_state, true),
        );
        assert_form(&swapped);
        let dropped = modern_call(
            &host,
            true,
            form_capabilities(),
            "privr_clean",
            json!({"dry_run": false}),
            accept(&state, true),
        );
        assert_form(&dropped);
        assert_eq!(host.executions.get(), 0);
        assert_eq!(host.files_left(), 2);

        let confirmed = modern_call(
            &host,
            true,
            form_capabilities(),
            "privr_clean",
            trim_clean,
            accept(&state, true),
        );
        assert_eq!(confirmed["result"]["isError"], false, "{confirmed}");
        assert_eq!(host.executions.get(), 1);
        assert_eq!(host.trims.get(), 1);
        assert_eq!(host.files_left(), 0);
        let report: Value = serde_json::from_str(tool_text(&confirmed)).unwrap();
        assert_eq!(report["trim"]["executed"], true);
    }

    #[test]
    fn a_client_without_elicitation_keeps_the_yes_gate_for_a_trim_clean() {
        let host = clean_confirm::tests::DisposableHost::new("trimyes", &["test.a"]);
        let refused = modern_call(
            &host,
            true,
            json!({}),
            "privr_clean",
            json!({"dry_run": false, "trim": true}),
            json!({}),
        );
        assert_eq!(refused["result"]["isError"], true);
        assert!(tool_text(&refused).contains("'yes': true"));
        assert_eq!(host.executions.get(), 0);

        let ran = modern_call(
            &host,
            true,
            json!({}),
            "privr_clean",
            json!({"dry_run": false, "trim": true, "yes": true}),
            json!({}),
        );
        assert_eq!(ran["result"]["isError"], false, "{ran}");
        assert!(ran["result"].get("inputRequests").is_none());
        assert_eq!(host.trims.get(), 1);
        assert_eq!(host.files_left(), 0);
    }

    #[test]
    fn malformed_input_responses_are_protocol_errors() {
        let host = clean_confirm::tests::DisposableHost::new("malformed", &["test.a"]);
        for retry in [
            json!({"inputResponses": []}),
            json!({"inputResponses": {}, "requestState": 7}),
        ] {
            let response = modern_call(
                &host,
                true,
                form_capabilities(),
                "privr_clean",
                json!({"dry_run": false}),
                retry,
            );
            assert_eq!(response["error"]["code"], -32602, "{response}");
        }
        assert_eq!(host.executions.get(), 0);
    }

    #[test]
    fn test_privr_clean_mutating_refuses_without_allow_apply() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "privr_clean",
                "arguments": {
                    "dry_run": false,
                    "yes": true
                }
            }
        });
        let res = super::handle_message(&req, false, &mut Vec::new()).expect("response");
        assert_eq!(res["result"]["isError"], true);
        assert!(
            res["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("--allow-apply")
        );
    }

    #[test]
    fn tool_calls_distinguish_invalid_inputs_from_malformed_requests() {
        let call = |params| {
            super::handle_message(
                &json!({"jsonrpc": "2.0", "id": 42, "method": "tools/call", "params": params}),
                false,
                &mut Vec::new(),
            )
            .unwrap()
        };
        let invalid_profile = call(json!({
            "name": "privr_check", "arguments": {"profile": "standard"}
        }));
        assert_eq!(invalid_profile["id"], 42);
        assert_eq!(invalid_profile["result"]["isError"], true);
        assert!(
            invalid_profile["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("must be baseline, strict, or restrictive")
        );
        assert_eq!(
            call(json!({"name": "privr_explain"}))["result"]["isError"],
            true
        );
        for params in [
            json!({}),
            json!({"name": "privr_check", "arguments": []}),
            json!({"name": "privr_clean", "arguments": null}),
        ] {
            assert_eq!(call(params)["error"]["code"], -32602);
        }
        assert_eq!(call(json!({"name": "unknown"}))["error"]["code"], -32601);
    }

    #[test]
    fn test_privr_check_compare_returns_structured_delta() {
        let host = crate::platform::discover();
        let mut prior = crate::report::Report::build_filtered(
            &host,
            "baseline",
            &["windows.delivery-optimization.mode".to_string()],
            &[],
        );
        prior.os_version = Some("10.0.22631".to_owned());
        let prior_str = serde_json::to_string(&prior).unwrap();

        let req = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "privr_check",
                "arguments": {
                    "control": "windows.delivery-optimization.mode",
                    "compare": prior_str
                }
            }
        });
        let res = super::handle_message(&req, false, &mut Vec::new()).expect("response");
        if let Some(err) = res.get("error") {
            panic!("Got error: {err:?}");
        }
        assert_eq!(res["result"]["isError"], false);
        let text = res["result"]["content"][0]["text"].as_str().expect("text");
        let parsed: Value = serde_json::from_str(text).expect("valid comparison json");
        assert!(parsed.get("regressions").is_some());
        assert_eq!(parsed["platform_upgraded"], true);
    }

    #[test]
    fn test_privr_check_compare_rejects_mismatched_schema() {
        let host = crate::platform::discover();
        let mut prior = crate::report::Report::build_filtered(
            &host,
            "baseline",
            &["windows.delivery-optimization.mode".to_string()],
            &[],
        );
        // Schema 2 saved reports remain accepted for backward compatibility.
        let mut schema2 = serde_json::to_value(&prior).expect("serialize report");
        schema2["schema"] = json!(crate::report::MIN_COMPARE_SCHEMA);
        let obj = schema2.as_object_mut().expect("object");
        obj.remove("status");
        obj.remove("statement");
        obj.remove("next");
        let loaded_v2 = super::load_mcp_comparison(&schema2.to_string())
            .expect("schema 2 baseline must remain accepted");
        assert_eq!(loaded_v2.schema, crate::report::MIN_COMPARE_SCHEMA);

        // Schema 1 (below MIN_COMPARE_SCHEMA) must be rejected.
        prior.schema = crate::report::MIN_COMPARE_SCHEMA.saturating_sub(1);
        let inline_old = serde_json::to_string(&prior).expect("serialize old schema report");

        let (code, msg) = super::load_mcp_comparison(&inline_old)
            .expect_err("inline mismatched schema must be rejected");
        assert_eq!(code, -32602);
        assert!(
            msg.contains("Unsupported comparison report schema"),
            "{msg}"
        );
        assert!(
            msg.contains(&format!(
                "expected schema {} or {}",
                crate::report::MIN_COMPARE_SCHEMA,
                crate::report::SCHEMA
            )),
            "{msg}"
        );

        let req = json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "privr_check",
                "arguments": {
                    "control": "windows.delivery-optimization.mode",
                    "compare": inline_old
                }
            }
        });
        let res = super::handle_message(&req, false, &mut Vec::new()).expect("response");
        assert_eq!(res["result"]["isError"], true);
        let err_text = res["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(
            err_text.contains("Unsupported comparison report schema"),
            "{err_text}"
        );

        prior.schema = crate::report::SCHEMA.saturating_add(1);
        let future_bytes = serde_json::to_vec(&prior).expect("serialize future schema report");
        let scratch_dir =
            std::env::temp_dir().join(format!("privr-mcp-schema-test-{}", std::process::id()));
        std::fs::create_dir_all(&scratch_dir).expect("create temp dir");
        let file_path = scratch_dir.join("future-schema-report.json");
        std::fs::write(&file_path, &future_bytes).expect("write report");

        let (file_code, file_msg) = super::load_mcp_comparison(file_path.to_str().expect("utf-8"))
            .expect_err("file mismatched schema must be rejected");
        let _ = std::fs::remove_file(&file_path);
        let _ = std::fs::remove_dir(&scratch_dir);

        assert_eq!(file_code, -32602);
        assert!(
            file_msg.contains("Unsupported comparison report schema"),
            "{file_msg}"
        );
        assert!(
            file_msg.contains(&format!(
                "expected schema {} or {}",
                crate::report::MIN_COMPARE_SCHEMA,
                crate::report::SCHEMA
            )),
            "{file_msg}"
        );
    }

    #[test]
    fn test_privr_check_compare_accepts_reduced_baseline_and_rejects_cross_platform() {
        let host = crate::platform::discover();
        let mut prior = crate::report::Report::build_filtered(
            &host,
            "baseline",
            &["windows.delivery-optimization.mode".to_string()],
            &[],
        );
        prior.timestamp = "2026-11-01T10:00:00Z".to_owned();
        let baseline = crate::baseline::BaselineReport::from_report(&prior);
        let inline_baseline = serde_json::to_string(&baseline).expect("serialize baseline");

        // Inline reduced baseline is accepted and reports structured delta with age and current status.
        let req = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "privr_check",
                "arguments": {
                    "control": "windows.delivery-optimization.mode",
                    "compare": inline_baseline
                }
            }
        });
        let res = super::handle_message(&req, false, &mut Vec::new()).expect("response");
        assert_eq!(res["result"]["isError"], false, "res: {res}");
        let text = res["result"]["content"][0]["text"].as_str().expect("text");
        let parsed: Value = serde_json::from_str(text).expect("valid comparison json");
        assert!(parsed.get("regressions").is_some());
        assert!(parsed.get("current_status").is_some());
        assert!(parsed.get("current_drift").is_some());

        // Cross-platform baseline fails closed with isError: true.
        let mut wrong_platform = baseline.clone();
        wrong_platform.platform = if cfg!(windows) {
            "linux".to_owned()
        } else {
            "windows".to_owned()
        };
        let wrong_req = json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "privr_check",
                "arguments": {
                    "control": "windows.delivery-optimization.mode",
                    "compare": serde_json::to_string(&wrong_platform).unwrap()
                }
            }
        });
        let wrong_res =
            super::handle_message(&wrong_req, false, &mut Vec::new()).expect("response");
        assert_eq!(wrong_res["result"]["isError"], true);
        let err_text = wrong_res["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(
            err_text.contains("does not match current host platform"),
            "{err_text}"
        );

        // Local file baseline with unknown/tampered field fails closed without leaking file contents.
        let dir = crate::journal::TestDirectory::new();
        let file_path = dir.0.join("tampered-baseline.json");
        let mut tampered_val = serde_json::to_value(&baseline).expect("value");
        tampered_val
            .as_object_mut()
            .unwrap()
            .insert("secret_marker_xyz".to_owned(), json!("do_not_echo_this"));
        std::fs::write(&file_path, tampered_val.to_string()).expect("write tampered");
        let (code, msg) = super::load_mcp_comparison(file_path.to_str().expect("utf-8"))
            .expect_err("tampered local baseline must fail closed");
        assert_eq!(code, -32602);
        assert!(msg.contains("at line"), "{msg}");
        assert!(!msg.contains("secret_marker_xyz"), "{msg}");
        assert!(!msg.contains("do_not_echo_this"), "{msg}");
    }

    #[test]
    fn test_privr_apply_and_rollback_schemas_have_parity_options() {
        let tools_val = handle_tools_list(true);
        let tools_arr = tools_val["tools"].as_array().expect("tools array");

        let apply_tool = tools_arr
            .iter()
            .find(|t| t["name"] == "privr_apply")
            .expect("privr_apply tool");
        let apply_props = &apply_tool["inputSchema"]["properties"];
        assert!(apply_props.get("policy").is_some());
        assert!(apply_props.get("accept_risk").is_some());

        let rollback_tool = tools_arr
            .iter()
            .find(|t| t["name"] == "privr_rollback")
            .expect("privr_rollback tool");
        let rollback_props = &rollback_tool["inputSchema"]["properties"];
        assert!(rollback_props.get("section").is_some());

        let clean_tool = tools_arr
            .iter()
            .find(|t| t["name"] == "privr_clean")
            .expect("privr_clean tool");
        let clean_props = &clean_tool["inputSchema"]["properties"];
        assert!(clean_props.get("accept_risk").is_some());
    }

    #[test]
    fn test_tool_schemas_advertise_valid_profiles() {
        let tools_val = handle_tools_list(true);
        let tools_arr = tools_val["tools"].as_array().expect("tools array");
        let profile_tools = ["privr_check", "privr_plan", "privr_simulate", "privr_apply"];

        for tool_name in &profile_tools {
            let tool = tools_arr
                .iter()
                .find(|t| t["name"] == *tool_name)
                .unwrap_or_else(|| panic!("missing tool {tool_name}"));
            let profile_prop = &tool["inputSchema"]["properties"]["profile"];
            assert!(profile_prop.is_object(), "{tool_name} profile property");

            let desc = profile_prop["description"].as_str().expect("description");
            assert!(
                !desc.contains("standard"),
                "{tool_name} profile description should not mention 'standard': {desc}"
            );
            assert!(
                desc.contains("baseline, strict, restrictive"),
                "{tool_name} profile description must list valid profiles: {desc}"
            );

            let enum_values = profile_prop["enum"].as_array().expect("enum array");
            let enum_strs: Vec<&str> = enum_values.iter().filter_map(|v| v.as_str()).collect();
            assert_eq!(
                enum_strs,
                vec!["baseline", "strict", "restrictive"],
                "{tool_name} profile enum"
            );

            for val in enum_strs {
                assert!(
                    parse_profile(val).is_ok(),
                    "advertised profile '{val}' in {tool_name} must parse"
                );
            }
        }
    }

    #[test]
    fn plugin_json_version_matches_cargo_pkg_version() {
        let manifest = include_str!("../plugin.json");
        let parsed: Value = serde_json::from_str(manifest).expect("valid json in plugin.json");
        assert_eq!(
            parsed["version"].as_str(),
            Some(env!("CARGO_PKG_VERSION")),
            "plugin.json version must match CARGO_PKG_VERSION"
        );
    }

    #[test]
    #[cfg(windows)]
    fn privr_apply_rejects_inline_policy_when_elevation_is_required() {
        use crate::model::evidence::Evidence;
        use crate::model::host::{Fact, HostFacts, ManagementSource, OsVersion, Platform};
        use crate::platform::windows::registry::{Hive, Registry, Target, View, key};

        let mut host = HostFacts::unknown(Platform::Windows);
        host.version = Fact::Known(OsVersion::new(vec![10, 0, 26100], "10.0.26100"));
        host.elevated = Fact::Known(false);
        host.edition = Fact::Known("Professional".to_owned());
        // A machine policy store is only writable on a host known to be unmanaged.
        host.managed = Fact::Known(crate::model::host::Management::Unmanaged);
        let target = Target::new(
            Hive::LocalMachine,
            r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
            "EnableMulticast",
            View::Native,
        );
        let registry = Registry::Recorded(
            [(
                key(&target),
                Evidence::Absent {
                    source: ManagementSource::LocalPolicy,
                },
            )]
            .into(),
        );
        let context = crate::catalog::Context {
            host: &host,
            registry: &registry,
            clipboard: crate::platform::windows::clipboard::Reader::UNOBSERVED,
        };

        let req = json!({
            "name": "privr_apply",
            "arguments": {
                "yes": true,
                "elevate": true,
                "control": "windows.security.llmnr",
                "policy": "{\"schema\":1,\"extends\":\"baseline\"}"
            }
        });
        let mut err = Vec::new();
        let resp =
            super::handle_tools_call_with_check_context(Some(&req), true, &mut err, Some(&context))
                .expect("response");
        assert_eq!(resp["isError"], true);
        let error_msg = resp["content"][0]["text"].as_str().expect("text");
        assert!(
            error_msg.contains("Elevated apply does not support inline policies"),
            "unexpected error message: {error_msg}"
        );
    }

    #[test]
    #[cfg(windows)]
    fn privr_plan_reports_management_and_withheld_controls_like_the_cli() {
        use crate::model::evidence::{Evidence, RawValue};
        use crate::model::host::{
            Fact, HostFacts, Management, ManagementAuthority, ManagementSource, OsVersion, Platform,
        };
        use crate::platform::windows::registry::{Hive, Registry, Target, View, key};

        let target = Target::new(
            Hive::LocalMachine,
            r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
            "EnableMulticast",
            View::Native,
        );
        let registry = Registry::Recorded(
            [(
                key(&target),
                Evidence::Present {
                    source: ManagementSource::Unknown,
                    value: RawValue::u32(1),
                },
            )]
            .into(),
        );
        let plan = |managed: Fact<Management>| {
            let mut host = HostFacts::unknown(Platform::Windows);
            host.version = Fact::Known(OsVersion::new(vec![10, 0, 26100], "10.0.26100"));
            host.elevated = Fact::Known(true);
            host.managed = managed;
            host.edition = Fact::Known("Professional".to_owned());
            let context = crate::catalog::Context {
                host: &host,
                registry: &registry,
                clipboard: crate::platform::windows::clipboard::Reader::UNOBSERVED,
            };
            let req = json!({
                "name": "privr_plan",
                "arguments": {"control": "windows.security.llmnr"}
            });
            let resp = super::handle_tools_call_with_check_context(
                Some(&req),
                false,
                &mut Vec::new(),
                Some(&context),
            )
            .expect("response");
            assert_eq!(resp["isError"], false, "{resp}");
            serde_json::from_str::<Value>(resp["content"][0]["text"].as_str().unwrap()).unwrap()
        };

        // A managed host: the drifting policy-store control is withheld, and
        // the report says so exactly as `privr plan --format json` does.
        let managed = plan(Fact::Known(Management::Managed(vec![
            ManagementAuthority::GroupPolicy,
        ])));
        assert_eq!(managed["planned_changes"], 0, "{managed}");
        assert_eq!(managed["unautomated_drift"], 1);
        assert_eq!(managed["managed_withheld"], 1);
        assert_eq!(managed["management"]["state"], "managed");
        assert_eq!(managed["management"]["evidence"], json!(["group_policy"]));

        // An unmanaged host plans the change and withholds nothing.
        let unmanaged = plan(Fact::Known(Management::Unmanaged));
        assert_eq!(unmanaged["planned_changes"], 1, "{unmanaged}");
        assert_eq!(unmanaged["managed_withheld"], 0);
        assert_eq!(unmanaged["management"], json!({"state": "unmanaged"}));

        // Unknown management never claims unmanaged.
        let unknown = plan(Fact::Unknown);
        assert_eq!(unknown["management"], json!({"state": "unknown"}));
        assert_eq!(unknown["managed_withheld"], 0);
    }

    #[test]
    fn elevated_mcp_apply_args_parse_for_all_workloads_and_friction_tiers() {
        use clap::Parser;
        let workloads = [
            WorkloadPersona::General,
            WorkloadPersona::Developer,
            WorkloadPersona::Creative,
            WorkloadPersona::Mobile,
            WorkloadPersona::HighAssurance,
        ];
        let tiers = [
            FrictionTier::Tier0Transparent,
            FrictionTier::Tier1Cosmetic,
            FrictionTier::Tier2WorkflowAltering,
            FrictionTier::Tier3IncompatibleOrTradeoff,
        ];
        for w in workloads {
            for t in tiers {
                let args = super::build_elevated_mcp_apply_args(
                    Some(w),
                    Some(t),
                    None,
                    None,
                    &[],
                    None,
                    None,
                );
                let mut argv = vec!["privr".to_owned()];
                argv.extend(args);
                let parsed = crate::cli::Cli::try_parse_from(&argv);
                assert!(
                    parsed.is_ok(),
                    "elevated MCP args {argv:?} failed clap parse: {:?}",
                    parsed.err()
                );
            }
        }
    }

    #[test]
    fn privr_catalog_rejects_non_local_and_invalid_platforms() {
        let mut err = Vec::new();
        let current = crate::model::host::Platform::current().as_str();
        let other = if current == "windows" {
            "linux"
        } else {
            "windows"
        };

        let bad_req = json!({
            "name": "privr_catalog",
            "arguments": { "platform": other }
        });
        let resp =
            super::handle_tools_call_with_check_context(Some(&bad_req), false, &mut err, None)
                .expect("resp");
        assert_eq!(resp["isError"], true);

        let bogus_req = json!({
            "name": "privr_catalog",
            "arguments": { "platform": "bogus-os" }
        });
        let resp2 =
            super::handle_tools_call_with_check_context(Some(&bogus_req), false, &mut err, None)
                .expect("resp");
        assert_eq!(resp2["isError"], true);

        let auto_req = json!({
            "name": "privr_catalog",
            "arguments": { "platform": "auto" }
        });
        let resp3 =
            super::handle_tools_call_with_check_context(Some(&auto_req), false, &mut err, None)
                .expect("resp");
        assert_eq!(resp3["isError"], false);
    }

    fn scratch_file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("privr-mcp-file-test-{}-{name}", std::process::id()));
        std::fs::write(&path, bytes).expect("write scratch file");
        path
    }

    #[test]
    fn mcp_file_arguments_reject_network_device_and_relative_paths() {
        for arg in [
            r"\\attacker\share\policy.toml",
            "//attacker/share/policy.toml",
            r"\\?\C:\policy.toml",
            r"\\.\PhysicalDrive0",
            r"\/attacker/share/p",
            "/\\attacker\\share\\p",
        ] {
            let error = super::mcp_local_file(arg).expect_err(arg);
            assert!(error.contains("network or device"), "{arg}: {error}");
        }
        for arg in ["policy.toml", r".\policy.toml", "../policy.toml"] {
            assert!(super::mcp_local_file(arg).is_err(), "{arg}");
        }
        #[cfg(windows)]
        assert!(super::mcp_local_file(r"C:policy.toml").is_err());
        // A directory is not a regular file.
        let dir = std::env::temp_dir();
        let error =
            super::mcp_local_file(dir.to_str().expect("utf-8 temp dir")).expect_err("directory");
        assert!(error.contains("regular file"));
        #[cfg(unix)]
        for device in ["/dev/zero", "/dev/null"] {
            let error = super::mcp_local_file(device).expect_err(device);
            assert!(error.contains("regular file"), "{device}");
        }

        // Every read-only tool refuses a network path before reading it.
        let mut err = Vec::new();
        for tool in ["privr_check", "privr_plan", "privr_simulate"] {
            let req = json!({
                "name": tool,
                "arguments": { "policy": r"\\attacker\share\policy.toml" }
            });
            let resp =
                super::handle_tools_call_with_check_context(Some(&req), false, &mut err, None)
                    .expect("resp");
            assert_eq!(resp["isError"], true, "{tool}");
            let text = resp["content"][0]["text"].as_str().expect("text");
            assert!(text.contains("network or device"), "{tool}: {text}");
        }
        assert!(
            super::load_mcp_comparison(r"\\attacker\share\report.json")
                .expect_err("unc compare")
                .1
                .contains("network or device")
        );
    }

    #[test]
    fn mcp_file_arguments_are_size_capped_and_errors_do_not_echo_content() {
        let policy = scratch_file(
            "secret.toml",
            b"schema = 1\napi_token = \"hunter2-SECRET-VALUE\"\n",
        );
        let path = policy.to_str().expect("utf-8 path").to_owned();
        let (code, message) = super::load_mcp_policy(&path).expect_err("not a policy");
        assert_eq!(code, -32602);
        assert!(message.contains("at line 2"), "{message}");
        assert!(!message.contains("hunter2"), "{message}");
        assert!(!message.contains("api_token"), "{message}");

        let json_policy = scratch_file("secret.json", b"{\"schema\": 1, \"hunter2\": [\n");
        let message = super::load_mcp_policy(json_policy.to_str().expect("utf-8"))
            .expect_err("bad json")
            .1;
        assert!(!message.contains("hunter2"), "{message}");

        let report = scratch_file("secret-report.json", b"{\n\"hunter2-SECRET\": tru\n}\n");
        let message = super::load_mcp_comparison(report.to_str().expect("utf-8"))
            .expect_err("bad report")
            .1;
        assert!(message.contains("at line"), "{message}");
        assert!(!message.contains("hunter2"), "{message}");

        let mut big = b"schema = 1\nextends = \"builtin:baseline@0.1\"\n".to_vec();
        big.resize(
            usize::try_from(crate::policy::MAX_INPUT_FILE_BYTES).expect("cap fits") + 1,
            b'#',
        );
        let oversized = scratch_file("big.toml", &big);
        let message = super::load_mcp_policy(oversized.to_str().expect("utf-8"))
            .expect_err("oversized")
            .1;
        assert!(message.contains("larger than"), "{message}");

        let valid = scratch_file(
            "valid.toml",
            b"schema = 1\nextends = \"builtin:baseline@0.1\"\n",
        );
        assert!(super::load_mcp_policy(valid.to_str().expect("utf-8")).is_ok());

        // Inline text is the client's own, so its errors may quote it.
        let inline = super::load_mcp_policy("schema = 1\nbogus_inline = \"x\"\n")
            .expect_err("inline")
            .1;
        assert!(inline.contains("bogus_inline"));

        for path in [policy, json_policy, report, oversized, valid] {
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn wrong_typed_mcp_arguments_are_rejected_without_broadening_scope() {
        let host = clean_confirm::tests::DisposableHost::new("typed-args", &["t1", "t2"]);
        let mut version = PROTOCOL_VERSION;
        let clean_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "privr_clean",
                "arguments": {
                    "dry_run": false,
                    "yes": true,
                    "control": ["t1"]
                }
            }
        });
        let clean_resp = super::handle_message_with_host(
            &clean_req,
            true,
            &mut Vec::new(),
            None,
            &mut version,
            &host,
        )
        .expect("response");
        assert_eq!(clean_resp["result"]["isError"], true);
        assert_eq!(host.executions.get(), 0);
        assert_eq!(host.files_left(), 4);

        for (tool, args) in [
            ("privr_apply", json!({"yes": true, "control": ["t1"]})),
            ("privr_apply", json!({"yes": true, "section": ["browser"]})),
            ("privr_apply", json!({"yes": true, "policy": {"schema": 1}})),
            ("privr_apply", json!({"yes": "true"})),
            (
                "privr_rollback",
                json!({"yes": true, "transaction_id": "tx-1", "section": ["browser"]}),
            ),
            (
                "privr_rollback",
                json!({"yes": "true", "transaction_id": "tx-1"}),
            ),
            ("privr_check", json!({"control": ["t1"]})),
            ("privr_check", json!({"all": "true"})),
            ("privr_plan", json!({"policy": {}})),
            ("privr_simulate", json!({"section": ["browser"]})),
            ("privr_recommend", json!({"workload": 123})),
            ("privr_catalog", json!({"query": []})),
            ("privr_history", json!({"purge": "false"})),
        ] {
            let params = json!({"name": tool, "arguments": args});
            let resp = super::handle_tools_call(
                Some(&params),
                true,
                None,
                false,
                &clean_confirm::LiveCleanHost,
            )
            .expect("tool error response");
            assert_eq!(resp["isError"], true, "{tool} with {args}");
        }
    }

    #[test]
    fn stdio_rejects_oversized_mcp_line_and_drains_cleanly() {
        let mut oversized = vec![b'a'; MAX_MCP_LINE_BYTES + 1];
        oversized.push(b'\n');
        oversized.extend_from_slice(br#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#);
        oversized.push(b'\n');

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_stdio(false, oversized.as_slice(), &mut out, &mut err),
            0
        );

        let output = String::from_utf8(out).expect("utf-8 output");
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2, "{output}");
        let first: Value = serde_json::from_str(lines[0]).expect("first response");
        assert_eq!(first["error"]["code"], -32600);
        assert_eq!(first["id"], Value::Null);
        let second: Value = serde_json::from_str(lines[1]).expect("second response");
        assert_eq!(second["id"], 7);
        assert_eq!(second["result"], json!({}));
    }

    #[test]
    fn jsonrpc_framing_rejects_malformed_requests_with_invalid_request() {
        for (req, expected_id) in [
            (json!({"jsonrpc": "2.0", "id": 1}), json!(1)),
            (json!({"id": 2, "method": "ping"}), json!(2)),
            (json!([]), Value::Null),
            (
                json!({"jsonrpc": "1.0", "id": "abc", "method": "ping"}),
                json!("abc"),
            ),
            (
                json!({"jsonrpc": "2.0", "id": {}, "method": "ping"}),
                Value::Null,
            ),
        ] {
            let resp = super::handle_message(&req, false, &mut Vec::new())
                .expect("invalid request response");
            assert_eq!(resp["jsonrpc"], "2.0", "{req}");
            assert_eq!(resp["id"], expected_id, "{req}");
            assert_eq!(resp["error"]["code"], -32600, "{req}");
        }

        // Valid JSON-RPC 2.0 notification still returns None.
        let notification = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        assert!(super::handle_message(&notification, false, &mut Vec::new()).is_none());
    }

    #[test]
    fn mcp_browser_history_and_site_data_require_explicit_risk_ack_and_return_native_handoff() {
        let mut err = Vec::new();
        // privr_explain exposes risk, explicit_only, sync_warning, and native_handoff.
        let explain_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "privr_explain",
                "arguments": {"id": "browser.site-data.firefox"}
            }
        });
        let explain_resp =
            super::handle_message(&explain_req, false, &mut err).expect("explain response");
        assert_eq!(explain_resp["result"]["isError"], false);
        let explained: Value = serde_json::from_str(
            explain_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .expect("explain json");
        assert_eq!(explained["kind"], "residue_target");
        assert_eq!(explained["category"], "browser_site_data");
        assert_eq!(explained["risk"], "site_data_sign_out_risk");
        assert_eq!(explained["explicit_only"], true);
        assert_eq!(explained["requires_risk_ack"], true);
        assert!(explained["sync_warning"].as_str().is_some());
        assert!(explained["native_handoff"].as_str().is_some());

        // Disposable host with one automated browser cache target and one native-handoff history target.
        let mut host = clean_confirm::tests::DisposableHost::new(
            "browser-sep",
            &["browser.residue.firefox-cache"],
        );
        host.specs[0].category = crate::model::residue::ResidueCategory::BrowserCache;
        let history_spec =
            crate::explain::find_residue("browser.history.firefox").expect("firefox history");
        host.specs.push(history_spec);

        let mut version = super::PROTOCOL_VERSION;
        // 1. Preview of browser.history.firefox works without accept_risk and deletes nothing.
        let preview_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "privr_clean",
                "arguments": {
                    "dry_run": true,
                    "control": "browser.history.firefox"
                }
            }
        });
        let preview_resp = super::handle_message_with_host(
            &preview_req,
            true,
            &mut err,
            None,
            &mut version,
            &host,
        )
        .expect("preview response");
        assert_eq!(preview_resp["result"]["isError"], false);
        let preview: Value = serde_json::from_str(
            preview_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .expect("preview json");
        assert_eq!(preview["total_files_affected"], 0);
        assert_eq!(preview["items"][0]["risk"], "browser_history_sync_risk");
        assert!(preview["items"][0]["native_handoff"].as_str().is_some());
        assert_eq!(host.executions.get(), 0);

        // 2. Non-preview without accept_risk fails closed.
        let missing_ack_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "privr_clean",
                "arguments": {
                    "dry_run": false,
                    "yes": true,
                    "control": "browser.history.firefox"
                }
            }
        });
        let missing_ack_resp = super::handle_message_with_host(
            &missing_ack_req,
            true,
            &mut err,
            None,
            &mut version,
            &host,
        )
        .expect("missing ack response");
        assert_eq!(missing_ack_resp["result"]["isError"], true);
        assert!(
            missing_ack_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("accept_risk")
        );
        assert_eq!(host.executions.get(), 0);

        // 3. Non-preview WITH accept_risk still refuses direct DB edits and returns handoff_required (isError: true).
        let handoff_req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "privr_clean",
                "arguments": {
                    "dry_run": false,
                    "yes": true,
                    "control": "browser.history.firefox",
                    "accept_risk": "browser.history.firefox"
                }
            }
        });
        let handoff_resp = super::handle_message_with_host(
            &handoff_req,
            true,
            &mut err,
            None,
            &mut version,
            &host,
        )
        .expect("handoff response");
        assert_eq!(handoff_resp["result"]["isError"], true);
        let handoff_report: Value = serde_json::from_str(
            handoff_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .expect("handoff report json");
        assert_eq!(handoff_report["status"], "handoff_required");
        assert_eq!(handoff_report["total_files_affected"], 0);
        assert_eq!(
            handoff_report["not_run_native_handoff"],
            json!(["browser.history.firefox"])
        );
        assert!(
            handoff_report["items"][0]["native_handoff"]
                .as_str()
                .is_some()
        );
        assert_eq!(host.executions.get(), 0);
        assert_eq!(host.files_left(), 2);

        // 4. Mixed selection (safe cache + explicit history with accept_risk) cleans ONLY the cache
        //    and reports browser.history.firefox in not_run_native_handoff.
        let mixed_req = json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "privr_clean",
                "arguments": {
                    "dry_run": false,
                    "yes": true,
                    "control": "browser.residue.firefox-cache,browser.history.firefox",
                    "accept_risk": "browser.history.firefox"
                }
            }
        });
        let mixed_resp =
            super::handle_message_with_host(&mixed_req, true, &mut err, None, &mut version, &host)
                .expect("mixed response");
        assert_eq!(mixed_resp["result"]["isError"], false);
        let mixed_report: Value =
            serde_json::from_str(mixed_resp["result"]["content"][0]["text"].as_str().unwrap())
                .expect("mixed report json");
        assert_eq!(mixed_report["status"], "completed");
        assert_eq!(mixed_report["total_files_affected"], 2);
        assert_eq!(
            mixed_report["not_run_native_handoff"],
            json!(["browser.history.firefox"])
        );
        assert_eq!(host.executions.get(), 1);
        assert_eq!(host.files_left(), 0);
    }
}
