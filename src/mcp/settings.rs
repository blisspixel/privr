//! The `privr_apply` and `privr_rollback` tools, and `privr_history` purge.
//!
//! Decision 8, as amended, requires the person's own answer for each of these.
//! A caller-set `"yes": true` is accepted for compatibility and is never
//! consent. When a 2026-07-28 request declares form elicitation, the call
//! returns the form in [`super::confirm`] showing the plan computed now, and
//! the retry recomputes that plan before it changes anything. A client that
//! cannot show a form is refused with the command the person can run.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::catalog::{Context, Control};
use crate::cli::Profile;
use crate::engine::evaluate::{Mode, Resolution, evaluate};
use crate::journal::TransactionJournal;
use crate::model::applicability::Applies;
use crate::model::host::{Fact, HostFacts};
use crate::model::outcome::{ControlResult, Exception, Outcome, Remediation, Reversibility};
use crate::model::posture::{FrictionTier, WorkloadPersona};
use crate::platform::elevation::ElevationResult;
use crate::policy::CustomPolicy;

use super::confirm::{self, Elicitation, Form, Review};
use super::{
    control_selected, is_inline_policy, load_mcp_policy, optional_bool, optional_str,
    optional_string_list, parse_max_friction, parse_profile, parse_workload, tool_error,
    tool_success,
};

type ToolResult = Result<Value, (i64, String)>;

const APPLY_FORM: Form = Form {
    key: "privr_apply_confirm",
    title: "Change these settings",
    description: "Turn on and accept to make exactly the changes listed.",
};
const ROLLBACK_FORM: Form = Form {
    key: "privr_rollback_confirm",
    title: "Restore these earlier values",
    description: "Turn on and accept to restore exactly the settings listed.",
};
const PURGE_FORM: Form = Form {
    key: "privr_history_confirm",
    title: "Permanently delete this history",
    description: "Turn on and accept to delete these records. Deletion cannot be undone.",
};

/// Host operations the settings tools need. The live implementation changes
/// the real machine; tests substitute synthetic controls and a private journal.
pub(super) trait SettingsHost {
    fn facts(&self) -> HostFacts;
    fn controls(&self) -> Vec<Control>;
    fn transactions_dir(&self) -> Result<PathBuf, String>;
    fn load_transaction(&self, id: &str) -> Result<TransactionJournal, String>;
    fn transactions(&self) -> Result<Vec<TransactionJournal>, String>;
    fn purge_transactions(&self) -> Result<usize, String>;
    fn run_elevated(&self, arguments: &[&str]) -> ElevationResult;
}

impl SettingsHost for super::clean_confirm::LiveHost {
    fn facts(&self) -> HostFacts {
        crate::platform::discover()
    }

    fn controls(&self) -> Vec<Control> {
        crate::catalog::all()
    }

    fn transactions_dir(&self) -> Result<PathBuf, String> {
        crate::journal::transactions_dir().map_err(|error| error.to_string())
    }

    fn load_transaction(&self, id: &str) -> Result<TransactionJournal, String> {
        crate::journal::load_transaction(id).map_err(|error| error.to_string())
    }

    fn transactions(&self) -> Result<Vec<TransactionJournal>, String> {
        crate::journal::list_transactions().map_err(|error| error.to_string())
    }

    fn purge_transactions(&self) -> Result<usize, String> {
        crate::journal::purge_transactions().map_err(|error| error.to_string())
    }

    fn run_elevated(&self, arguments: &[&str]) -> ElevationResult {
        let output = crate::platform::elevation::generate_elevated_output_path("privr-mcp-elev");
        let result = crate::platform::elevation::run_elevated(arguments, Some(&output));
        let _ = std::fs::remove_file(&output);
        result
    }
}

/// The refusal for a client that cannot put the question to the person.
fn needs_the_person(tool: &str, command: Result<String, &'static str>) -> ToolResult {
    let next = match command {
        Ok(command) => format!("Ask the person to run this in a terminal:\n\n  {command}"),
        Err(reason) => reason.to_owned(),
    };
    tool_error(format!(
        "Confirmation required: {tool} runs only after the person confirms it, and this client \
         did not declare MCP form elicitation. 'yes': true is set by the caller and is not \
         consent. Nothing was changed. {next}"
    ))
}

/// Render `arguments` as a command line for the shell the person most likely
/// uses: PowerShell on Windows, a POSIX shell elsewhere.
fn command_line(arguments: &[String]) -> Result<String, &'static str> {
    let mut line = "privr".to_owned();
    for argument in arguments {
        if argument.chars().any(char::is_control) {
            return Err(
                "An argument holds control characters, so no command is suggested. Ask the \
                 person to run 'privr plan' in a terminal and choose there.",
            );
        }
        line.push(' ');
        let plain = !argument.is_empty()
            && argument
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_./:".contains(c));
        if plain {
            line.push_str(argument);
        } else {
            let escaped = if cfg!(windows) { "''" } else { r"'\''" };
            line.push('\'');
            line.push_str(&argument.replace('\'', escaped));
            line.push('\'');
        }
    }
    Ok(line)
}

#[derive(Debug, Eq, PartialEq)]
enum ElevationDecision {
    NotRequired,
    Defer,
    Refuse,
}

fn automatic_elevation_decision(
    control: &Control,
    result: &ControlResult,
    elevated: bool,
    explicit: bool,
) -> ElevationDecision {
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

fn in_section(control: &Control, section: &str) -> bool {
    let wanted = section.to_ascii_lowercase();
    control
        .spec
        .section
        .to_ascii_lowercase()
        .starts_with(&wanted)
}

/// A validated `privr_apply` call.
struct ApplyRequest<'a> {
    filter: Option<&'a str>,
    section: Option<&'a str>,
    elevate: bool,
    policy_argument: Option<&'a str>,
    policy: Option<CustomPolicy>,
    accept_risk: Vec<String>,
    explicit_profile: Option<Profile>,
    explicit_workload: Option<WorkloadPersona>,
    profile: Profile,
    workload: Option<WorkloadPersona>,
    max_friction: Option<FrictionTier>,
}

impl<'a> ApplyRequest<'a> {
    fn parse(arguments: &'a Value) -> Result<Self, (i64, String)> {
        optional_bool(arguments, "yes")?;
        let policy_argument = optional_str(arguments, "policy")?;
        let policy = policy_argument.map(load_mcp_policy).transpose()?;
        let explicit_profile = optional_str(arguments, "profile")?
            .map(parse_profile)
            .transpose()?;
        let explicit_workload = optional_str(arguments, "workload")?
            .map(parse_workload)
            .transpose()?;
        let max_friction = optional_str(arguments, "max_friction")?
            .map(parse_max_friction)
            .transpose()?;
        let workload = if explicit_profile.is_none() && policy.is_none() {
            explicit_workload.or(Some(WorkloadPersona::General))
        } else {
            explicit_workload
        };
        Ok(Self {
            filter: optional_str(arguments, "control")?,
            section: optional_str(arguments, "section")?,
            elevate: optional_bool(arguments, "elevate")?.unwrap_or(false),
            accept_risk: optional_string_list(arguments, "accept_risk")?,
            profile: policy
                .as_ref()
                .map(|policy| policy.extends)
                .or(explicit_profile)
                .unwrap_or(Profile::Strict),
            policy_argument,
            policy,
            explicit_profile,
            explicit_workload,
            workload,
            max_friction,
        })
    }

    fn inline_policy(&self) -> bool {
        self.policy_argument.is_some_and(is_inline_policy)
    }

    fn profile_name(&self) -> String {
        if let Some(policy) = &self.policy {
            format!("custom (extends {})", policy.extends)
        } else if let Some(workload) = self.workload {
            format!("workload:{}", workload.as_str())
        } else {
            self.profile.as_str().to_owned()
        }
    }

    /// The CLI options that select the same changes. `controls` replaces the
    /// caller's own filter when the exact approved IDs are known.
    fn cli_selection(&self, workload: Option<WorkloadPersona>, controls: &[String]) -> Vec<String> {
        fn name<T: clap::ValueEnum>(value: &T) -> String {
            value
                .to_possible_value()
                .map(|possible| possible.get_name().to_owned())
                .unwrap_or_default()
        }
        let mut arguments = Vec::new();
        let mut option = |flag: &str, value: String| {
            arguments.push(flag.to_owned());
            arguments.push(value);
        };
        if let Some(workload) = workload {
            option("--workload", name(&workload));
        }
        if let Some(friction) = self.max_friction {
            option("--max-friction", name(&friction));
        }
        if let Some(policy) = self.policy_argument {
            option("--policy", policy.to_owned());
        } else if let Some(profile) = self.explicit_profile {
            option("--profile", name(&profile));
        }
        for id in &self.accept_risk {
            option("--accept-risk", id.clone());
        }
        for id in controls {
            option("--control", id.clone());
        }
        if let Some(section) = self.section {
            option("--section", section.to_owned());
        }
        arguments
    }

    fn terminal_command(&self) -> Result<String, &'static str> {
        if self.inline_policy() {
            return Err(
                "Ask the person to save the inline policy to a file, review it, and run \
                 'privr apply --policy <file>' in a terminal.",
            );
        }
        let controls: Vec<String> = self.filter.map(str::to_owned).into_iter().collect();
        let mut arguments = vec!["apply".to_owned()];
        arguments.extend(self.cli_selection(self.explicit_workload, &controls));
        if self.elevate {
            arguments.push("--elevate".to_owned());
        }
        command_line(&arguments)
    }

    fn mode(&self, control: &Control) -> Mode {
        let configured = self
            .policy
            .as_ref()
            .and_then(|policy| policy.controls.get(&control.spec.id))
            .and_then(|settings| settings.mode);
        let chosen = || match self.workload {
            Some(workload) => crate::engine::recommend::is_control_recommended_for_workload(
                &control.spec,
                workload,
                self.max_friction,
            ),
            None => control.spec.min_profile <= self.profile,
        };
        configured.unwrap_or_else(|| {
            if self.filter.is_some() || chosen() {
                Mode::Enforce
            } else {
                Mode::Ignore
            }
        })
    }

    fn exception(&self, control: &Control, resolution: &Resolution, today: &str) -> Exception {
        self.policy
            .iter()
            .flat_map(|policy| &policy.exceptions)
            .find(|exception| exception.control == control.spec.id)
            .filter(|exception| {
                resolution
                    .state
                    .as_ref()
                    .is_some_and(|state| state.0 == exception.accepted)
            })
            .map_or(Exception::None, |exception| exception.status(today))
    }
}

/// One setting an approved apply writes.
struct ApplyStep<'a> {
    control: &'a Control,
    current: String,
    desired: String,
}

/// What one apply would do on this host now.
struct ApplyPlan<'a> {
    steps: Vec<ApplyStep<'a>>,
    /// The steps run in an elevated child process.
    elevate: bool,
    unautomated: usize,
    withheld: usize,
    deferred: usize,
}

impl<'a> ApplyPlan<'a> {
    fn build(
        request: &ApplyRequest<'_>,
        context: &Context,
        controls: &'a [Control],
    ) -> Result<Self, String> {
        let host = context.host;
        let elevated = host.elevated == Fact::Known(true);
        let today = crate::policy::today_iso();
        let mut plan = Self {
            steps: Vec::new(),
            elevate: false,
            unautomated: 0,
            withheld: 0,
            deferred: 0,
        };
        for control in controls {
            if !control_selected(&control.spec.id, request.filter)
                || request
                    .section
                    .is_some_and(|section| !in_section(control, section))
            {
                continue;
            }
            let mut spec = control.spec.clone();
            crate::policy::apply_desired_override(
                &mut spec,
                request
                    .policy
                    .as_ref()
                    .and_then(|policy| policy.controls.get(&control.spec.id)),
            );
            let mode = request.mode(control);
            let resolution = if mode == Mode::Ignore
                || spec.applicability.resolve(host).applies != Applies::Yes
            {
                Resolution::skipped()
            } else {
                control.observe(context)
            };
            let exception = request.exception(control, &resolution, &today);
            let result = evaluate(&spec, mode, &resolution, host, exception);
            if result.outcome != Outcome::Drift || result.exception == Exception::Active {
                continue;
            }
            let accepted = request
                .accept_risk
                .iter()
                .any(|id| id == "all" || *id == control.spec.id);
            if control.spec.friction >= FrictionTier::Tier2WorkflowAltering && !accepted {
                plan.unautomated += 1;
                continue;
            }
            if result.remediation != Remediation::Automatic || control.apply.is_none() {
                plan.unautomated += 1;
                plan.withheld += usize::from(crate::report::withheld_by_management(&result));
                continue;
            }
            if request.elevate && !elevated && control.requires_elevation() {
                plan.elevate = true;
            } else {
                match automatic_elevation_decision(
                    control,
                    &result,
                    elevated,
                    request.filter.is_some(),
                ) {
                    ElevationDecision::Refuse => {
                        let how = if cfg!(windows) {
                            "run privr as Administrator"
                        } else {
                            "run privr with sudo"
                        };
                        return Err(format!(
                            "Control '{}' requires administrative privileges ({how}).",
                            control.spec.id
                        ));
                    }
                    ElevationDecision::Defer => {
                        plan.deferred += 1;
                        continue;
                    }
                    ElevationDecision::NotRequired => {}
                }
            }
            plan.steps.push(ApplyStep {
                control,
                current: state_name(&resolution),
                desired: spec.desired.0.clone(),
            });
        }
        Ok(plan)
    }

    fn digest(&self, request: &ApplyRequest<'_>) -> String {
        confirm::plan_digest(&json!({
            "tool": "privr_apply",
            "profile": request.profile_name(),
            "max_friction": request.max_friction.map(|tier| tier.as_str()),
            "policy": request.policy_argument,
            "accept_risk": request.accept_risk,
            "control": request.filter,
            "section": request.section,
            "elevate": self.elevate,
            "steps": self.steps.iter().map(|step| json!([
                step.control.spec.id, step.current, step.desired, step.control.requires_elevation(),
            ])).collect::<Vec<_>>(),
            "not_included": [self.unautomated, self.withheld, self.deferred],
        }))
    }

    fn message(&self, request: &ApplyRequest<'_>) -> String {
        let mut text = format!(
            "privr will change {} on this device. Profile: {}.\n",
            settings_label(self.steps.len()),
            request.profile_name()
        );
        for step in &self.steps {
            let control = step.control;
            text.push_str(&format!(
                "\n  {} ({})\n    {} to {}. {}. {}\n",
                control.title,
                control.spec.id,
                step.current,
                step.desired,
                scope(control),
                match control.spec.reversibility {
                    Reversibility::Exact =>
                        "privr can restore the earlier value while its journal record exists.",
                    Reversibility::Irreversible => "privr cannot undo this.",
                    Reversibility::RemoteEffect =>
                        "This acts beyond this device and cannot be recalled.",
                }
            ));
            if let Some(tradeoff) = control.tradeoff {
                text.push_str(&format!("    Tradeoff: {tradeoff}\n"));
            }
        }
        text.push('\n');
        if self.elevate {
            text.push_str(
                "These changes run in an administrator process, so the system may also ask for \
                 administrator approval. That process checks each setting again.\n",
            );
        }
        let left_out = self.unautomated + self.deferred;
        if left_out > 0 {
            text.push_str(&format!(
                "Not included: {} that differ from the profile.\n",
                settings_label(left_out)
            ));
        }
        text.push_str(
            "Accept with confirm on to make these changes. Decline or cancel to change nothing.",
        );
        text
    }
}

fn state_name(resolution: &Resolution) -> String {
    resolution
        .state
        .as_ref()
        .map_or_else(|| "unknown".to_owned(), |state| state.0.clone())
}

fn scope(control: &Control) -> &'static str {
    if control.requires_elevation() {
        "Machine setting, needs administrator rights"
    } else {
        "User setting, no administrator rights needed"
    }
}

fn settings_label(count: usize) -> String {
    format!(
        "{count} {}",
        crate::report::count_label(count, "setting", "settings")
    )
}

/// Run the `privr_apply` tool.
pub(super) fn apply_tool(
    arguments: &Value,
    allow_apply: bool,
    check_context: Option<&Context>,
    elicitation: Elicitation<'_>,
    tool_host: &dyn SettingsHost,
) -> ToolResult {
    if !allow_apply {
        return tool_error(
            "Tool 'privr_apply' is not available. The server must be launched with --allow-apply."
                .to_owned(),
        );
    }
    let request = ApplyRequest::parse(arguments)?;
    if !elicitation.form {
        return needs_the_person("privr_apply", request.terminal_command());
    }

    let discovered;
    let live;
    let context = match check_context {
        Some(context) => context,
        None => {
            discovered = tool_host.facts();
            live = Context::live(&discovered);
            &live
        }
    };
    let controls = tool_host.controls();
    let plan = match ApplyPlan::build(&request, context, &controls) {
        Ok(plan) => plan,
        Err(reason) => return tool_error(reason),
    };
    if plan.elevate && request.inline_policy() {
        return tool_error(
            "Elevated apply does not support inline policies; write the custom policy to a file \
             and pass its path as 'policy'."
                .to_owned(),
        );
    }
    #[cfg(test)]
    assert!(
        check_context.is_none(),
        "recorded MCP apply tests must stop before elevation or journal creation"
    );

    let directory = match tool_host.transactions_dir() {
        Ok(directory) => directory,
        Err(error) => return tool_error(error),
    };
    // With nothing to write there is nothing to ask about.
    if plan.steps.is_empty() {
        return apply_report(&request, &plan, context.host, None);
    }
    match confirm::review(&APPLY_FORM, elicitation, &plan.digest(&request), || {
        plan.message(&request)
    }) {
        Review::Ask(form) => return Ok(form),
        Review::Refused(what) => {
            return tool_error(format!(
                "The apply was {what} in the confirmation form. Nothing was changed."
            ));
        }
        Review::Approved => {}
    }

    if plan.elevate {
        return apply_elevated(&request, &plan, tool_host);
    }
    apply_steps(&request, &plan, context, &directory)
}

/// The child names every approved control, so it can write nothing else even
/// if the host changes before it starts.
fn apply_elevated(
    request: &ApplyRequest<'_>,
    plan: &ApplyPlan<'_>,
    tool_host: &dyn SettingsHost,
) -> ToolResult {
    let approved: Vec<String> = plan
        .steps
        .iter()
        .map(|step| step.control.spec.id.clone())
        .collect();
    let mut arguments: Vec<String> = ["apply", "--yes", "--format", "json"]
        .map(str::to_owned)
        .into();
    arguments.extend(request.cli_selection(request.workload, &approved));
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match tool_host.run_elevated(&arguments) {
        ElevationResult::Success {
            exit_code: 0,
            output,
        } => tool_success(output),
        ElevationResult::Success { exit_code, output } => tool_error(format!(
            "Elevated apply exited with code {exit_code}: {output}"
        )),
        ElevationResult::Cancelled => {
            tool_error("Elevation request was cancelled by user.".to_owned())
        }
        ElevationResult::Failed(error) => tool_error(format!("Elevation failed: {error}")),
    }
}

fn apply_steps(
    request: &ApplyRequest<'_>,
    plan: &ApplyPlan<'_>,
    context: &Context,
    directory: &Path,
) -> ToolResult {
    let now = std::time::SystemTime::now();
    let id = format!(
        "tx-{}-{}",
        now.duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        std::process::id()
    );
    let mut journal = TransactionJournal {
        schema: crate::journal::JOURNAL_SCHEMA,
        cleanup: None,
        transaction_id: id.clone(),
        timestamp: crate::report::format_rfc3339_utc(now),
        platform: context.host.platform.as_str().to_owned(),
        profile: request.profile_name(),
        operations: Vec::new(),
    };
    // Verify journal storage is writable before mutating system state.
    if let Err(error) = crate::journal::initialize_transaction(directory, &journal) {
        return tool_error(format!("Failed to initialize transaction journal: {error}"));
    }
    for step in &plan.steps {
        let control = step.control;
        if let Err(error) = journal.apply_operation(
            &control.spec.id,
            |journal| crate::journal::save_transaction_in(directory, journal),
            |prepare| control.apply_verified(context, prepare),
        ) {
            if journal.operations.is_empty() {
                let _ = std::fs::remove_file(directory.join(format!("{id}.json")));
            }
            return tool_error(format!(
                "Failed to apply {}: {error}. Applied {} prior changes (tx: {id}).",
                control.spec.id,
                journal.operations.iter().filter(|op| op.verified).count(),
            ));
        }
    }
    apply_report(request, plan, context.host, Some(&journal))
}

fn apply_report(
    request: &ApplyRequest<'_>,
    plan: &ApplyPlan<'_>,
    host: &HostFacts,
    journal: Option<&TransactionJournal>,
) -> ToolResult {
    let mut report = json!({
        "schema": 1,
        "profile": request.profile_name(),
        "workload": request.workload.map(|workload| workload.as_str()),
        "platform": host.platform.as_str(),
        "transaction_id": journal.map_or("", |journal| journal.transaction_id.as_str()),
        "applied_changes": journal.map_or(0, |journal| journal.operations.len()),
        "unautomated_drift": plan.unautomated,
        "requires_elevation_drift": plan.deferred
    });
    if let Value::Object(fields) = &mut report {
        fields.extend(crate::report::management_fields(host, plan.withheld));
    }
    tool_success(serde_json::to_string_pretty(&report).unwrap_or_default())
}

/// Run the `privr_rollback` tool.
pub(super) fn rollback_tool(
    arguments: &Value,
    allow_apply: bool,
    elicitation: Elicitation<'_>,
    tool_host: &dyn SettingsHost,
) -> ToolResult {
    if !allow_apply {
        return tool_error(
            "Tool 'privr_rollback' is not available. The server must be launched with \
             --allow-apply."
                .to_owned(),
        );
    }
    optional_bool(arguments, "yes")?;
    let id = optional_str(arguments, "transaction_id")?
        .ok_or((-32602, "Missing transaction_id".to_owned()))?;
    let section = optional_str(arguments, "section")?;
    if !crate::journal::is_valid_transaction_id(id) {
        return tool_error(format!("Invalid transaction identifier '{id}'."));
    }
    let terminal_command = |elevate: bool| {
        let mut command = vec!["rollback".to_owned(), id.to_owned()];
        if let Some(section) = section {
            command.extend(["--section".to_owned(), section.to_owned()]);
        }
        if elevate {
            command.push("--elevate".to_owned());
        }
        command_line(&command)
    };
    if !elicitation.form {
        return needs_the_person("privr_rollback", terminal_command(false));
    }

    let journal = match tool_host.load_transaction(id) {
        Ok(journal) => journal,
        Err(error) => return tool_error(format!("Transaction '{id}' not found: {error}")),
    };
    if journal.operations.is_empty() {
        if journal.profile.starts_with("clean:") {
            return tool_error(format!(
                "Transaction '{id}' is an irreversible residue clean and cannot be rolled back."
            ));
        }
        return tool_error(format!(
            "Transaction '{id}' contains no operations to roll back."
        ));
    }
    let host = tool_host.facts();
    if journal.platform != host.platform.as_str() {
        return tool_error(format!(
            "Transaction '{id}' was recorded on '{}' and cannot be rolled back on '{}'.",
            journal.platform,
            host.platform.as_str()
        ));
    }
    let context = Context::live(&host);
    let controls = tool_host.controls();
    let matching: Vec<_> = journal
        .operations
        .iter()
        .map(|op| (op, controls.iter().find(|c| c.spec.id == op.control_id)))
        .filter(|(_, control)| {
            section.is_none_or(|section| control.is_some_and(|c| in_section(c, section)))
        })
        .collect();
    if matching.is_empty()
        && let Some(section) = section
    {
        return tool_error(format!(
            "No operations in transaction '{id}' match section '{section}'."
        ));
    }
    let selected = matching.len();
    let steps: Vec<_> = matching
        .into_iter()
        .rev()
        .filter_map(|(op, control)| {
            control
                .filter(|control| control.rollback.is_some())
                .map(|control| (op, control, state_name(&control.observe(&context))))
        })
        .collect();
    if host.elevated != Fact::Known(true)
        && let Some((_, control, _)) = steps
            .iter()
            .find(|(_, control, _)| control.requires_elevation())
    {
        let next = terminal_command(true)
            .map(|command| format!("Ask the person to run this in a terminal:\n\n  {command}"))
            .unwrap_or_else(str::to_owned);
        return tool_error(format!(
            "Restoring '{}' requires administrative privileges. Nothing was changed. {next}",
            control.spec.id
        ));
    }

    if !steps.is_empty() {
        let digest = confirm::plan_digest(&json!({
            "tool": "privr_rollback",
            "transaction": id,
            "section": section,
            "steps": steps.iter().map(|(op, control, current)| json!([
                op, current, control.requires_elevation(),
            ])).collect::<Vec<_>>(),
            "skipped": selected - steps.len(),
        }));
        let message = || {
            let mut text = format!(
                "privr will restore {} changed by transaction {id}.\n",
                settings_label(steps.len())
            );
            for (op, control, current) in &steps {
                text.push_str(&format!(
                    "\n  {} ({})\n    Currently {current}. {}. {}.\n",
                    control.title,
                    control.spec.id,
                    if op.preimage.is_some() {
                        "Writes back the recorded earlier value"
                    } else {
                        "Removes the value privr wrote, because none existed before"
                    },
                    scope(control)
                ));
            }
            if selected > steps.len() {
                text.push_str(&format!(
                    "\nSkipped: {} this version of privr cannot restore.\n",
                    settings_label(selected - steps.len())
                ));
            }
            text.push_str(
                "\nThis can turn optional data sharing back on. A setting that something else \
                 changed since is left alone and stops the restore.\nAccept with confirm on to \
                 restore these settings. Decline or cancel to change nothing.",
            );
            text
        };
        match confirm::review(&ROLLBACK_FORM, elicitation, &digest, message) {
            Review::Ask(form) => return Ok(form),
            Review::Refused(what) => {
                return tool_error(format!(
                    "The rollback was {what} in the confirmation form. Nothing was changed."
                ));
            }
            Review::Approved => {}
        }
    }

    let mut restored = 0;
    for (op, control, _) in &steps {
        match control.rollback(&context, op) {
            Some(Ok(changed)) => restored += usize::from(changed),
            Some(Err(error)) => {
                return tool_error(format!(
                    "Conflict during rollback of {}: {error}. Restored {restored} operations.",
                    control.spec.id
                ));
            }
            None => {}
        }
    }
    let mut report = json!({
        "schema": 1,
        "transaction_id": id,
        "restored_changes": restored
    });
    if let Some(section) = section {
        report["section"] = json!(section);
    }
    tool_success(serde_json::to_string_pretty(&report).unwrap_or_default())
}

/// Run a `privr_history` purge.
pub(super) fn purge_tool(
    allow_apply: bool,
    elicitation: Elicitation<'_>,
    tool_host: &dyn SettingsHost,
) -> ToolResult {
    if !allow_apply {
        return Err((
            -32600,
            "privr_history purge requires server launched with --allow-apply".to_owned(),
        ));
    }
    if !elicitation.form {
        return needs_the_person(
            "privr_history purge",
            command_line(&["history".to_owned(), "--purge".to_owned()]),
        );
    }
    let mut records = match tool_host.transactions() {
        Ok(records) => records,
        Err(error) => return tool_error(error),
    };
    if !records.is_empty() {
        records.sort_by(|a, b| a.transaction_id.cmp(&b.transaction_id));
        let digest = confirm::plan_digest(&json!({
            "tool": "privr_history",
            "purge": records,
        }));
        let message = || {
            let settings = records
                .iter()
                .filter(|record| !record.operations.is_empty())
                .count();
            format!(
                "privr will permanently delete {} {} from its history on this device.\n\n\
                 {settings} of them {} prior values that 'privr undo' needs. After deletion \
                 privr cannot restore those settings. Your current settings do not change.\n\n\
                 Accept with confirm on to delete the history. Decline or cancel to keep it.",
                records.len(),
                crate::report::count_label(records.len(), "record", "records"),
                if settings == 1 { "holds" } else { "hold" },
            )
        };
        match confirm::review(&PURGE_FORM, elicitation, &digest, message) {
            Review::Ask(form) => return Ok(form),
            Review::Refused(what) => {
                return tool_error(format!(
                    "The purge was {what} in the confirmation form. Nothing was deleted."
                ));
            }
            Review::Approved => {}
        }
    }
    let purged = if records.is_empty() {
        0
    } else {
        match tool_host.purge_transactions() {
            Ok(purged) => purged,
            Err(error) => {
                return Err((
                    -32603,
                    format!("Failed to purge transaction history: {error}"),
                ));
            }
        }
    };
    tool_success(serde_json::to_string_pretty(&json!({"purged": purged})).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::super::clean_confirm::tests::DisposableHost;
    use super::super::tests::{form_capabilities, modern_call, tool_text};
    use super::*;
    use crate::catalog::{AppliedOp, PrepareOperation};
    use crate::engine::evaluate::{ControlSpec, SemanticState};
    use crate::journal::{OperationJournal, load_transaction_in, save_transaction_in};
    use crate::model::evidence::RawValue;
    use crate::model::host::{ManagementSource, Platform};
    use crate::model::outcome::Maturity;
    use crate::model::posture::PostureDimension;

    thread_local! {
        /// Synthetic settings, one per control. Each test has its own thread.
        static VALUES: RefCell<[u32; 3]> = const { RefCell::new([1; 3]) };
        static WRITES: Cell<usize> = const { Cell::new(0) };
        static ELEVATED: RefCell<Vec<Vec<String>>> = const { RefCell::new(Vec::new()) };
    }

    fn values() -> [u32; 3] {
        VALUES.with_borrow(|values| *values)
    }

    fn set(index: usize, value: u32) {
        VALUES.with_borrow_mut(|values| values[index] = value);
    }

    fn write(index: usize, value: u32) {
        WRITES.set(WRITES.get() + 1);
        set(index, value);
    }

    fn probe<const N: usize>(_: &Context) -> Resolution {
        Resolution::determined(
            SemanticState::new(match values()[N] {
                0 => "disabled",
                1 => "enabled",
                _ => "elsewhere",
            }),
            ManagementSource::User,
        )
    }

    fn apply<const N: usize>(_: &Context, prepare: &mut PrepareOperation) -> Result<(), String> {
        prepare(AppliedOp {
            target_key: format!("synthetic:{N}"),
            preimage: Some(RawValue::u32(values()[N])),
            postimage: RawValue::u32(0),
        })?;
        write(N, 0);
        Ok(())
    }

    fn rollback<const N: usize>(_: &Context, op: &OperationJournal) -> Result<bool, String> {
        if op.postimage.as_u32() != Some(values()[N]) {
            return Err("Conflict detected: current value has changed externally".to_owned());
        }
        write(
            N,
            op.preimage.as_ref().and_then(RawValue::as_u32).unwrap_or(1),
        );
        Ok(true)
    }

    fn control<const N: usize>(id: &str, title: &'static str, machine: bool) -> Control {
        Control {
            spec: ControlSpec {
                id: id.to_owned(),
                title: title.to_owned(),
                section: if machine { "machine" } else { "sharing" }.to_owned(),
                dimension: PostureDimension::BehavioralCommercial,
                friction: FrictionTier::Tier0Transparent,
                applicability: Default::default(),
                desired: SemanticState::new("disabled"),
                reversibility: Reversibility::Exact,
                maturity: Maturity::Automated,
                verified_through: None,
                remediation: Remediation::Automatic,
                remediation_reason: None,
                min_profile: Profile::Baseline,
                requires_elevation: machine,
            },
            title,
            summary: "Synthetic setting.",
            rationale: "Synthetic setting.",
            tradeoff: None,
            mitigation: None,
            sources: &[],
            probe: probe::<N>,
            apply: Some(apply::<N>),
            rollback: Some(rollback::<N>),
        }
    }

    impl SettingsHost for DisposableHost {
        fn facts(&self) -> HostFacts {
            let mut host = HostFacts::unknown(Platform::current());
            host.elevated = Fact::Known(false);
            host
        }

        fn controls(&self) -> Vec<Control> {
            vec![
                control::<0>("test.sharing.one", "First sharing", false),
                control::<1>("test.sharing.two", "Second sharing", false),
                control::<2>("test.machine.three", "Machine sharing", true),
            ]
        }

        fn transactions_dir(&self) -> Result<PathBuf, String> {
            Ok(self.root.join("journal"))
        }

        fn load_transaction(&self, id: &str) -> Result<TransactionJournal, String> {
            load_transaction_in(&self.root.join("journal"), id).map_err(|error| error.to_string())
        }

        fn transactions(&self) -> Result<Vec<TransactionJournal>, String> {
            Ok(crate::journal::list_transactions_in(
                &self.root.join("journal"),
            ))
        }

        fn purge_transactions(&self) -> Result<usize, String> {
            crate::journal::purge_transactions_in(&self.root.join("journal"))
                .map_err(|error| error.to_string())
        }

        fn run_elevated(&self, arguments: &[&str]) -> ElevationResult {
            ELEVATED.with_borrow_mut(|calls| {
                calls.push(arguments.iter().map(|&a| a.to_owned()).collect());
            });
            ElevationResult::Success {
                exit_code: 0,
                output: "synthetic elevated output".to_owned(),
            }
        }
    }

    fn call(host: &DisposableHost, tool: &str, arguments: &Value, retry: Value) -> Value {
        modern_call(
            host,
            true,
            form_capabilities(),
            tool,
            arguments.clone(),
            retry,
        )
    }

    fn form_key(tool: &str) -> String {
        format!("{tool}_confirm")
    }

    fn answer(tool: &str, state: &Value, action: &str, confirm: bool) -> Value {
        json!({
            "inputResponses": {
                form_key(tool): {"action": action, "content": {"confirm": confirm}}
            },
            "requestState": state,
        })
    }

    /// The form's message and the receipt to send back.
    fn form(tool: &str, response: &Value) -> (String, Value) {
        let result = &response["result"];
        assert_eq!(result["resultType"], "input_required", "{response}");
        let params = &result["inputRequests"][form_key(tool)]["params"];
        assert_eq!(params["mode"], "form");
        assert_eq!(params["requestedSchema"]["required"], json!(["confirm"]));
        assert_eq!(
            params["requestedSchema"]["properties"]["confirm"]["default"],
            false
        );
        (
            params["message"].as_str().expect("message").to_owned(),
            result["requestState"].clone(),
        )
    }

    fn save(host: &DisposableHost, id: &str, controls: &[&str]) {
        let journal = TransactionJournal {
            schema: crate::journal::JOURNAL_SCHEMA,
            transaction_id: id.to_owned(),
            timestamp: "2027-01-01T00:00:00Z".to_owned(),
            platform: Platform::current().as_str().to_owned(),
            profile: "strict".to_owned(),
            operations: controls
                .iter()
                .map(|id| OperationJournal {
                    control_id: (*id).to_owned(),
                    target_key: "synthetic".to_owned(),
                    preimage: Some(RawValue::u32(1)),
                    postimage: RawValue::u32(0),
                    verified: true,
                })
                .collect(),
            cleanup: None,
        };
        save_transaction_in(&host.root.join("journal"), &journal).expect("saved");
    }

    const TX: &str = "tx-synthetic-1";

    /// One consequential call per tool, its starting state, and whether it ran.
    struct Case {
        tool: &'static str,
        arguments: Value,
        /// The same call with a different scope.
        other: Option<Value>,
        prepare: fn(&DisposableHost),
        /// Change what the call would do after the form was shown.
        drift: fn(&DisposableHost),
        ran: fn(&DisposableHost) -> bool,
    }

    fn cases() -> Vec<Case> {
        vec![
            Case {
                tool: "privr_apply",
                arguments: json!({"section": "sharing"}),
                other: Some(json!({"control": "test.sharing.one"})),
                prepare: |_| VALUES.set([1; 3]),
                drift: |_| set(1, 0),
                ran: |_| values()[0] == 0,
            },
            Case {
                tool: "privr_rollback",
                arguments: json!({"transaction_id": TX}),
                other: Some(json!({"transaction_id": TX, "section": "sharing"})),
                prepare: |host| {
                    VALUES.set([0; 3]);
                    save(host, TX, &["test.sharing.one", "test.sharing.two"]);
                },
                drift: |_| set(1, 7),
                ran: |_| values()[0] == 1,
            },
            Case {
                tool: "privr_history",
                arguments: json!({"purge": true}),
                other: None,
                prepare: |host| save(host, TX, &["test.sharing.one"]),
                drift: |host| save(host, "tx-synthetic-2", &[]),
                ran: |host| host.transactions().unwrap().is_empty(),
            },
        ]
    }

    fn host_for(case: &Case, name: &str) -> DisposableHost {
        let host = DisposableHost::new(&format!("{name}-{}", case.tool), &["test.a"]);
        (case.prepare)(&host);
        WRITES.set(0);
        host
    }

    fn assert_untouched(case: &Case, host: &DisposableHost) {
        assert!(!(case.ran)(host), "{} ran", case.tool);
        assert_eq!(WRITES.get(), 0, "{}", case.tool);
    }

    #[test]
    fn an_accepted_form_runs_the_shown_plan_once() {
        for case in cases() {
            let host = host_for(&case, "accept");
            // A caller-set "yes" neither skips the form nor is needed.
            let mut arguments = case.arguments.clone();
            arguments["yes"] = json!(true);
            let (message, state) = form(case.tool, &call(&host, case.tool, &arguments, json!({})));
            assert_untouched(&case, &host);
            assert!(message.contains("Decline or cancel"), "{message}");

            let yes = answer(case.tool, &state, "accept", true);
            let done = call(&host, case.tool, &arguments, yes.clone());
            assert_eq!(done["result"]["isError"], false, "{done}");
            assert!((case.ran)(&host), "{}", case.tool);

            // The same receipt for the same plan asks again.
            (case.prepare)(&host);
            WRITES.set(0);
            form(case.tool, &call(&host, case.tool, &arguments, yes));
            assert_untouched(&case, &host);
        }
    }

    #[test]
    fn decline_cancel_and_an_unset_confirm_change_nothing() {
        for case in cases() {
            for (action, confirm) in [("decline", true), ("cancel", true), ("accept", false)] {
                let host = host_for(&case, "refuse");
                let (_, state) = form(
                    case.tool,
                    &call(&host, case.tool, &case.arguments, json!({})),
                );
                let response = call(
                    &host,
                    case.tool,
                    &case.arguments,
                    answer(case.tool, &state, action, confirm),
                );
                assert_eq!(response["result"]["isError"], true, "{response}");
                assert!(tool_text(&response).contains("Nothing was"), "{response}");
                assert_untouched(&case, &host);
            }
        }
    }

    #[test]
    fn a_stale_plan_other_arguments_or_a_bad_receipt_asks_again() {
        for case in cases() {
            let host = host_for(&case, "stale");
            let (_, state) = form(
                case.tool,
                &call(&host, case.tool, &case.arguments, json!({})),
            );
            let mut tampered = state.as_str().unwrap().to_owned();
            let last = if tampered.ends_with('0') { '1' } else { '0' };
            tampered.pop();
            tampered.push(last);
            for bad in [json!(tampered), json!("v1.0.x.y"), json!("")] {
                let response = call(
                    &host,
                    case.tool,
                    &case.arguments,
                    answer(case.tool, &bad, "accept", true),
                );
                form(case.tool, &response);
                assert_untouched(&case, &host);
            }
            let missing = json!({"inputResponses": {
                form_key(case.tool): {"action": "accept", "content": {"confirm": true}}
            }});
            form(case.tool, &call(&host, case.tool, &case.arguments, missing));
            assert_untouched(&case, &host);

            let yes = answer(case.tool, &state, "accept", true);
            if let Some(other) = &case.other {
                form(case.tool, &call(&host, case.tool, other, yes.clone()));
                assert_untouched(&case, &host);
            }
            (case.drift)(&host);
            form(case.tool, &call(&host, case.tool, &case.arguments, yes));
            assert_untouched(&case, &host);
        }
    }

    #[test]
    fn a_receipt_from_one_tool_never_approves_another() {
        let host = DisposableHost::new("cross-tool", &["test.a"]);
        save(&host, TX, &["test.sharing.one"]);
        VALUES.set([1; 3]);
        let apply = json!({"section": "sharing"});
        let (_, state) = form(
            "privr_apply",
            &call(&host, "privr_apply", &apply, json!({})),
        );
        let purge = json!({"purge": true});
        form(
            "privr_history",
            &call(
                &host,
                "privr_history",
                &purge,
                answer("privr_history", &state, "accept", true),
            ),
        );
        assert_eq!(host.transactions().unwrap().len(), 1);
    }

    #[test]
    fn a_client_without_forms_is_refused_with_the_terminal_command() {
        for (tool, arguments, command) in [
            (
                "privr_apply",
                json!({"yes": true, "control": "test.sharing", "profile": "strict"}),
                "privr apply --profile strict --control test.sharing",
            ),
            (
                "privr_rollback",
                json!({"yes": true, "transaction_id": TX}),
                "privr rollback tx-synthetic-1",
            ),
            (
                "privr_history",
                json!({"yes": true, "purge": true}),
                "privr history --purge",
            ),
        ] {
            let host = DisposableHost::new(&format!("noform-{tool}"), &["test.a"]);
            VALUES.set([1; 3]);
            WRITES.set(0);
            save(&host, TX, &["test.sharing.one"]);
            for capabilities in [json!({}), json!({"elicitation": {"url": {}}})] {
                // Claiming an answer does not help either.
                let response = modern_call(
                    &host,
                    true,
                    capabilities,
                    tool,
                    arguments.clone(),
                    answer(tool, &json!("v1.0.x.y"), "accept", true),
                );
                assert_eq!(response["result"]["isError"], true, "{response}");
                let text = tool_text(&response);
                assert!(text.contains("Nothing was changed"), "{text}");
                assert!(text.ends_with(command), "{text}");
                assert!(response["result"].get("inputRequests").is_none());
            }
            assert_eq!(WRITES.get(), 0);
            assert_eq!(host.transactions().unwrap().len(), 1);

            // --allow-apply stays required for a client that has forms.
            let closed = modern_call(
                &host,
                false,
                form_capabilities(),
                tool,
                arguments,
                json!({}),
            );
            assert_eq!(closed["result"]["isError"], true);
            assert!(tool_text(&closed).contains("--allow-apply"));
        }
    }

    #[test]
    fn suggested_commands_parse_and_quote_caller_text() {
        use clap::Parser;
        let arguments = json!({
            "workload": "developer", "max_friction": "tier1-cosmetic", "accept_risk": "a.b",
            "control": "x; rm -rf ~ 'y'", "section": "sharing", "elevate": true
        });
        let request = ApplyRequest::parse(&arguments).expect("request");
        let line = request.terminal_command().expect("command");
        let quoted = if cfg!(windows) {
            "--control 'x; rm -rf ~ ''y'''"
        } else {
            r"--control 'x; rm -rf ~ '\''y'\'''"
        };
        assert!(line.contains(quoted), "{line}");
        let mut argv = vec!["privr".to_owned(), "apply".to_owned()];
        argv.extend(request.cli_selection(request.explicit_workload, &["a.b".to_owned()]));
        argv.push("--elevate".to_owned());
        assert!(crate::cli::Cli::try_parse_from(&argv).is_ok(), "{argv:?}");

        assert!(command_line(&["a\u{1b}[2J".to_owned()]).is_err());
        let inline = json!({"policy": "{\"schema\":1,\"extends\":\"baseline\"}"});
        let inline = ApplyRequest::parse(&inline).expect("request");
        assert!(inline.terminal_command().unwrap_err().contains("<file>"));
    }

    #[test]
    fn elevated_apply_arguments_parse_for_all_workloads_and_friction_tiers() {
        use clap::Parser;
        for workload in [
            "general",
            "developer",
            "creative",
            "mobile",
            "high-assurance",
        ] {
            for tier in [
                "tier0-transparent",
                "tier1-cosmetic",
                "tier2-workflow-altering",
                "tier3-incompatible-or-tradeoff",
            ] {
                let arguments = json!({"workload": workload, "max_friction": tier});
                let request = ApplyRequest::parse(&arguments).expect("request");
                let mut argv: Vec<String> = ["privr", "apply", "--yes", "--format", "json"]
                    .map(str::to_owned)
                    .into();
                argv.extend(request.cli_selection(request.workload, &["a.b".to_owned()]));
                assert!(crate::cli::Cli::try_parse_from(&argv).is_ok(), "{argv:?}");
            }
        }
    }

    #[test]
    fn the_apply_form_names_each_change_and_what_is_left_out() {
        let host = DisposableHost::new("apply-form", &["test.a"]);
        VALUES.set([1, 0, 1]);
        let (message, state) = form(
            "privr_apply",
            &call(&host, "privr_apply", &json!({}), json!({})),
        );
        for expected in [
            "change 1 setting",
            "First sharing (test.sharing.one)",
            "enabled to disabled",
            "no administrator rights",
            "can restore the earlier value",
            "Not included: 1 setting",
        ] {
            assert!(message.contains(expected), "{expected}: {message}");
        }
        assert!(!message.contains("test.sharing.two"), "{message}");
        let done = call(
            &host,
            "privr_apply",
            &json!({}),
            answer("privr_apply", &state, "accept", true),
        );
        let report: Value = serde_json::from_str(tool_text(&done)).expect("report");
        assert_eq!(report["applied_changes"], 1);
        assert_eq!(report["requires_elevation_drift"], 1);
        assert_eq!(values(), [0, 0, 1]);
        // The change was journaled, so the rollback form can offer it.
        let id = report["transaction_id"].as_str().expect("id").to_owned();
        let undo = json!({"transaction_id": id});
        let (message, state) = form(
            "privr_rollback",
            &call(&host, "privr_rollback", &undo, json!({})),
        );
        assert!(message.contains("Currently disabled"), "{message}");
        assert!(message.contains("turn optional data sharing back on"));
        let undone = call(
            &host,
            "privr_rollback",
            &undo,
            answer("privr_rollback", &state, "accept", true),
        );
        assert_eq!(undone["result"]["isError"], false, "{undone}");
        assert_eq!(values(), [1, 0, 1]);
    }

    #[test]
    fn nothing_to_do_needs_no_form() {
        let host = DisposableHost::new("noop", &["test.a"]);
        VALUES.set([0; 3]);
        WRITES.set(0);
        let apply = call(&host, "privr_apply", &json!({}), json!({}));
        assert_eq!(apply["result"]["isError"], false, "{apply}");
        assert!(tool_text(&apply).contains("\"applied_changes\": 0"));
        let purge = call(&host, "privr_history", &json!({"purge": true}), json!({}));
        assert!(tool_text(&purge).contains("\"purged\": 0"), "{purge}");
        assert_eq!(WRITES.get(), 0);
        assert!(!host.root.join("journal").exists());
    }

    #[test]
    fn an_elevated_apply_is_confirmed_first_and_names_only_approved_controls() {
        let host = DisposableHost::new("elevate", &["test.a"]);
        VALUES.set([0, 0, 1]);
        ELEVATED.take();
        let arguments = json!({"elevate": true});
        let (message, state) = form(
            "privr_apply",
            &call(&host, "privr_apply", &arguments, json!({})),
        );
        assert!(message.contains("administrator approval"), "{message}");
        assert!(ELEVATED.with_borrow(Vec::is_empty));
        let done = call(
            &host,
            "privr_apply",
            &arguments,
            answer("privr_apply", &state, "accept", true),
        );
        assert_eq!(tool_text(&done), "synthetic elevated output");
        let calls = ELEVATED.take();
        assert_eq!(calls.len(), 1);
        let named: Vec<_> = calls[0]
            .windows(2)
            .filter(|pair| pair[0] == "--control")
            .map(|pair| pair[1].as_str())
            .collect();
        assert_eq!(named, ["test.machine.three"]);

        // Without elevation an explicit machine control is refused up front.
        let refused = call(
            &host,
            "privr_apply",
            &json!({"control": "test.machine.three"}),
            json!({}),
        );
        assert_eq!(refused["result"]["isError"], true);
        assert!(tool_text(&refused).contains("administrative privileges"));
        assert!(ELEVATED.with_borrow(Vec::is_empty));
    }

    #[test]
    fn a_machine_rollback_is_refused_before_any_restore() {
        let host = DisposableHost::new("machine-rollback", &["test.a"]);
        VALUES.set([0; 3]);
        WRITES.set(0);
        save(&host, TX, &["test.machine.three", "test.sharing.one"]);
        let response = call(
            &host,
            "privr_rollback",
            &json!({"transaction_id": TX}),
            json!({}),
        );
        assert_eq!(response["result"]["isError"], true);
        assert!(
            tool_text(&response).ends_with("privr rollback tx-synthetic-1 --elevate"),
            "{response}"
        );
        assert_eq!(WRITES.get(), 0);
    }

    #[test]
    fn automatic_elevation_decision_uses_synthetic_capability_and_effective_privilege() {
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
}
