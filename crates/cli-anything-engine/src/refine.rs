//! R5 Iterative Coverage Expansion, Persistent Human Rules, and Obligation Waivers.

use crate::gate::{GateReport, run_workspace_gate};
use crate::safefile::{CheckpointEntry, acquire_workspace_lock, append_checkpoint, atomic_write_checked};
use crate::workspace::ObligationItem;
use cli_anything_evidence::{ErrorKind, EvidenceLedger, ToolError, sha256_hex};
use cli_anything_inspect::{
    FusionConflict, SynthesisBundle, classify_input, enforce_policy, fuse_specs,
    synthesize_from_dbus_xml, synthesize_from_graphql_sdl, synthesize_from_har,
    synthesize_from_openapi, synthesize_from_sdef_xml,
};
use cli_anything_ir::{PolicyMode, TargetSpec, compile_target_to_clispec};
use cli_anything_wire::{
    CassetteCaseMeta, CassetteLockfile, load_cassette_jsonl, scan_for_unredacted_secrets,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// Single persisted human guidance rule stored in `<ws>/rules.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleEntry {
    pub id: String,
    pub text: String,
}

/// Summary returned by [`refine_workspace`] after fusing new input into an existing workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefineReport {
    pub added_endpoints: Vec<String>,
    pub conflicts: Vec<FusionConflict>,
    pub rules_preserved: usize,
    pub task_md_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ObligationsFile {
    pub schema_version: u32,
    #[serde(default)]
    pub items: Vec<ObligationItem>,
}

/// Appends a human guidance rule to `<ws>/rules.jsonl`, preserving all existing rules
/// and blocking any rule text that contains unredacted secrets.
pub fn add_workspace_rule(ws_dir: &Path, text: &str) -> Result<RuleEntry, ToolError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "rule text must not be empty",
        ));
    }

    let secret_hits = scan_for_unredacted_secrets(trimmed);
    if !secret_hits.is_empty() {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            format!(
                "refused to persist rule containing unredacted secret: {}",
                secret_hits.join("; ")
            ),
        ));
    }

    let rules_path = ws_dir.join("rules.jsonl");
    let existing = match fs::read_to_string(&rules_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(ToolError::new(
                ErrorKind::Internal,
                format!("failed to read '{}': {e}", rules_path.display()),
            ));
        }
    };

    let digest = sha256_hex(trimmed.as_bytes());
    let entry = RuleEntry {
        id: format!("rule_{}", &digest[..12]),
        text: trimmed.to_string(),
    };
    let line = serde_json::to_string(&entry).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to serialize rule entry: {e}"),
        )
    })?;

    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(&line);
    updated.push('\n');

    atomic_write_checked(&rules_path, updated.as_bytes(), false)?;
    Ok(entry)
}

/// Lists all persisted rules in `<ws>/rules.jsonl`.
///
/// Supports both canonical [`RuleEntry`] lines (`{"id":...,"text":...}`) and legacy
/// `{"rule":...}` lines for backward compatibility.
pub fn list_workspace_rules(ws_dir: &Path) -> Result<Vec<RuleEntry>, ToolError> {
    let rules_path = ws_dir.join("rules.jsonl");
    let raw = match fs::read_to_string(&rules_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(ToolError::new(
                ErrorKind::Internal,
                format!("failed to read '{}': {e}", rules_path.display()),
            ));
        }
    };

    let mut out = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<RuleEntry>(trimmed) {
            out.push(entry);
            continue;
        }
        let val: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
            ToolError::new(
                ErrorKind::Usage,
                format!(
                    "invalid JSONL in '{}' at line {}: {e}",
                    rules_path.display(),
                    idx + 1
                ),
            )
        })?;
        if let Some(legacy_text) = val.get("rule").and_then(serde_json::Value::as_str) {
            out.push(RuleEntry {
                id: format!("rule_{:04}", idx + 1),
                text: legacy_text.to_string(),
            });
        } else {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!(
                    "unrecognized rule entry at line {} of '{}'",
                    idx + 1,
                    rules_path.display()
                ),
            ));
        }
    }
    Ok(out)
}

/// Persists a human waiver for obligation `id` in `<ws>/obligations.toml` with the given `reason`.
pub fn waive_workspace_obligation(
    ws_dir: &Path,
    id: &str,
    reason: &str,
) -> Result<ObligationItem, ToolError> {
    let id_trimmed = id.trim();
    let reason_trimmed = reason.trim();
    if id_trimmed.is_empty() || reason_trimmed.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "obligation id and waiver reason must both be non-empty",
        ));
    }

    let secret_hits = scan_for_unredacted_secrets(reason_trimmed);
    if !secret_hits.is_empty() {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            format!(
                "refused to persist waiver reason containing unredacted secret: {}",
                secret_hits.join("; ")
            ),
        ));
    }

    let ob_path = ws_dir.join("obligations.toml");
    let raw = fs::read_to_string(&ob_path).map_err(|e| {
        ToolError::new(
            ErrorKind::NotFound,
            format!("cannot read workspace obligations '{}': {e}", ob_path.display()),
        )
    })?;

    let mut file: ObligationsFile = toml::from_str(&raw).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid TOML in '{}': {e}", ob_path.display()),
        )
    })?;

    let Some(item) = file.items.iter_mut().find(|i| i.id == id_trimmed) else {
        return Err(ToolError::new(
            ErrorKind::NotFound,
            format!("obligation '{id_trimmed}' not found in '{}'", ob_path.display()),
        ));
    };

    item.status = "waived".to_string();
    item.detail = format!("{} [waived: {}]", item.detail, reason_trimmed);
    let updated_item = item.clone();

    let rendered = toml::to_string_pretty(&file).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to serialize obligations.toml: {e}"),
        )
    })?;
    atomic_write_checked(&ob_path, rendered.as_bytes(), false)?;

    Ok(updated_item)
}

/// Ingests a new HAR 1.2, OpenAPI JSON, GraphQL SDL, D-Bus XML, or macOS SDEF XML input,
/// fuses it with `<ws>/specs/target-ir.json` via [`cli_anything_inspect::fuse_specs`],
/// preserves `rules.jsonl`, updates `specs/target-ir.json`, `specs/clispec.v0.3.json`,
/// and `evidence/ledger.jsonl`, and writes a compact `TASK.md` summary for optional
/// bounded agent refinement.
pub fn refine_workspace(
    ws_dir: &Path,
    new_input: &Path,
    policy: PolicyMode,
) -> Result<RefineReport, ToolError> {
    let _lock = acquire_workspace_lock(ws_dir)?;

    let ir_path = ws_dir.join("specs/target-ir.json");
    let existing_raw = fs::read_to_string(&ir_path).map_err(|e| {
        ToolError::new(
            ErrorKind::NotFound,
            format!("cannot read existing TargetSpec '{}': {e}", ir_path.display()),
        )
        .with_hint("Run 'cli-anything synthesize' first to initialize the workspace")
    })?;
    let existing_target: TargetSpec = serde_json::from_str(&existing_raw).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid TargetSpec JSON in '{}': {e}", ir_path.display()),
        )
    })?;

    let rules_preserved = list_workspace_rules(ws_dir)?.len();

    let input_str = new_input.to_string_lossy();
    let (_kind, format) = classify_input(&input_str);
    enforce_policy(format, policy)?;

    let raw_input = fs::read_to_string(new_input).map_err(|e| {
        ToolError::new(
            ErrorKind::NotFound,
            format!("cannot read refine input '{}': {e}", new_input.display()),
        )
    })?;

    let source_name = new_input
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("refine-input")
        .to_string();

    let cli_name = existing_target.cli_name.clone();
    let is_wire_input = format == "har-1.2";

    let new_bundle: SynthesisBundle = match format {
        "har-1.2" => synthesize_from_har(&cli_name, &source_name, &raw_input, policy)?,
        "openapi-or-json" => synthesize_from_openapi(&cli_name, &source_name, &raw_input, policy)?,
        "graphql-sdl" => synthesize_from_graphql_sdl(
            &cli_name,
            &source_name,
            &raw_input,
            &existing_target.base_url,
            policy,
        )?,
        "dbus-xml" => synthesize_from_dbus_xml(&cli_name, &source_name, &raw_input, policy)?,
        "sdef-xml" => synthesize_from_sdef_xml(&cli_name, &source_name, &raw_input, policy)?,
        _ => {
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!(
                    "format '{format}' is not supported for workspace refine; supply HAR, OpenAPI JSON, GraphQL SDL, D-Bus XML, or SDEF XML"
                ),
            ));
        }
    };

    // Observed wire truth takes precedence on conflicts.
    let fusion = if is_wire_input {
        fuse_specs(&existing_target, &new_bundle.target)
    } else {
        fuse_specs(&new_bundle.target, &existing_target)
    };

    let existing_cmds: BTreeSet<&str> = existing_target
        .endpoints
        .iter()
        .map(|e| e.command_path.as_str())
        .collect();
    let added_endpoints: Vec<String> = fusion
        .merged
        .endpoints
        .iter()
        .filter(|e| !existing_cmds.contains(e.command_path.as_str()))
        .map(|e| e.command_path.clone())
        .collect();

    // Merge evidence ledger so all fused endpoints remain backed in evidence/ledger.jsonl.
    let ledger_path = ws_dir.join("evidence/ledger.jsonl");
    let mut merged_ledger = match fs::read_to_string(&ledger_path) {
        Ok(raw) => EvidenceLedger::from_jsonl(&raw)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => EvidenceLedger::new(),
        Err(e) => {
            return Err(ToolError::new(
                ErrorKind::Internal,
                format!("failed to read '{}': {e}", ledger_path.display()),
            ));
        }
    };
    for rec in new_bundle.ledger.iter() {
        merged_ledger.insert(rec.clone());
    }
    let ledger_jsonl = merged_ledger.to_jsonl()?;

    let target_ir_json = format!(
        "{}\n",
        serde_json::to_string_pretty(&fusion.merged).map_err(|e| {
            ToolError::new(
                ErrorKind::Internal,
                format!("failed to serialize fused target-ir.json: {e}"),
            )
        })?
    );
    let clispec = compile_target_to_clispec(&fusion.merged);
    let clispec_json = format!(
        "{}\n",
        serde_json::to_string_pretty(&clispec).map_err(|e| {
            ToolError::new(
                ErrorKind::Internal,
                format!("failed to serialize fused clispec.v0.3.json: {e}"),
            )
        })?
    );

    // Pre-disk secret scan across updated specs and ledger.
    for (label, content) in [
        ("specs/target-ir.json", target_ir_json.as_str()),
        ("specs/clispec.v0.3.json", clispec_json.as_str()),
        ("evidence/ledger.jsonl", ledger_jsonl.as_str()),
    ] {
        let hits = scan_for_unredacted_secrets(content);
        if !hits.is_empty() {
            return Err(ToolError::new(
                ErrorKind::PolicyDenied,
                format!(
                    "refused to persist refined workspace: unredacted secret in {label}: {}",
                    hits.join("; ")
                ),
            ));
        }
    }

    // If new wire exchanges arrived, append them to captured.cassette.jsonl and update cases.json.
    if !new_bundle.scrubbed_exchanges.is_empty() {
        let cassette_path = ws_dir.join("cassettes/captured.cassette.jsonl");
        let mut all_exchanges = if cassette_path.is_file() {
            load_cassette_jsonl(&cassette_path)?
        } else {
            Vec::new()
        };
        all_exchanges.extend(new_bundle.scrubbed_exchanges.clone());

        let mut cassette_jsonl = String::new();
        let mut total_redactions = 0usize;
        for ex in &all_exchanges {
            total_redactions += ex.redactions.len();
            let line = serde_json::to_string(ex).map_err(|e| {
                ToolError::new(
                    ErrorKind::Internal,
                    format!("failed to serialize refined cassette exchange: {e}"),
                )
            })?;
            cassette_jsonl.push_str(&line);
            cassette_jsonl.push('\n');
        }
        let hits = scan_for_unredacted_secrets(&cassette_jsonl);
        if !hits.is_empty() {
            return Err(ToolError::new(
                ErrorKind::PolicyDenied,
                format!(
                    "refused to persist refined cassette: unredacted secret detected: {}",
                    hits.join("; ")
                ),
            ));
        }

        let mut lockfile = CassetteLockfile::new(&cli_name);
        lockfile.cases.insert(
            "captured".to_string(),
            CassetteCaseMeta {
                file: "captured.cassette.jsonl".to_string(),
                sha256: sha256_hex(cassette_jsonl.as_bytes()),
                exchanges: all_exchanges.len(),
                wildcard_pointers: Vec::new(),
                captured_with: format.to_string(),
                redactions: total_redactions,
            },
        );
        let cases_json = format!(
            "{}\n",
            serde_json::to_string_pretty(&lockfile).map_err(|e| {
                ToolError::new(
                    ErrorKind::Internal,
                    format!("failed to serialize cases.json: {e}"),
                )
            })?
        );

        atomic_write_checked(&cassette_path, cassette_jsonl.as_bytes(), false)?;
        atomic_write_checked(&ws_dir.join("cassettes/cases.json"), cases_json.as_bytes(), false)?;
    }

    atomic_write_checked(&ir_path, target_ir_json.as_bytes(), false)?;
    atomic_write_checked(
        &ws_dir.join("specs/clispec.v0.3.json"),
        clispec_json.as_bytes(),
        false,
    )?;
    atomic_write_checked(&ledger_path, ledger_jsonl.as_bytes(), false)?;

    let task_md_path = ws_dir.join("TASK.md");
    let task_md = render_task_md(
        &cli_name,
        &source_name,
        format,
        &added_endpoints,
        &fusion.conflicts,
        rules_preserved,
    );
    atomic_write_checked(&task_md_path, task_md.as_bytes(), false)?;

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    append_checkpoint(
        ws_dir,
        &CheckpointEntry {
            step: "refine".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "fused '{source_name}' ({format}): +{} endpoints, {} conflicts, {} rules preserved",
                added_endpoints.len(),
                fusion.conflicts.len(),
                rules_preserved
            ),
            timestamp_unix: now_unix,
        },
    )?;

    Ok(RefineReport {
        added_endpoints,
        conflicts: fusion.conflicts,
        rules_preserved,
        task_md_path,
    })
}

fn render_task_md(
    cli_name: &str,
    source_name: &str,
    format: &str,
    added_endpoints: &[String],
    conflicts: &[FusionConflict],
    rules_preserved: usize,
) -> String {
    let mut out = format!(
        "# Refinement Task: `{cli_name}`\n\n\
         - **Input**: `{source_name}` (`{format}`)\n\
         - **Added endpoints**: {}\n\
         - **Fusion conflicts**: {}\n\
         - **Preserved rules**: {}\n\n",
        added_endpoints.len(),
        conflicts.len(),
        rules_preserved
    );

    if !added_endpoints.is_empty() {
        out.push_str("## Added Endpoints\n");
        for ep in added_endpoints {
            out.push_str(&format!("- `{ep}`\n"));
        }
        out.push('\n');
    }

    if !conflicts.is_empty() {
        out.push_str("## Fusion Conflicts (Wire Truth Retained)\n");
        for c in conflicts {
            out.push_str(&format!(
                "- `{}` (`{}`): spec=`{}` vs wire=`{}`\n",
                c.command_path, c.field, c.spec_value, c.wire_value
            ));
        }
        out.push('\n');
    }

    out.push_str(
        "## Next Steps\n\
         1. Run `cli-anything generate <ws>` to regenerate Rust CLI + `SKILL.md`.\n\
         2. Run `cli-anything gate <ws>` to verify all five deterministic gates.\n",
    );
    out
}

/// Maximum number of bounded coding-agent refinement rounds permitted per invocation.
const MAX_AGENT_REFINE_ROUNDS: usize = 10;

/// Result returned by [`refine_with_agent`] after executing bounded coding-agent rounds
/// verified by deterministic workspace gates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRefineResult {
    pub rounds_run: usize,
    pub max_rounds: usize,
    pub passed: bool,
    pub gate_report: GateReport,
    pub transcript: Vec<String>,
}

/// Runs a bounded coding-agent refinement loop against `ws_dir`, invoking `agent_cmd`
/// up to `max_rounds` times (validated `>= 1`, clamped `<= 10`), logging a checkpoint per
/// round to `state/checkpoints.jsonl`, verifying with [`run_workspace_gate`], and stopping
/// early as soon as all five deterministic gates pass.
pub fn refine_with_agent(
    ws_dir: &Path,
    agent_cmd: &str,
    max_rounds: usize,
) -> Result<AgentRefineResult, ToolError> {
    let cmd_trimmed = agent_cmd.trim();
    if cmd_trimmed.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "agent_cmd must not be empty",
        ));
    }
    if max_rounds == 0 {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "max_rounds must be at least 1",
        ));
    }
    let bounded_max = max_rounds.min(MAX_AGENT_REFINE_ROUNDS);

    let _lock = acquire_workspace_lock(ws_dir)?;

    let task_md_path = ws_dir.join("TASK.md");
    if !task_md_path.is_file() {
        let cli_name = read_workspace_cli_name(ws_dir);
        let rules_count = list_workspace_rules(ws_dir).map_or(0, |r| r.len());
        let default_task = render_task_md(&cli_name, "workspace", "agent-refine", &[], &[], rules_count);
        atomic_write_checked(&task_md_path, default_task.as_bytes(), false)?;
    }

    let mut transcript = Vec::with_capacity(bounded_max);
    let mut rounds_run = 0usize;
    let mut last_gate: Option<GateReport> = None;

    for round in 1..=bounded_max {
        rounds_run = round;

        let output = run_shell_command(cmd_trimmed, ws_dir, &task_md_path, round)?;
        let exit_code = output.status.code().unwrap_or(-1);
        let stdout_summary = summarize_output(&output.stdout, 512);
        let stderr_summary = summarize_output(&output.stderr, 512);

        let entry_line = format!(
            "round {round}/{bounded_max}: exit={exit_code} stdout={stdout_summary:?} stderr={stderr_summary:?}"
        );
        transcript.push(entry_line);

        let gate_report = run_workspace_gate(ws_dir)?;
        let passed = gate_report.passed;

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        append_checkpoint(
            ws_dir,
            &CheckpointEntry {
                step: format!("refine_agent_round_{round}"),
                status: if passed {
                    "passed".to_string()
                } else {
                    "failed".to_string()
                },
                detail: format!(
                    "round {round}/{bounded_max} exit={exit_code} gate_passed={passed}"
                ),
                timestamp_unix: now_unix,
            },
        )?;

        last_gate = Some(gate_report);
        if passed {
            break;
        }
    }

    let gate_report = last_gate.ok_or_else(|| {
        ToolError::new(
            ErrorKind::Internal,
            "agent refinement loop completed without producing a gate report",
        )
    })?;
    let passed = gate_report.passed;

    Ok(AgentRefineResult {
        rounds_run,
        max_rounds: bounded_max,
        passed,
        gate_report,
        transcript,
    })
}

fn read_workspace_cli_name(ws_dir: &Path) -> String {
    let ir_path = ws_dir.join("specs/target-ir.json");
    if let Ok(raw) = fs::read_to_string(&ir_path)
        && let Ok(spec) = serde_json::from_str::<TargetSpec>(&raw)
        && !spec.cli_name.trim().is_empty()
    {
        return spec.cli_name;
    }
    ws_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("workspace")
        .to_string()
}

fn run_shell_command(
    agent_cmd: &str,
    ws_dir: &Path,
    task_md_path: &Path,
    round: usize,
) -> Result<std::process::Output, ToolError> {
    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.arg("/C").arg(agent_cmd);
        c
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.arg("-c").arg(agent_cmd);
        c
    };

    cmd.current_dir(ws_dir)
        .env("CLI_ANYTHING_WORKSPACE", ws_dir)
        .env("CLI_ANYTHING_TASK_MD", task_md_path)
        .env("CLI_ANYTHING_REFINE_ROUND", round.to_string())
        .output()
        .map_err(|e| {
            ToolError::new(
                ErrorKind::Internal,
                format!("failed to execute agent refinement command '{agent_cmd}': {e}"),
            )
        })
}

fn summarize_output(bytes: &[u8], max_chars: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    let compact = text.trim();
    if compact.chars().count() <= max_chars {
        compact.to_string()
    } else {
        let truncated: String = compact.chars().take(max_chars).collect();
        format!("{truncated}...")
    }
}

