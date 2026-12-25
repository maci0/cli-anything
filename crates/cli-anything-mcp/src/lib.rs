#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Layer 4: Pure deterministic JSON-RPC 2.0 MCP stdio server exposing `cli-anything-engine`
//! tools with family-based schema scoping (`CLI_ANYTHING_MCP_FAMILIES` or explicit filter)
//! and `cli-anything-evidence` context-budget protection.

use cli_anything_engine::{
    TelemetryCollector, add_workspace_rule, all_tools, build_registry_index,
    capture_browser_cdp_session, diff_cassette_files, doctor_report, find_tool,
    generate_for_workspace, generate_workspace_dist, import_cdp_log_to_workspace, inspect_target,
    lint_skill_file, list_workspace_plugins, list_workspace_rules, refine_with_agent,
    refine_workspace, replay_workspace_cassettes, replay_workspace_chaos, run_full_selftest,
    run_workspace_drift, run_workspace_gate, run_workspace_shadow, run_workspace_skill_eval,
    score_binary, score_clispec_file, setup_agent_skill, synthesize_workspace, tools_for_families,
    verify_workspace_plugins, workspace_obligations,
};
use cli_anything_evidence::{
    BudgetedResult, Confidence, DEFAULT_RESULT_BUDGET_BYTES, DeliveryDetail, ErrorKind,
    EvidenceRecord, SourceKind, ToolError, apply_result_budget,
};
use cli_anything_ir::{Effects, PolicyMode};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const SERVER_NAME: &str = "cli-anything-mcp";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_STDIN_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Processes a single JSON-RPC 2.0 request/notification line and returns an optional
/// single-line JSON-RPC 2.0 response (`None` for blank lines and notifications).
pub fn handle_jsonrpc_line(line: &str, families_filter: Option<&[String]>) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    let req: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return Some(encode_error(
                &Value::Null,
                -32700,
                &format!("Parse error: {e}"),
                None,
            ));
        }
    };

    if !req.is_object() {
        return Some(encode_error(
            &Value::Null,
            -32600,
            "Invalid Request: expected JSON object",
            None,
        ));
    }

    let id = req.get("id");
    if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(encode_error(
            id.unwrap_or(&Value::Null),
            -32600,
            "Invalid Request: jsonrpc must be '2.0'",
            None,
        ));
    }

    let Some(method) = req.get("method").and_then(Value::as_str) else {
        return Some(encode_error(
            id.unwrap_or(&Value::Null),
            -32600,
            "Invalid Request: missing method",
            None,
        ));
    };

    // Notifications carry no response per JSON-RPC 2.0 & MCP spec.
    if method == "notifications/initialized"
        || method == "notifications/cancelled"
        || (method.starts_with("notifications/") && id.is_none())
    {
        return None;
    }

    let req_id = id?;
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
    let env_families = if families_filter.is_none() {
        std::env::var("CLI_ANYTHING_MCP_FAMILIES").ok()
    } else {
        None
    };
    let active_families = resolve_active_families(families_filter, env_families.as_deref());

    match method {
        "initialize" => {
            let negotiated = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .filter(|v| !v.trim().is_empty())
                .unwrap_or(MCP_PROTOCOL_VERSION);
            Some(encode_result(
                req_id,
                &json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION
                    }
                }),
            ))
        }
        "ping" => Some(encode_result(req_id, &json!({}))),
        "tools/list" => {
            let tools = tools_for_families(&active_families);
            let entries: Vec<Value> = tools
                .into_iter()
                .map(|t| {
                    json!({
                        "name": t.id,
                        "description": t.description,
                        "inputSchema": tool_input_schema(t.id),
                        "annotations": {
                            "family": t.family,
                            "readOnlyHint": t.effects == Effects::ReadOnly,
                            "idempotentHint": t.effects != Effects::NonIdempotent,
                            "requiresDeep": t.requires_deep
                        }
                    })
                })
                .collect();
            Some(encode_result(req_id, &json!({ "tools": entries })))
        }
        "tools/call" => Some(handle_tools_call(req_id, &params, &active_families)),
        _ => Some(encode_error(
            req_id,
            -32601,
            &format!("Method not found: {method}"),
            None,
        )),
    }
}

enum BoundedLine {
    Eof,
    Line(String),
    ExceededLimit,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let mut exceeded = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() && !exceeded {
                return Ok(BoundedLine::Eof);
            }
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if !exceeded && buf.len() + take <= max_bytes {
                buf.extend_from_slice(&available[..take]);
            } else {
                exceeded = true;
            }
            reader.consume(take);
            break;
        }
        let len = available.len();
        if !exceeded && buf.len() + len <= max_bytes {
            buf.extend_from_slice(available);
        } else {
            exceeded = true;
        }
        reader.consume(len);
    }
    if exceeded {
        return Ok(BoundedLine::ExceededLimit);
    }
    let s = String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(BoundedLine::Line(s))
}

/// Runs the blocking line-delimited JSON-RPC 2.0 MCP server on stdin/stdout until EOF.
pub fn run_stdio_server(families_filter: Option<&[String]>) -> Result<(), ToolError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    loop {
        let response = match read_bounded_line(&mut reader, MAX_STDIN_LINE_BYTES) {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::ExceededLimit) => Some(encode_error(
                &Value::Null,
                -32600,
                "Invalid Request: line exceeds 16 MiB limit",
                None,
            )),
            Ok(BoundedLine::Line(line)) => handle_jsonrpc_line(&line, families_filter),
            Err(e) => {
                return Err(ToolError::new(
                    ErrorKind::Internal,
                    format!("MCP stdin read error: {e}"),
                ));
            }
        };
        if let Some(response) = response
            && let Err(e) = writeln!(writer, "{response}").and_then(|()| writer.flush())
        {
            if e.kind() == io::ErrorKind::BrokenPipe {
                break;
            }
            return Err(ToolError::new(
                ErrorKind::Internal,
                format!("MCP stdout write error: {e}"),
            ));
        }
    }

    Ok(())
}

fn handle_tools_call(req_id: &Value, params: &Value, active_families: &[String]) -> String {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return encode_error(
            req_id,
            -32602,
            "Invalid params: tools/call requires string 'name'",
            None,
        );
    };

    let Some(meta) = find_tool(name) else {
        let available: Vec<&str> = all_tools().iter().map(|t| t.id).collect();
        return encode_error(
            req_id,
            -32602,
            &format!("Unknown tool '{name}'"),
            Some(json!({ "available_tools": available })),
        );
    };

    if !active_families.is_empty()
        && !active_families
            .iter()
            .any(|f| f.eq_ignore_ascii_case(meta.family))
    {
        return encode_error(
            req_id,
            -32602,
            &format!(
                "Tool '{name}' (family '{}') is excluded by active MCP families scope",
                meta.family
            ),
            Some(json!({ "active_families": active_families })),
        );
    }

    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let detail = match args.get("detail").and_then(Value::as_str) {
        Some("complete") => DeliveryDetail::Complete,
        Some("summary") => DeliveryDetail::Summary,
        _ => DeliveryDetail::Auto,
    };

    match dispatch_tool(name, &args) {
        Ok(payload) => encode_result(req_id, &format_tool_success(name, payload, detail)),
        Err(err) => encode_result(req_id, &format_tool_error(&err)),
    }
}

fn dispatch_tool(name: &str, args: &Value) -> Result<Value, ToolError> {
    match name {
        "doctor" => serialize_result(doctor_report()),
        "inspect" => {
            let path = required_str(args, &["path", "input"])?;
            let policy = parse_policy(args.get("policy").and_then(Value::as_str))?;
            serialize_result(inspect_target(Path::new(path), policy)?)
        }
        "synthesize" => {
            let input_path = required_str(args, &["input_path", "input", "path"])?;
            let cli_name = required_str(args, &["cli_name", "name"])?;
            let out_dir = required_str(args, &["out_dir", "out", "workspace", "ws_dir"])?;
            let policy = parse_policy(args.get("policy").and_then(Value::as_str))?;
            serialize_result(synthesize_workspace(
                Path::new(input_path),
                cli_name,
                Path::new(out_dir),
                policy,
            )?)
        }
        "generate" => {
            let ws_dir = required_str(args, &["ws_dir", "workspace", "path"])?;
            serialize_result(generate_for_workspace(Path::new(ws_dir))?)
        }
        "gate" => {
            let ws_dir = required_str(args, &["ws_dir", "workspace", "path"])?;
            serialize_result(run_workspace_gate(Path::new(ws_dir))?)
        }
        "score" => {
            let path = required_str(args, &["path", "schema_path", "schema"])?;
            serialize_result(score_clispec_file(Path::new(path))?)
        }
        "skill_lint" => {
            let skill_path = required_str(args, &["path", "skill_path", "skill"])?;
            let schema_path = optional_str(args, &["schema_path", "schema", "clispec_path"])
                .map(Path::new);
            let max_words = optional_usize(args, "max_words")?;
            let max_tokens = optional_usize(args, "max_tokens")?;
            serialize_result(lint_skill_file(
                Path::new(skill_path),
                schema_path,
                max_words,
                max_tokens,
            )?)
        }
        "selftest" => serialize_result(run_full_selftest()),
        "obligations" => {
            let ws_dir = required_str(args, &["ws_dir", "workspace", "path"])?;
            serialize_result(workspace_obligations(Path::new(ws_dir))?)
        }
        "replay" => {
            let ws_dir = required_str(args, &["ws_dir", "workspace", "path"])?;
            serialize_result(replay_workspace_cassettes(Path::new(ws_dir))?)
        }
        "diff" => {
            let expected = required_str(args, &["expected", "expected_path"])?;
            let actual = required_str(args, &["actual", "actual_path"])?;
            let normalize_key_order = args
                .get("normalize_key_order")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let strict_header_order = args
                .get("strict_header_order")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            serialize_result(diff_cassette_files(
                Path::new(expected),
                Path::new(actual),
                normalize_key_order,
                strict_header_order,
            )?)
        }
        "drift" => {
            let ws_dir = required_str(args, &["ws_dir", "workspace", "path"])?;
            let candidate = optional_str(args, &["candidate_cassette", "candidate"]).map(Path::new);
            serialize_result(run_workspace_drift(Path::new(ws_dir), candidate)?)
        }
        "shadow" => {
            let ws_dir = required_str(args, &["ws_dir", "workspace", "path"])?;
            let primary_url = required_str(args, &["primary_url", "primary"])?;
            let candidate_url = required_str(args, &["candidate_url", "candidate"])?;
            serialize_result(run_workspace_shadow(
                Path::new(ws_dir),
                primary_url,
                candidate_url,
            )?)
        }
        "dist" => {
            let ws_dir = required_str(args, &["ws_dir", "workspace", "path"])?;
            serialize_result(generate_workspace_dist(Path::new(ws_dir))?)
        }
        "score_binary" => {
            let binary_path = required_str(args, &["binary_path", "binary", "path"])?;
            serialize_result(score_binary(Path::new(binary_path))?)
        }
        "skill_eval" => {
            let ws_dir = required_str(args, &["ws_dir", "workspace", "path"])?;
            serialize_result(run_workspace_skill_eval(Path::new(ws_dir))?)
        }
        "refine" => {
            let ws_dir = required_str(args, &["ws_dir", "workspace"])?;
            let new_input = required_str(args, &["new_input", "input", "path"])?;
            let policy = parse_policy(args.get("policy").and_then(Value::as_str))?;
            serialize_result(refine_workspace(
                Path::new(ws_dir),
                Path::new(new_input),
                policy,
            )?)
        }
        "rules" => {
            let ws_dir = required_str(args, &["ws_dir", "workspace", "path"])?;
            if let Some(text) = optional_str(args, &["add", "text", "rule"]) {
                serialize_result(add_workspace_rule(Path::new(ws_dir), text)?)
            } else {
                serialize_result(list_workspace_rules(Path::new(ws_dir))?)
            }
        }
        "setup" => {
            let skill_dir = required_str(args, &["skill_dir", "skill", "path"])?;
            let dest_root = required_str(args, &["dest_root", "dest"])?;
            let clients: Vec<String> = args
                .get("clients")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let dry_run = args
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            serialize_result(setup_agent_skill(
                Path::new(skill_dir),
                Path::new(dest_root),
                &clients,
                dry_run,
            )?)
        }
        "plugins" => {
            let ws_dir = required_str(args, &["ws_dir", "workspace", "path"])?;
            serialize_result(list_workspace_plugins(Path::new(ws_dir))?)
        }
        "plugins_verify" => {
            let ws_dir = required_str(args, &["ws_dir", "workspace", "path"])?;
            serialize_result(verify_workspace_plugins(Path::new(ws_dir))?)
        }
        "capture_cdp" => {
            let cdp_path = required_str(args, &["cdp_path", "input_path", "input", "path"])?;
            let cli_name = required_str(args, &["cli_name", "name"])?;
            let out_dir = required_str(args, &["out_dir", "out", "workspace", "ws_dir"])?;
            serialize_result(import_cdp_log_to_workspace(
                Path::new(cdp_path),
                cli_name,
                Path::new(out_dir),
            )?)
        }
        "capture_browser" => {
            let ws_url = required_str(args, &["ws_url", "url"])?;
            let cli_name = required_str(args, &["cli_name", "name"])?;
            let out_dir = required_str(args, &["out_dir", "out", "workspace", "ws_dir"])?;
            let max_events = optional_usize(args, "max_events")?.unwrap_or(50);
            let timeout_ms = optional_u64(args, "timeout_ms")?.unwrap_or(5_000);
            serialize_result(capture_browser_cdp_session(
                ws_url,
                max_events,
                timeout_ms,
                cli_name,
                Path::new(out_dir),
            )?)
        }
        "telemetry_export" => {
            let format = optional_str(args, &["format"]).unwrap_or("otlp");
            let collector = TelemetryCollector::from_env();
            if format.eq_ignore_ascii_case("prometheus") || format.eq_ignore_ascii_case("prom") {
                Ok(json!({
                    "enabled": collector.is_enabled(),
                    "format": "prometheus",
                    "content": collector.export_prometheus()
                }))
            } else if format.eq_ignore_ascii_case("otlp") || format.eq_ignore_ascii_case("json") {
                Ok(json!({
                    "enabled": collector.is_enabled(),
                    "format": "otlp",
                    "otlp": collector.export_otlp_json()
                }))
            } else {
                Err(ToolError::new(
                    ErrorKind::Usage,
                    format!(
                        "unsupported telemetry format '{format}'; expected 'otlp' or 'prometheus'"
                    ),
                ))
            }
        }
        "refine_agent" => {
            let ws_dir = required_str(args, &["ws_dir", "workspace", "path"])?;
            let agent_cmd = required_str(args, &["agent_cmd", "cmd", "command"])?;
            let max_rounds = optional_usize(args, "max_rounds")?.unwrap_or(3);
            serialize_result(refine_with_agent(Path::new(ws_dir), agent_cmd, max_rounds)?)
        }
        "replay_chaos" => {
            let ws_dir = required_str(args, &["ws_dir", "workspace", "path"])?;
            serialize_result(replay_workspace_chaos(Path::new(ws_dir))?)
        }
        "registry_build" => {
            let ws_dirs: Vec<PathBuf> = args
                .get("ws_dirs")
                .or_else(|| args.get("workspaces"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .map(PathBuf::from)
                        .collect()
                })
                .ok_or_else(|| {
                    ToolError::new(
                        ErrorKind::Usage,
                        "missing required string array argument 'ws_dirs'",
                    )
                })?;
            let out_path = required_str(args, &["out_path", "output_path", "out", "path"])?;
            serialize_result(build_registry_index(&ws_dirs, Path::new(out_path))?)
        }
        _ => Err(ToolError::new(
            ErrorKind::Usage,
            format!("unsupported tool '{name}'"),
        )),
    }
}

fn format_tool_success(tool_name: &str, payload: Value, detail: DeliveryDetail) -> Value {
    let record = EvidenceRecord::new(
        SourceKind::GateVerifier,
        format!("mcp://{tool_name}"),
        format!("MCP result for '{tool_name}'"),
        Confidence::Verified,
        payload,
    );
    let budgeted = apply_result_budget(&record, detail, DEFAULT_RESULT_BUDGET_BYTES);
    let structured = match budgeted {
        BudgetedResult::Complete { payload, .. } => payload,
        summarized @ BudgetedResult::Summarized { .. } => {
            serde_json::to_value(&summarized).unwrap_or_else(|_| json!({}))
        }
    };
    let text = serde_json::to_string(&structured).unwrap_or_else(|_| "{}".to_string());
    json!({
        "isError": false,
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "structuredContent": structured
    })
}

fn format_tool_error(err: &ToolError) -> Value {
    let envelope_text = err.to_envelope_json();
    let structured = serde_json::from_str::<Value>(&envelope_text).unwrap_or_else(|_| {
        json!({
            "error": {
                "kind": err.kind.as_str(),
                "message": err.message,
                "exit_code": err.exit_code()
            }
        })
    });
    json!({
        "isError": true,
        "content": [
            {
                "type": "text",
                "text": envelope_text
            }
        ],
        "structuredContent": structured
    })
}

fn serialize_result<T: serde::Serialize>(val: T) -> Result<Value, ToolError> {
    serde_json::to_value(val).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to serialize tool response: {e}"),
        )
    })
}

fn required_str<'a>(args: &'a Value, keys: &[&str]) -> Result<&'a str, ToolError> {
    for &key in keys {
        if let Some(val) = args.get(key).and_then(Value::as_str)
            && !val.trim().is_empty()
        {
            return Ok(val);
        }
    }
    let primary = keys.first().copied().unwrap_or("arg");
    Err(ToolError::new(
        ErrorKind::Usage,
        format!("missing required string argument '{primary}'"),
    ))
}

fn optional_str<'a>(args: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for &key in keys {
        if let Some(val) = args.get(key).and_then(Value::as_str)
            && !val.trim().is_empty()
        {
            return Some(val);
        }
    }
    None
}

fn optional_usize(args: &Value, key: &str) -> Result<Option<usize>, ToolError> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(n) = val.as_u64() else {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("invalid argument '{key}': expected non-negative integer"),
        ));
    };
    let parsed = usize::try_from(n).map_err(|_| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid argument '{key}': integer out of range"),
        )
    })?;
    Ok(Some(parsed))
}

fn optional_u64(args: &Value, key: &str) -> Result<Option<u64>, ToolError> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(n) = val.as_u64() else {
        return Err(ToolError::new(
            ErrorKind::Usage,
            format!("invalid argument '{key}': expected non-negative integer"),
        ));
    };
    Ok(Some(n))
}

fn parse_policy(raw: Option<&str>) -> Result<PolicyMode, ToolError> {
    match raw.map(str::trim) {
        None | Some("") | Some("clean-room") | Some("clean_room") => Ok(PolicyMode::CleanRoom),
        Some("authorized-deep") | Some("authorized_deep") => Ok(PolicyMode::AuthorizedDeep),
        Some(other) => Err(ToolError::new(
            ErrorKind::Usage,
            format!("invalid policy '{other}'; expected 'clean-room' or 'authorized-deep'"),
        )),
    }
}

fn resolve_active_families(
    explicit: Option<&[String]>,
    env_csv: Option<&str>,
) -> Vec<String> {
    if let Some(list) = explicit {
        let cleaned: Vec<String> = list
            .iter()
            .flat_map(|item| parse_families_csv(item))
            .collect();
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    env_csv.map(parse_families_csv).unwrap_or_default()
}

fn parse_families_csv(csv: &str) -> Vec<String> {
    csv.split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn tool_input_schema(id: &str) -> Value {
    match id {
        "doctor" | "selftest" => json!({
            "type": "object",
            "properties": {
                "detail": {
                    "type": "string",
                    "enum": ["auto", "summary", "complete"],
                    "default": "auto",
                    "description": "Response detail budget mode"
                }
            },
            "additionalProperties": false
        }),
        "inspect" => json!({
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": { "type": "string", "description": "Path to HAR 1.2, OpenAPI JSON, or JS file" },
                "policy": { "type": "string", "enum": ["clean-room", "authorized-deep"], "default": "clean-room" }
            }
        }),
        "synthesize" => json!({
            "type": "object",
            "required": ["input_path", "cli_name", "out_dir"],
            "properties": {
                "input_path": { "type": "string", "description": "Path to HAR 1.2 or OpenAPI JSON input" },
                "cli_name": { "type": "string", "description": "Target CLI binary name" },
                "out_dir": { "type": "string", "description": "Destination .cli-anything workspace directory" },
                "policy": { "type": "string", "enum": ["clean-room", "authorized-deep"], "default": "clean-room" }
            }
        }),
        "generate"
        | "gate"
        | "obligations"
        | "replay"
        | "replay_chaos"
        | "dist"
        | "skill_eval"
        | "plugins"
        | "plugins_verify" => {
            json!({
                "type": "object",
                "required": ["ws_dir"],
                "properties": {
                    "ws_dir": { "type": "string", "description": "Path to .cli-anything workspace directory" }
                }
            })
        }
        "capture_cdp" => json!({
            "type": "object",
            "required": ["cdp_path", "cli_name", "out_dir"],
            "properties": {
                "cdp_path": { "type": "string", "description": "Path to CDP NDJSON capture log" },
                "cli_name": { "type": "string", "description": "Target CLI binary name" },
                "out_dir": { "type": "string", "description": "Destination .cli-anything workspace directory" }
            }
        }),
        "capture_browser" => json!({
            "type": "object",
            "required": ["ws_url", "cli_name", "out_dir"],
            "properties": {
                "ws_url": { "type": "string", "description": "Live Chrome DevTools Protocol WebSocket URL (ws://...)" },
                "cli_name": { "type": "string", "description": "Target CLI binary name" },
                "out_dir": { "type": "string", "description": "Destination .cli-anything workspace directory" },
                "max_events": { "type": "integer", "minimum": 1, "default": 50 },
                "timeout_ms": { "type": "integer", "minimum": 1, "default": 5000 }
            }
        }),
        "telemetry_export" => json!({
            "type": "object",
            "properties": {
                "format": { "type": "string", "enum": ["otlp", "prometheus"], "default": "otlp" }
            }
        }),
        "refine_agent" => json!({
            "type": "object",
            "required": ["ws_dir", "agent_cmd"],
            "properties": {
                "ws_dir": { "type": "string", "description": "Path to .cli-anything workspace directory" },
                "agent_cmd": { "type": "string", "description": "Shell command invoking the coding agent" },
                "max_rounds": { "type": "integer", "minimum": 1, "maximum": 10, "default": 3 }
            }
        }),
        "registry_build" => json!({
            "type": "object",
            "required": ["ws_dirs", "out_path"],
            "properties": {
                "ws_dirs": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "List of .cli-anything workspace directories to aggregate"
                },
                "out_path": { "type": "string", "description": "Destination path for combined registry.json index" }
            }
        }),
        "score" => json!({
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": { "type": "string", "description": "Path to clispec v0.3 JSON file" }
            }
        }),
        "score_binary" => json!({
            "type": "object",
            "required": ["binary_path"],
            "properties": {
                "binary_path": { "type": "string", "description": "Path to compiled CLI binary to probe" }
            }
        }),
        "skill_lint" => json!({
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": { "type": "string", "description": "Path to SKILL.md file" },
                "schema_path": { "type": "string", "description": "Optional clispec v0.3 JSON path to verify commands" },
                "max_words": { "type": "integer", "default": 200 },
                "max_tokens": { "type": "integer", "default": 450 }
            }
        }),
        "diff" => json!({
            "type": "object",
            "required": ["expected", "actual"],
            "properties": {
                "expected": { "type": "string", "description": "Expected .cassette.jsonl path" },
                "actual": { "type": "string", "description": "Actual .cassette.jsonl path" },
                "normalize_key_order": { "type": "boolean", "default": false },
                "strict_header_order": { "type": "boolean", "default": true }
            }
        }),
        "drift" => json!({
            "type": "object",
            "required": ["ws_dir"],
            "properties": {
                "ws_dir": { "type": "string", "description": "Path to .cli-anything workspace directory" },
                "candidate_cassette": { "type": "string", "description": "Optional candidate .cassette.jsonl path" }
            }
        }),
        "shadow" => json!({
            "type": "object",
            "required": ["ws_dir", "primary_url", "candidate_url"],
            "properties": {
                "ws_dir": { "type": "string", "description": "Path to .cli-anything workspace directory" },
                "primary_url": { "type": "string", "description": "Primary server base URL" },
                "candidate_url": { "type": "string", "description": "Candidate server base URL" }
            }
        }),
        "refine" => json!({
            "type": "object",
            "required": ["ws_dir", "new_input"],
            "properties": {
                "ws_dir": { "type": "string", "description": "Path to existing .cli-anything workspace directory" },
                "new_input": { "type": "string", "description": "Path to HAR, OpenAPI JSON, GraphQL SDL, D-Bus XML, or SDEF XML input" },
                "policy": { "type": "string", "enum": ["clean-room", "authorized-deep"], "default": "clean-room" }
            }
        }),
        "rules" => json!({
            "type": "object",
            "required": ["ws_dir"],
            "properties": {
                "ws_dir": { "type": "string", "description": "Path to .cli-anything workspace directory" },
                "add": { "type": "string", "description": "Optional rule text to append to rules.jsonl" }
            }
        }),
        "setup" => json!({
            "type": "object",
            "required": ["skill_dir", "dest_root"],
            "properties": {
                "skill_dir": { "type": "string", "description": "Directory containing SKILL.md" },
                "dest_root": { "type": "string", "description": "Destination root directory for client skill installation" },
                "clients": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Target clients (claude-code, codex, gemini, opencode, cursor, npx-skills)"
                },
                "dry_run": { "type": "boolean", "default": false }
            }
        }),
        _ => json!({
            "type": "object",
            "properties": {}
        }),
    }
}

fn encode_result(id: &Value, result: &Value) -> String {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    }))
    .unwrap_or_else(|_| {
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"serialization error\"}}"
            .to_string()
    })
}

fn encode_error(id: &Value, code: i32, message: &str, data: Option<Value>) -> String {
    let mut err_obj = serde_json::Map::new();
    err_obj.insert("code".to_string(), json!(code));
    err_obj.insert("message".to_string(), json!(message));
    if let Some(d) = data {
        err_obj.insert("data".to_string(), d);
    }
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": Value::Object(err_obj)
    }))
    .unwrap_or_else(|_| {
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"serialization error\"}}"
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static MCP_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let id = MCP_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cli-anything-mcp-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_har_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/sample-todo.har")
    }

    #[test]
    fn initialize_and_notifications_behave_per_mcp_spec() {
        let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#;
        let resp_str = handle_jsonrpc_line(init_req, None).unwrap();
        assert!(!resp_str.contains('\n'));
        let resp: Value = serde_json::from_str(&resp_str).unwrap();
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], 1);
        assert_eq!(resp["result"]["serverInfo"]["name"], "cli-anything-mcp");

        let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert!(handle_jsonrpc_line(notif, None).is_none());
        assert!(handle_jsonrpc_line("   ", None).is_none());
    }

    #[test]
    fn tools_list_honors_family_scoping() {
        let list_req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
        let all_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(list_req, None).unwrap()).unwrap();
        let all_arr = all_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(all_arr.len(), all_tools().len());

        let scope = vec!["verify".to_string()];
        let scoped_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(list_req, Some(&scope)).unwrap()).unwrap();
        let scoped_arr = scoped_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(scoped_arr.len(), 6);
        assert!(
            scoped_arr
                .iter()
                .all(|t| t["annotations"]["family"] == "verify")
        );

        // Calling a tool outside active family scope is rejected cleanly.
        let blocked_call = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"doctor","arguments":{}}}"#;
        let blocked_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(blocked_call, Some(&scope)).unwrap())
                .unwrap();
        assert_eq!(blocked_resp["error"]["code"], -32602);
    }

    #[test]
    fn parse_families_csv_trims_and_lowercases() {
        let resolved = resolve_active_families(None, Some(" Inspect, VERIFY , , workspace "));
        assert_eq!(resolved, vec!["inspect", "verify", "workspace"]);

        let explicit = vec!["codegen".to_string()];
        let override_res = resolve_active_families(Some(&explicit), Some("verify"));
        assert_eq!(override_res, vec!["codegen"]);
    }

    #[test]
    fn full_mcp_tool_call_workflow() {
        let ws = temp_dir("workflow");
        let har = sample_har_path();

        // 1. doctor
        let doc_req = json!({
            "jsonrpc": "2.0", "id": 10, "method": "tools/call",
            "params": { "name": "doctor", "arguments": {} }
        });
        let doc_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&doc_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(doc_resp["result"]["isError"], false);
        assert_eq!(doc_resp["result"]["structuredContent"]["ok"], true);

        // 2. inspect
        let insp_req = json!({
            "jsonrpc": "2.0", "id": 11, "method": "tools/call",
            "params": { "name": "inspect", "arguments": { "path": har.to_string_lossy() } }
        });
        let insp_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&insp_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(insp_resp["result"]["isError"], false);
        assert_eq!(
            insp_resp["result"]["structuredContent"]["discovered_endpoints"],
            4
        );

        // 3. synthesize
        let syn_req = json!({
            "jsonrpc": "2.0", "id": 12, "method": "tools/call",
            "params": {
                "name": "synthesize",
                "arguments": {
                    "input_path": har.to_string_lossy(),
                    "cli_name": "acme-todo",
                    "out_dir": ws.to_string_lossy()
                }
            }
        });
        let syn_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&syn_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(syn_resp["result"]["isError"], false);
        assert_eq!(syn_resp["result"]["structuredContent"]["endpoints"], 4);

        // 4. generate
        let gen_req = json!({
            "jsonrpc": "2.0", "id": 13, "method": "tools/call",
            "params": { "name": "generate", "arguments": { "ws_dir": ws.to_string_lossy() } }
        });
        let gen_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&gen_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(gen_resp["result"]["isError"], false);

        // 5. gate
        let gate_req = json!({
            "jsonrpc": "2.0", "id": 14, "method": "tools/call",
            "params": { "name": "gate", "arguments": { "ws_dir": ws.to_string_lossy() } }
        });
        let gate_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&gate_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(gate_resp["result"]["isError"], false);
        assert_eq!(gate_resp["result"]["structuredContent"]["passed"], true);

        // 6. score
        let clispec_path = ws.join("specs/clispec.v0.3.json");
        let score_req = json!({
            "jsonrpc": "2.0", "id": 15, "method": "tools/call",
            "params": { "name": "score", "arguments": { "path": clispec_path.to_string_lossy() } }
        });
        let score_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&score_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(score_resp["result"]["isError"], false);
        assert_eq!(score_resp["result"]["structuredContent"]["score"], 100);

        // 7. skill_lint
        let skill_path = ws.join("generated/skills/acme-todo/SKILL.md");
        let lint_req = json!({
            "jsonrpc": "2.0", "id": 16, "method": "tools/call",
            "params": {
                "name": "skill_lint",
                "arguments": {
                    "path": skill_path.to_string_lossy(),
                    "schema_path": clispec_path.to_string_lossy()
                }
            }
        });
        let lint_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&lint_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(lint_resp["result"]["isError"], false);
        assert_eq!(lint_resp["result"]["structuredContent"]["passed"], true);

        // 8. obligations
        let ob_req = json!({
            "jsonrpc": "2.0", "id": 17, "method": "tools/call",
            "params": { "name": "obligations", "arguments": { "ws_dir": ws.to_string_lossy() } }
        });
        let ob_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&ob_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(ob_resp["result"]["isError"], false);
        assert_eq!(ob_resp["result"]["structuredContent"]["pending_count"], 1);

        // 9. selftest
        let self_req = json!({
            "jsonrpc": "2.0", "id": 18, "method": "tools/call",
            "params": { "name": "selftest", "arguments": {} }
        });
        let self_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&self_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(self_resp["result"]["isError"], false);
        assert_eq!(self_resp["result"]["structuredContent"]["passed"], true);

        // 10. replay
        let rep_req = json!({
            "jsonrpc": "2.0", "id": 19, "method": "tools/call",
            "params": { "name": "replay", "arguments": { "ws_dir": ws.to_string_lossy() } }
        });
        let rep_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&rep_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(rep_resp["result"]["isError"], false);
        assert_eq!(rep_resp["result"]["structuredContent"]["passed"], true);

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn jsonrpc_errors_and_structured_tool_errors_are_well_formed() {
        let bad_json: Value =
            serde_json::from_str(&handle_jsonrpc_line("{not json", None).unwrap()).unwrap();
        assert_eq!(bad_json["error"]["code"], -32700);

        let unknown_method: Value = serde_json::from_str(
            &handle_jsonrpc_line(r#"{"jsonrpc":"2.0","id":7,"method":"nope"}"#, None).unwrap(),
        )
        .unwrap();
        assert_eq!(unknown_method["error"]["code"], -32601);

        let missing_arg: Value = serde_json::from_str(
            &handle_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"inspect","arguments":{}}}"#,
                None,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(missing_arg["result"]["isError"], true);
        assert_eq!(
            missing_arg["result"]["structuredContent"]["error"]["kind"],
            "usage"
        );
    }

    #[test]
    fn mcp_diff_policy_denial_ping_and_summary_detail() {
        let dir = temp_dir("extra");

        // ping
        let ping_resp: Value = serde_json::from_str(
            &handle_jsonrpc_line(r#"{"jsonrpc":"2.0","id":21,"method":"ping"}"#, None).unwrap(),
        )
        .unwrap();
        assert_eq!(ping_resp["result"], json!({}));

        // invalid jsonrpc version
        let bad_ver: Value = serde_json::from_str(
            &handle_jsonrpc_line(r#"{"jsonrpc":"1.0","id":22,"method":"ping"}"#, None).unwrap(),
        )
        .unwrap();
        assert_eq!(bad_ver["error"]["code"], -32600);

        // clean-room policy denial on JS bundle returns structured policy_denied error envelope
        let js_file = dir.join("app.js");
        fs::write(&js_file, "fetch('/api/v1/items')").unwrap();
        let deny_req = json!({
            "jsonrpc": "2.0", "id": 23, "method": "tools/call",
            "params": {
                "name": "inspect",
                "arguments": { "path": js_file.to_string_lossy(), "policy": "clean-room" }
            }
        });
        let deny_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&deny_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(deny_resp["result"]["isError"], true);
        assert_eq!(
            deny_resp["result"]["structuredContent"]["error"]["kind"],
            "policy_denied"
        );
        assert_eq!(
            deny_resp["result"]["structuredContent"]["error"]["exit_code"],
            10
        );

        // diff tool via MCP
        let ws = dir.join("ws");
        synthesize_workspace(&sample_har_path(), "acme-todo", &ws, PolicyMode::CleanRoom).unwrap();
        let cassette = ws.join("cassettes/captured.cassette.jsonl");
        let diff_req = json!({
            "jsonrpc": "2.0", "id": 24, "method": "tools/call",
            "params": {
                "name": "diff",
                "arguments": {
                    "expected": cassette.to_string_lossy(),
                    "actual": cassette.to_string_lossy()
                }
            }
        });
        let diff_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&diff_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(diff_resp["result"]["isError"], false);
        assert_eq!(diff_resp["result"]["structuredContent"]["matched"], true);

        // detail="summary" exercises evidence result budgeting
        let sum_req = json!({
            "jsonrpc": "2.0", "id": 25, "method": "tools/call",
            "params": {
                "name": "doctor",
                "arguments": { "detail": "summary" }
            }
        });
        let sum_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&sum_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(sum_resp["result"]["isError"], false);
        assert_eq!(
            sum_resp["result"]["structuredContent"]["delivery"],
            "summarized"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_r4_r6_tools_dispatch_cleanly() {
        let dir = temp_dir("r4r6_mcp");
        let ws = dir.join("ws");
        synthesize_workspace(&sample_har_path(), "acme-todo", &ws, PolicyMode::CleanRoom).unwrap();
        let artifacts = generate_for_workspace(&ws).unwrap();

        // 1. rules (add + list)
        let add_rule_req = json!({
            "jsonrpc": "2.0", "id": 30, "method": "tools/call",
            "params": {
                "name": "rules",
                "arguments": { "ws_dir": ws.to_string_lossy(), "add": "Keep X-Client-Version" }
            }
        });
        let add_rule_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&add_rule_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(add_rule_resp["result"]["isError"], false);

        let list_rules_req = json!({
            "jsonrpc": "2.0", "id": 31, "method": "tools/call",
            "params": { "name": "rules", "arguments": { "ws_dir": ws.to_string_lossy() } }
        });
        let list_rules_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&list_rules_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(list_rules_resp["result"]["isError"], false);
        assert_eq!(
            list_rules_resp["result"]["structuredContent"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // 2. drift
        let drift_req = json!({
            "jsonrpc": "2.0", "id": 32, "method": "tools/call",
            "params": { "name": "drift", "arguments": { "ws_dir": ws.to_string_lossy() } }
        });
        let drift_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&drift_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(drift_resp["result"]["isError"], false);
        assert_eq!(drift_resp["result"]["structuredContent"]["has_drift"], false);

        // 3. skill_eval
        let eval_req = json!({
            "jsonrpc": "2.0", "id": 33, "method": "tools/call",
            "params": { "name": "skill_eval", "arguments": { "ws_dir": ws.to_string_lossy() } }
        });
        let eval_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&eval_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(eval_resp["result"]["isError"], false);
        assert_eq!(eval_resp["result"]["structuredContent"]["passed"], true);

        // 4. dist
        let dist_req = json!({
            "jsonrpc": "2.0", "id": 34, "method": "tools/call",
            "params": { "name": "dist", "arguments": { "ws_dir": ws.to_string_lossy() } }
        });
        let dist_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&dist_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(dist_resp["result"]["isError"], false);
        assert_eq!(
            dist_resp["result"]["structuredContent"]["files_written"]
                .as_array()
                .unwrap()
                .len(),
            5
        );

        // 5. plugins
        let plugins_req = json!({
            "jsonrpc": "2.0", "id": 35, "method": "tools/call",
            "params": { "name": "plugins", "arguments": { "ws_dir": ws.to_string_lossy() } }
        });
        let plugins_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&plugins_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(plugins_resp["result"]["isError"], false);
        assert_eq!(
            plugins_resp["result"]["structuredContent"]["api_version"],
            "cli-anything:plugin@0.1.0"
        );

        // 6. setup (dry_run)
        let setup_req = json!({
            "jsonrpc": "2.0", "id": 36, "method": "tools/call",
            "params": {
                "name": "setup",
                "arguments": {
                    "skill_dir": artifacts.skill_path.parent().unwrap().to_string_lossy(),
                    "dest_root": dir.join("dest").to_string_lossy(),
                    "clients": ["claude-code", "cursor"],
                    "dry_run": true
                }
            }
        });
        let setup_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&setup_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(setup_resp["result"]["isError"], false);
        assert_eq!(
            setup_resp["result"]["structuredContent"]["actions"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_new_r1_r4_r5_r6_tools_dispatch_cleanly() {
        let dir = temp_dir("new_tools_mcp");
        let ws = dir.join("ws");
        synthesize_workspace(&sample_har_path(), "acme-todo", &ws, PolicyMode::CleanRoom).unwrap();
        generate_for_workspace(&ws).unwrap();

        // 1. capture_cdp
        let cdp_file = dir.join("trace.cdp.ndjson");
        let ndjson = concat!(
            r#"{"method":"Network.requestWillBeSent","params":{"requestId":"r1","timestamp":1.0,"request":{"url":"https://api.cdp.example/v1/tasks","method":"GET","headers":{"Accept":"application/json"}}}}"#,
            "\n",
            r#"{"method":"Network.responseReceived","params":{"requestId":"r1","timestamp":1.2,"response":{"url":"https://api.cdp.example/v1/tasks","status":200,"protocol":"h2","mimeType":"application/json","headers":{"Content-Type":"application/json"},"body":"{\"items\":[]}"}}}"#,
            "\n"
        );
        fs::write(&cdp_file, ndjson).unwrap();
        let cdp_ws = dir.join("cdp-ws");
        let cdp_req = json!({
            "jsonrpc": "2.0", "id": 40, "method": "tools/call",
            "params": {
                "name": "capture_cdp",
                "arguments": {
                    "cdp_path": cdp_file.to_string_lossy(),
                    "cli_name": "cdp-tasks",
                    "out_dir": cdp_ws.to_string_lossy()
                }
            }
        });
        let cdp_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&cdp_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(cdp_resp["result"]["isError"], false);
        assert_eq!(cdp_resp["result"]["structuredContent"]["cli_name"], "cdp-tasks");
        assert_eq!(cdp_resp["result"]["structuredContent"]["endpoints"], 1);

        // 2. replay_chaos
        let chaos_req = json!({
            "jsonrpc": "2.0", "id": 41, "method": "tools/call",
            "params": {
                "name": "replay_chaos",
                "arguments": { "ws_dir": ws.to_string_lossy() }
            }
        });
        let chaos_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&chaos_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(chaos_resp["result"]["isError"], false);
        assert_eq!(chaos_resp["result"]["structuredContent"]["passed"], true);
        assert_eq!(chaos_resp["result"]["structuredContent"]["exchanges_replayed"], 4);

        // 3. refine_agent
        let agent_req = json!({
            "jsonrpc": "2.0", "id": 42, "method": "tools/call",
            "params": {
                "name": "refine_agent",
                "arguments": {
                    "ws_dir": ws.to_string_lossy(),
                    "agent_cmd": "true",
                    "max_rounds": 3
                }
            }
        });
        let agent_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&agent_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(agent_resp["result"]["isError"], false);
        assert_eq!(agent_resp["result"]["structuredContent"]["passed"], true);
        assert_eq!(agent_resp["result"]["structuredContent"]["rounds_run"], 1);

        // 4. plugins_verify
        let pv_req = json!({
            "jsonrpc": "2.0", "id": 43, "method": "tools/call",
            "params": {
                "name": "plugins_verify",
                "arguments": { "ws_dir": ws.to_string_lossy() }
            }
        });
        let pv_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&pv_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(pv_resp["result"]["isError"], false);
        assert_eq!(pv_resp["result"]["structuredContent"]["passed"], true);
        assert_eq!(
            pv_resp["result"]["structuredContent"]["api_version"],
            "cli-anything:plugin@0.1.0"
        );

        // 5. registry_build
        let reg_out = dir.join("registry.json");
        let reg_req = json!({
            "jsonrpc": "2.0", "id": 44, "method": "tools/call",
            "params": {
                "name": "registry_build",
                "arguments": {
                    "ws_dirs": [ws.to_string_lossy(), cdp_ws.to_string_lossy()],
                    "out_path": reg_out.to_string_lossy()
                }
            }
        });
        let reg_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&reg_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(reg_resp["result"]["isError"], false);
        assert_eq!(reg_resp["result"]["structuredContent"]["entries_count"], 2);
        assert_eq!(
            reg_resp["result"]["structuredContent"]["cli_names"],
            json!(["acme-todo", "cdp-tasks"])
        );
        assert!(reg_out.is_file());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_telemetry_export_and_capture_browser_dispatch_cleanly() {
        let dir = temp_dir("telemetry_browser_mcp");

        // 1. telemetry_export (default OTLP, zero telemetry by default)
        let otlp_req = json!({
            "jsonrpc": "2.0", "id": 50, "method": "tools/call",
            "params": { "name": "telemetry_export", "arguments": {} }
        });
        let otlp_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&otlp_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(otlp_resp["result"]["isError"], false);
        assert_eq!(otlp_resp["result"]["structuredContent"]["format"], "otlp");
        assert_eq!(
            otlp_resp["result"]["structuredContent"]["otlp"]["resourceMetrics"]
                .as_array()
                .unwrap()
                .len(),
            0
        );

        // 2. telemetry_export (prometheus)
        let prom_req = json!({
            "jsonrpc": "2.0", "id": 51, "method": "tools/call",
            "params": { "name": "telemetry_export", "arguments": { "format": "prometheus" } }
        });
        let prom_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&prom_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(prom_resp["result"]["isError"], false);
        assert_eq!(
            prom_resp["result"]["structuredContent"]["format"],
            "prometheus"
        );
        assert_eq!(prom_resp["result"]["structuredContent"]["content"], "");

        // 3. capture_browser rejects non-ws scheme with structured usage error
        let browser_req = json!({
            "jsonrpc": "2.0", "id": 52, "method": "tools/call",
            "params": {
                "name": "capture_browser",
                "arguments": {
                    "ws_url": "http://127.0.0.1:9222/json",
                    "cli_name": "browser-cli",
                    "out_dir": dir.join("browser-ws").to_string_lossy(),
                    "max_events": 10,
                    "timeout_ms": 200
                }
            }
        });
        let browser_resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&browser_req.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(browser_resp["result"]["isError"], true);
        assert_eq!(
            browser_resp["result"]["structuredContent"]["error"]["kind"],
            "usage"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn jsonrpc_rejects_non_object_and_missing_or_wrong_version() {
        for payload in ["[1,2,3]", "\"hello\"", "42", "null", "true"] {
            let resp: Value =
                serde_json::from_str(&handle_jsonrpc_line(payload, None).unwrap()).unwrap();
            assert_eq!(resp["error"]["code"], -32600, "payload={payload}");
            assert_eq!(resp["id"], Value::Null);
        }

        // Missing jsonrpc field
        let missing_ver: Value = serde_json::from_str(
            &handle_jsonrpc_line(r#"{"id":99,"method":"ping"}"#, None).unwrap(),
        )
        .unwrap();
        assert_eq!(missing_ver["error"]["code"], -32600);
        assert_eq!(missing_ver["id"], 99);

        // Non-string jsonrpc field
        let num_ver: Value = serde_json::from_str(
            &handle_jsonrpc_line(r#"{"jsonrpc":2.0,"id":100,"method":"ping"}"#, None).unwrap(),
        )
        .unwrap();
        assert_eq!(num_ver["error"]["code"], -32600);
        assert_eq!(num_ver["id"], 100);
    }

    #[test]
    fn doctor_and_selftest_schemas_declare_detail_enum() {
        for tool in ["doctor", "selftest"] {
            let schema = tool_input_schema(tool);
            let detail = &schema["properties"]["detail"];
            assert_eq!(detail["type"], "string", "tool={tool}");
            assert_eq!(
                detail["enum"],
                json!(["auto", "summary", "complete"]),
                "tool={tool}"
            );
            assert_eq!(schema["additionalProperties"], false, "tool={tool}");
        }
    }

    #[test]
    fn bounded_line_reader_enforces_cap_and_recovers() {
        let mut cursor = io::Cursor::new(b"0123456789abcdef\nok\n".as_slice());
        assert!(matches!(
            read_bounded_line(&mut cursor, 8).unwrap(),
            BoundedLine::ExceededLimit
        ));
        match read_bounded_line(&mut cursor, 8).unwrap() {
            BoundedLine::Line(s) => assert_eq!(s, "ok\n"),
            _ => panic!("expected recovery on next line"),
        }
        assert!(matches!(
            read_bounded_line(&mut cursor, 8).unwrap(),
            BoundedLine::Eof
        ));
    }

    #[test]
    fn numeric_arguments_reject_wrong_types() {
        let bad_words = json!({
            "jsonrpc": "2.0", "id": 60, "method": "tools/call",
            "params": {
                "name": "skill_lint",
                "arguments": { "path": "SKILL.md", "max_words": "two-hundred" }
            }
        });
        let resp: Value =
            serde_json::from_str(&handle_jsonrpc_line(&bad_words.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(resp["result"]["isError"], true);
        assert_eq!(resp["result"]["structuredContent"]["error"]["kind"], "usage");

        let bad_rounds = json!({
            "jsonrpc": "2.0", "id": 61, "method": "tools/call",
            "params": {
                "name": "refine_agent",
                "arguments": { "ws_dir": "ws", "agent_cmd": "true", "max_rounds": -1 }
            }
        });
        let resp2: Value =
            serde_json::from_str(&handle_jsonrpc_line(&bad_rounds.to_string(), None).unwrap())
                .unwrap();
        assert_eq!(resp2["result"]["isError"], true);
        assert_eq!(
            resp2["result"]["structuredContent"]["error"]["kind"],
            "usage"
        );
    }
}
