use crate::clispec::{
    ArgSpec, Cardinality, CliSpecDocument, CommandSpec, Effects, FieldType, OutputDefaults,
    OutputField, OutputKind, PaginationStyle,
};
use crate::target::{AuthFlow, TargetSpec};

/// Compiles a [`TargetSpec`] IR into a fully conformant `clispec` v0.3 document,
/// including universal commands (`schema`, `doctor`, `auth status`, `completions`).
pub fn compile_target_to_clispec(target: &TargetSpec) -> CliSpecDocument {
    let mut commands = Vec::with_capacity(target.endpoints.len() + 4);
    commands.extend([
        CommandSpec {
            name: "schema".to_string(),
            description: "Print clispec v0.3 schema (offline, zero auth)".to_string(),
            effects: Effects::ReadOnly,
            output_kind: OutputKind::Data,
            cardinality: Some(Cardinality::Single),
            pagination: None,
            fields_arg: None,
            stream_format: None,
            media_type: None,
            confirmation_bypass_arg: None,
            idempotency_key_arg: None,
            requires_tty: false,
            args: vec![ArgSpec {
                name: "subpath".to_string(),
                short: None,
                arg_type: "string[]".to_string(),
                required: false,
                default: None,
                description: Some("Optional command prefix to narrow schema output".to_string()),
            }],
            output_fields: Vec::new(),
            stdout_schema: Some(serde_json::Value::Object(serde_json::Map::new())),
            errors: vec!["usage".to_string()],
        },
        CommandSpec {
            name: "doctor".to_string(),
            description: "Check installation, config, and auth readiness".to_string(),
            effects: Effects::ReadOnly,
            output_kind: OutputKind::Data,
            cardinality: Some(Cardinality::Single),
            pagination: None,
            fields_arg: None,
            stream_format: None,
            media_type: None,
            confirmation_bypass_arg: None,
            idempotency_key_arg: None,
            requires_tty: false,
            args: Vec::new(),
            output_fields: vec![
                OutputField {
                    name: "ok".to_string(),
                    field_type: FieldType::Boolean,
                    nullable: false,
                    enum_values: Vec::new(),
                    items: None,
                    fields: None,
                },
                OutputField {
                    name: "version".to_string(),
                    field_type: FieldType::String,
                    nullable: false,
                    enum_values: Vec::new(),
                    items: None,
                    fields: None,
                },
            ],
            stdout_schema: None,
            errors: vec!["internal".to_string()],
        },
        CommandSpec {
            name: "completions".to_string(),
            description: "Generate shell completion script".to_string(),
            effects: Effects::ReadOnly,
            output_kind: OutputKind::Opaque,
            cardinality: None,
            pagination: None,
            fields_arg: None,
            stream_format: None,
            media_type: Some("text/plain".to_string()),
            confirmation_bypass_arg: None,
            idempotency_key_arg: None,
            requires_tty: false,
            args: vec![ArgSpec {
                name: "shell".to_string(),
                short: None,
                arg_type: "string".to_string(),
                required: true,
                default: None,
                description: Some("Target shell (bash, zsh, fish, powershell)".to_string()),
            }],
            output_fields: Vec::new(),
            stdout_schema: None,
            errors: vec!["usage".to_string()],
        },
    ]);

    if !matches!(target.auth, AuthFlow::None) {
        commands.push(CommandSpec {
            name: "auth status".to_string(),
            description: "Check active profile authentication state".to_string(),
            effects: Effects::ReadOnly,
            output_kind: OutputKind::Data,
            cardinality: Some(Cardinality::Single),
            pagination: None,
            fields_arg: None,
            stream_format: None,
            media_type: None,
            confirmation_bypass_arg: None,
            idempotency_key_arg: None,
            requires_tty: false,
            args: Vec::new(),
            output_fields: vec![
                OutputField {
                    name: "authenticated".to_string(),
                    field_type: FieldType::Boolean,
                    nullable: false,
                    enum_values: Vec::new(),
                    items: None,
                    fields: None,
                },
                OutputField {
                    name: "profile".to_string(),
                    field_type: FieldType::String,
                    nullable: false,
                    enum_values: Vec::new(),
                    items: None,
                    fields: None,
                },
            ],
            stdout_schema: None,
            errors: vec!["auth".to_string()],
        });
    }

    for ep in &target.endpoints {
        let mut args: Vec<ArgSpec> = Vec::with_capacity(ep.params.len() + 4);
        for p in ep.params.iter().filter(|p| p.param_type != "const") {
            // Several body fields may share one secret flag.
            if p.param_type.starts_with("secret") && args.iter().any(|a| a.name == p.cli_flag) {
                continue;
            }
            args.push(ArgSpec {
                name: p.cli_flag.clone(),
                short: None,
                arg_type: match p.param_type.as_str() {
                    "json" | "query_string" | "file" => "string".to_string(),
                    "json_body" => "object".to_string(),
                    "secret" | "secret_md5" => "boolean".to_string(),
                    other => other.to_string(),
                },
                required: p.required && !p.param_type.starts_with("secret"),
                default: p.default.clone(),
                description: p.description.clone(),
            });
        }

        let mut fields_arg = None;
        if ep.output_kind == OutputKind::Data && ep.cardinality == Some(Cardinality::Unbounded) {
            ensure_arg(
                &mut args,
                "--limit",
                "integer",
                Some(serde_json::json!(20)),
                "Maximum items per page",
            );
            if let Some(pag) = &ep.pagination {
                match pag.style {
                    PaginationStyle::Cursor => {
                        if let Some(carg) = &pag.cursor_arg {
                            ensure_arg(&mut args, carg, "string", None, "Cursor for next page");
                        }
                    }
                    PaginationStyle::Offset => {
                        if let Some(oarg) = &pag.offset_arg {
                            ensure_arg(
                                &mut args,
                                oarg,
                                "integer",
                                Some(serde_json::json!(0)),
                                "Offset into collection",
                            );
                        }
                    }
                    PaginationStyle::None => {}
                }
            }
            ensure_arg(
                &mut args,
                "--fields",
                "string[]",
                None,
                "Comma-separated output fields to project",
            );
            fields_arg = Some("--fields".to_string());
        } else if ep.output_fields.len() > 10 {
            ensure_arg(
                &mut args,
                "--fields",
                "string[]",
                None,
                "Comma-separated output fields to project",
            );
            fields_arg = Some("--fields".to_string());
        }

        if ep.effects != Effects::ReadOnly {
            ensure_arg(
                &mut args,
                "--dry-run",
                "boolean",
                Some(serde_json::json!(false)),
                "Preview redacted wire request without executing",
            );
        }

        let confirmation_bypass_arg = if ep.destructive {
            ensure_arg(
                &mut args,
                "--yes",
                "boolean",
                Some(serde_json::json!(false)),
                "Confirm destructive operation without a TTY",
            );
            Some("--yes".to_string())
        } else {
            None
        };

        let idempotency_key_arg = if ep.effects == Effects::NonIdempotent {
            ensure_arg(
                &mut args,
                "--idempotency-key",
                "string",
                None,
                "Caller-supplied key making retries safe",
            );
            Some("--idempotency-key".to_string())
        } else {
            None
        };

        let mut errors = Vec::with_capacity(8);
        errors.push("usage".to_string());
        errors.push("network".to_string());
        errors.push("rate_limit".to_string());
        errors.push("internal".to_string());
        if !matches!(target.auth, AuthFlow::None) {
            errors.push("auth".to_string());
        }
        if ep.destructive {
            errors.push("confirmation_required".to_string());
        }
        if ep.effects != Effects::ReadOnly {
            errors.push("policy_denied".to_string());
            errors.push("conflict".to_string());
        } else {
            errors.push("not_found".to_string());
        }

        let (output_fields, stdout_schema) = if ep.output_kind == OutputKind::Data {
            if ep.output_fields.is_empty() {
                (
                    Vec::new(),
                    Some(serde_json::Value::Object(serde_json::Map::new())),
                )
            } else {
                (ep.output_fields.clone(), None)
            }
        } else {
            (Vec::new(), None)
        };

        commands.push(CommandSpec {
            name: ep.command_path.clone(),
            description: ep.description.clone(),
            effects: ep.effects,
            output_kind: ep.output_kind,
            cardinality: if ep.output_kind == OutputKind::Data {
                ep.cardinality.or(Some(Cardinality::Single))
            } else {
                None
            },
            pagination: ep.pagination.clone(),
            fields_arg,
            stream_format: if ep.output_kind == OutputKind::Stream {
                Some("ndjson".to_string())
            } else {
                None
            },
            media_type: if ep.output_kind == OutputKind::Opaque {
                ep.media_type
                    .clone()
                    .or_else(|| Some("application/octet-stream".to_string()))
            } else {
                None
            },
            confirmation_bypass_arg,
            idempotency_key_arg,
            requires_tty: false,
            args,
            output_fields,
            stdout_schema,
            errors,
        });
    }

    CliSpecDocument {
        clispec: "0.3".to_string(),
        name: target.cli_name.clone(),
        version: target.version.clone(),
        description: Some(target.description.clone()),
        output: OutputDefaults::default(),
        global_args: CliSpecDocument::standard_global_args(),
        commands,
        errors: CliSpecDocument::standard_errors(),
        outcomes: Vec::new(),
    }
}

fn ensure_arg(
    args: &mut Vec<ArgSpec>,
    name: &str,
    arg_type: &str,
    default: Option<serde_json::Value>,
    desc: &str,
) {
    if args.iter().any(|a| a.name == name) {
        return;
    }
    args.push(ArgSpec {
        name: name.to_string(),
        short: None,
        arg_type: arg_type.to_string(),
        required: false,
        default,
        description: Some(desc.to_string()),
    });
}

/// Renders a companion `jdx/usage` KDL specification from a [`CliSpecDocument`].
pub fn render_usage_kdl(doc: &CliSpecDocument) -> String {
    let mut out = String::with_capacity(256 + doc.commands.len() * 192);
    out.push_str("name \"");
    push_escaped_kdl(&mut out, &doc.name);
    out.push_str("\"\nbin \"");
    push_escaped_kdl(&mut out, &doc.name);
    out.push_str("\"\nversion \"");
    push_escaped_kdl(&mut out, &doc.version);
    out.push_str("\"\n");
    if let Some(desc) = &doc.description {
        out.push_str("about \"");
        push_escaped_kdl(&mut out, desc);
        out.push_str("\"\n");
    }
    out.push('\n');
    for g in &doc.global_args {
        out.push_str("flag \"");
        if let Some(short) = g.short.as_deref() {
            out.push_str(short);
            out.push(' ');
        }
        push_escaped_kdl(&mut out, &g.name);
        out.push_str("\" help=\"");
        push_escaped_kdl(&mut out, &g.description);
        out.push_str("\" global=#true\n");
    }
    out.push('\n');
    for cmd in &doc.commands {
        out.push_str("cmd \"");
        push_escaped_kdl(&mut out, &cmd.name);
        out.push_str("\" help=\"");
        push_escaped_kdl(&mut out, &cmd.description);
        out.push_str("\" {\n");
        for arg in &cmd.args {
            let help = arg.description.as_deref().unwrap_or("");
            if arg.name.starts_with('-') {
                out.push_str("  flag \"");
                push_escaped_kdl(&mut out, &arg.name);
                out.push_str("\" help=\"");
                push_escaped_kdl(&mut out, help);
                out.push_str("\"\n");
            } else {
                out.push_str("  arg \"<");
                push_escaped_kdl(&mut out, &arg.name);
                out.push_str(">\" help=\"");
                push_escaped_kdl(&mut out, help);
                out.push_str("\"\n");
            }
        }
        out.push_str("}\n");
    }
    out
}

#[derive(serde::Serialize)]
struct OpenCliArg<'a> {
    name: &'a str,
    required: bool,
    description: &'a Option<String>,
}

#[derive(serde::Serialize)]
struct OpenCliOption<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    arg_type: &'a str,
    required: bool,
    description: &'a Option<String>,
}

#[derive(serde::Serialize)]
struct OpenCliCommand<'a> {
    name: &'a str,
    description: &'a str,
    arguments: Vec<OpenCliArg<'a>>,
    options: Vec<OpenCliOption<'a>>,
}

#[derive(serde::Serialize)]
struct OpenCliInfo<'a> {
    title: &'a str,
    version: &'a str,
    summary: &'a str,
}

#[derive(serde::Serialize)]
struct OpenCliDoc<'a> {
    opencli: &'static str,
    info: OpenCliInfo<'a>,
    commands: Vec<OpenCliCommand<'a>>,
}

/// Renders a companion OpenCLI JSON specification directly to pretty-printed JSON
/// without building an intermediate `serde_json::Value` tree.
pub fn render_opencli_json_pretty(doc: &CliSpecDocument) -> Result<String, serde_json::Error> {
    let mut commands = Vec::with_capacity(doc.commands.len());
    for c in &doc.commands {
        let mut arguments = Vec::new();
        let mut options = Vec::with_capacity(c.args.len());
        for a in &c.args {
            if a.name.starts_with('-') {
                options.push(OpenCliOption {
                    name: a.name.as_str(),
                    arg_type: a.arg_type.as_str(),
                    required: a.required,
                    description: &a.description,
                });
            } else {
                arguments.push(OpenCliArg {
                    name: a.name.as_str(),
                    required: a.required,
                    description: &a.description,
                });
            }
        }
        commands.push(OpenCliCommand {
            name: c.name.as_str(),
            description: c.description.as_str(),
            arguments,
            options,
        });
    }
    let payload = OpenCliDoc {
        opencli: "0.1",
        info: OpenCliInfo {
            title: doc.name.as_str(),
            version: doc.version.as_str(),
            summary: doc.description.as_deref().unwrap_or(""),
        },
        commands,
    };
    let mut buf = Vec::with_capacity(256 + doc.commands.len() * 384);
    serde_json::to_writer_pretty(&mut buf, &payload)?;
    Ok(String::from_utf8(buf).unwrap_or_default())
}

/// Renders a companion OpenCLI JSON specification from a [`CliSpecDocument`].
pub fn render_opencli_json(doc: &CliSpecDocument) -> serde_json::Value {
    let commands: Vec<serde_json::Value> = doc
        .commands
        .iter()
        .map(|c| {
            serde_json::json!({
                "name": c.name,
                "description": c.description,
                "arguments": c.args.iter().filter(|a| !a.name.starts_with('-')).map(|a| serde_json::json!({
                    "name": a.name,
                    "required": a.required,
                    "description": a.description,
                })).collect::<Vec<_>>(),
                "options": c.args.iter().filter(|a| a.name.starts_with('-')).map(|a| serde_json::json!({
                    "name": a.name,
                    "type": a.arg_type,
                    "required": a.required,
                    "description": a.description,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();

    serde_json::json!({
        "opencli": "0.1",
        "info": {
            "title": doc.name,
            "version": doc.version,
            "summary": doc.description.clone().unwrap_or_default(),
        },
        "commands": commands,
    })
}

fn push_escaped_kdl(out: &mut String, s: &str) {
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\\' || b == b'"' {
            out.push_str(&s[start..i]);
            out.push('\\');
            out.push(b as char);
            start = i + 1;
        }
    }
    out.push_str(&s[start..]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::{EndpointSpec, ParamLocation, ParamSpec, PolicyMode, TargetKind};

    #[test]
    fn render_opencli_json_pretty_matches_value_serializer_byte_for_byte() {
        let target = TargetSpec {
            schema_version: 1,
            cli_name: "demo".to_string(),
            version: "1.0.0".to_string(),
            description: "Demo \"quoted\" \\ API".to_string(),
            kind: TargetKind::Spec,
            policy: PolicyMode::CleanRoom,
            base_url: "https://api.example.com".to_string(),
            extra_origins: vec![],
            auth: AuthFlow::None,
            auth_alternatives: vec![],
            endpoints: vec![EndpointSpec {
                command_path: "items get".to_string(),
                description: "Get item".to_string(),
                method: "GET".to_string(),
                path_template: "/v1/items/{id}".to_string(),
                effects: Effects::ReadOnly,
                output_kind: OutputKind::Data,
                cardinality: Some(Cardinality::Single),
                pagination: None,
                destructive: false,
                idempotency_header: None,
                static_headers: vec![],
                params: vec![
                    ParamSpec {
                        name: "id".to_string(),
                        cli_flag: "id".to_string(),
                        location: ParamLocation::Path,
                        required: true,
                        param_type: "string".to_string(),
                        description: Some("Item ID".to_string()),
                        default: None,
                    },
                    ParamSpec {
                        name: "expand".to_string(),
                        cli_flag: "--expand".to_string(),
                        location: ParamLocation::Query,
                        required: false,
                        param_type: "boolean".to_string(),
                        description: None,
                        default: None,
                    },
                ],
                output_fields: vec![],
                media_type: None,
                evidence_ids: vec![],
            }],
            unknowns: vec![],
        };
        let doc = compile_target_to_clispec(&target);
        let expected = serde_json::to_string_pretty(&render_opencli_json(&doc)).unwrap();
        let actual = render_opencli_json_pretty(&doc).unwrap();
        assert_eq!(actual, expected);
    }
}
