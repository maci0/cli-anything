use crate::clispec::{
    ArgSpec, Cardinality, CliSpecDocument, CommandSpec, Effects, FieldType, OutputDefaults,
    OutputField, OutputKind, PaginationStyle,
};
use crate::target::{AuthFlow, TargetSpec};

/// Compiles a [`TargetSpec`] IR into a fully conformant `clispec` v0.3 document,
/// including universal commands (`schema`, `doctor`, `auth status`, `completions`).
pub fn compile_target_to_clispec(target: &TargetSpec) -> CliSpecDocument {
    let mut commands = vec![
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
            stdout_schema: Some(serde_json::json!({})),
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
    ];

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
        let mut args: Vec<ArgSpec> = Vec::new();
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

        let mut errors = vec![
            "usage".to_string(),
            "network".to_string(),
            "rate_limit".to_string(),
            "internal".to_string(),
        ];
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
                (Vec::new(), Some(serde_json::json!({})))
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
    let mut out = String::new();
    out.push_str(&format!("name \"{}\"\n", escape_kdl(&doc.name)));
    out.push_str(&format!("bin \"{}\"\n", escape_kdl(&doc.name)));
    out.push_str(&format!("version \"{}\"\n", escape_kdl(&doc.version)));
    if let Some(desc) = &doc.description {
        out.push_str(&format!("about \"{}\"\n", escape_kdl(desc)));
    }
    out.push('\n');
    for g in &doc.global_args {
        let short_part = g
            .short
            .as_deref()
            .map(|s| format!("{s} "))
            .unwrap_or_default();
        out.push_str(&format!(
            "flag \"{short_part}{}\" help=\"{}\" global=#true\n",
            escape_kdl(&g.name),
            escape_kdl(&g.description)
        ));
    }
    out.push('\n');
    for cmd in &doc.commands {
        out.push_str(&format!(
            "cmd \"{}\" help=\"{}\" {{\n",
            escape_kdl(&cmd.name),
            escape_kdl(&cmd.description)
        ));
        for arg in &cmd.args {
            let help = arg.description.as_deref().unwrap_or("");
            if arg.name.starts_with('-') {
                out.push_str(&format!(
                    "  flag \"{}\" help=\"{}\"\n",
                    escape_kdl(&arg.name),
                    escape_kdl(help)
                ));
            } else {
                out.push_str(&format!(
                    "  arg \"<{}>\" help=\"{}\"\n",
                    escape_kdl(&arg.name),
                    escape_kdl(help)
                ));
            }
        }
        out.push_str("}\n");
    }
    out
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

fn escape_kdl(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
