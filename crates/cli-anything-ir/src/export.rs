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
            push_escaped_kdl(&mut out, short);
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

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc = match b {
            b'"' => "\\\"",
            b'\\' => "\\\\",
            0x08 => "\\b",
            0x0c => "\\f",
            b'\n' => "\\n",
            b'\r' => "\\r",
            b'\t' => "\\t",
            0x00..=0x1f => {
                if start < i {
                    out.push_str(&s[start..i]);
                }
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let esc_buf = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(b >> 4) as usize],
                    HEX[(b & 0x0f) as usize],
                ];
                if let Ok(esc_str) = std::str::from_utf8(&esc_buf) {
                    out.push_str(esc_str);
                }
                start = i + 1;
                continue;
            }
            _ => continue,
        };
        if start < i {
            out.push_str(&s[start..i]);
        }
        out.push_str(esc);
        start = i + 1;
    }
    if start < bytes.len() {
        out.push_str(&s[start..]);
    }
    out.push('"');
}

fn push_i64(out: &mut String, n: i64) {
    if n == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 24];
    let mut pos = buf.len();
    let mut v = n.unsigned_abs();
    while v > 0 {
        pos -= 1;
        buf[pos] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    if n < 0 {
        pos -= 1;
        buf[pos] = b'-';
    }
    if let Ok(s) = std::str::from_utf8(&buf[pos..]) {
        out.push_str(s);
    }
}

fn push_u64(out: &mut String, mut v: u64) {
    if v == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    while v > 0 {
        pos -= 1;
        buf[pos] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    if let Ok(s) = std::str::from_utf8(&buf[pos..]) {
        out.push_str(s);
    }
}

fn push_indent(out: &mut String, spaces: usize) {
    const SPACES: &str = "                                ";
    let mut rem = spaces;
    while rem > SPACES.len() {
        out.push_str(SPACES);
        rem -= SPACES.len();
    }
    if rem > 0 {
        out.push_str(&SPACES[..rem]);
    }
}

fn push_json_value_pretty(out: &mut String, val: &serde_json::Value, indent: usize) {
    match val {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                push_i64(out, i);
            } else if let Some(u) = n.as_u64() {
                push_u64(out, u);
            } else {
                use std::fmt::Write as _;
                let _ = write!(out, "{n}");
            }
        }
        serde_json::Value::String(s) => push_json_str(out, s),
        serde_json::Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]");
            } else {
                out.push_str("[\n");
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    push_indent(out, indent + 2);
                    push_json_value_pretty(out, item, indent + 2);
                }
                out.push('\n');
                push_indent(out, indent);
                out.push(']');
            }
        }
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
            } else {
                out.push_str("{\n");
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    push_indent(out, indent + 2);
                    push_json_str(out, k);
                    out.push_str(": ");
                    push_json_value_pretty(out, v, indent + 2);
                }
                out.push('\n');
                push_indent(out, indent);
                out.push('}');
            }
        }
    }
}

fn field_type_str(ft: FieldType) -> &'static str {
    match ft {
        FieldType::String => "string",
        FieldType::Integer => "integer",
        FieldType::Number => "number",
        FieldType::Boolean => "boolean",
        FieldType::Object => "object",
        FieldType::Array => "array",
    }
}

fn push_output_field_pretty(out: &mut String, f: &OutputField, indent: usize) {
    out.push_str("{\n");
    push_indent(out, indent + 2);
    out.push_str("\"name\": ");
    push_json_str(out, &f.name);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"type\": \"");
    out.push_str(field_type_str(f.field_type));
    out.push('"');
    if f.nullable {
        out.push_str(",\n");
        push_indent(out, indent + 2);
        out.push_str("\"nullable\": true");
    }
    if !f.enum_values.is_empty() {
        out.push_str(",\n");
        push_indent(out, indent + 2);
        out.push_str("\"enum\": [\n");
        for (i, ev) in f.enum_values.iter().enumerate() {
            if i > 0 {
                out.push_str(",\n");
            }
            push_indent(out, indent + 4);
            push_json_str(out, ev);
        }
        out.push('\n');
        push_indent(out, indent + 2);
        out.push(']');
    }
    if let Some(items) = &f.items {
        out.push_str(",\n");
        push_indent(out, indent + 2);
        out.push_str("\"items\": {\n");
        push_indent(out, indent + 4);
        out.push_str("\"type\": \"");
        out.push_str(field_type_str(items.field_type));
        out.push('"');
        if let Some(sub_fields) = &items.fields {
            out.push_str(",\n");
            push_indent(out, indent + 4);
            out.push_str("\"fields\": ");
            push_output_fields_pretty(out, sub_fields, indent + 4);
        }
        out.push('\n');
        push_indent(out, indent + 2);
        out.push('}');
    }
    if let Some(sub_fields) = &f.fields {
        out.push_str(",\n");
        push_indent(out, indent + 2);
        out.push_str("\"fields\": ");
        push_output_fields_pretty(out, sub_fields, indent + 2);
    }
    out.push('\n');
    push_indent(out, indent);
    out.push('}');
}

fn push_output_fields_pretty(out: &mut String, fields: &[OutputField], indent: usize) {
    if fields.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            out.push_str(",\n");
        }
        push_indent(out, indent + 2);
        push_output_field_pretty(out, f, indent + 2);
    }
    out.push('\n');
    push_indent(out, indent);
    out.push(']');
}

/// Serializes a [`CliSpecDocument`] directly to pretty-printed JSON (byte-identical to
/// `serde_json::to_string_pretty`) without generic `serde_json` formatter overhead.
pub fn render_clispec_json_pretty(doc: &CliSpecDocument) -> String {
    let mut out = String::with_capacity(4096 + doc.commands.len() * 1024);
    out.push_str("{\n  \"clispec\": ");
    push_json_str(&mut out, &doc.clispec);
    out.push_str(",\n  \"name\": ");
    push_json_str(&mut out, &doc.name);
    out.push_str(",\n  \"version\": ");
    push_json_str(&mut out, &doc.version);
    if let Some(desc) = &doc.description {
        out.push_str(",\n  \"description\": ");
        push_json_str(&mut out, desc);
    }
    out.push_str(",\n  \"output\": {\n    \"tty\": ");
    push_json_str(&mut out, &doc.output.tty);
    out.push_str(",\n    \"piped\": ");
    push_json_str(&mut out, &doc.output.piped);
    out.push_str("\n  },\n  \"global_args\": ");
    if doc.global_args.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (i, g) in doc.global_args.iter().enumerate() {
            if i > 0 {
                out.push_str(",\n");
            }
            out.push_str("    {\n      \"name\": ");
            push_json_str(&mut out, &g.name);
            if let Some(short) = &g.short {
                out.push_str(",\n      \"short\": ");
                push_json_str(&mut out, short);
            }
            out.push_str(",\n      \"type\": ");
            push_json_str(&mut out, &g.arg_type);
            if !g.enum_values.is_empty() {
                out.push_str(",\n      \"enum\": [\n");
                for (j, ev) in g.enum_values.iter().enumerate() {
                    if j > 0 {
                        out.push_str(",\n");
                    }
                    out.push_str("        ");
                    push_json_str(&mut out, ev);
                }
                out.push_str("\n      ]");
            }
            if let Some(def) = &g.default {
                out.push_str(",\n      \"default\": ");
                push_json_value_pretty(&mut out, def, 6);
            }
            out.push_str(",\n      \"description\": ");
            push_json_str(&mut out, &g.description);
            out.push_str("\n    }");
        }
        out.push_str("\n  ]");
    }

    out.push_str(",\n  \"commands\": ");
    if doc.commands.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (i, c) in doc.commands.iter().enumerate() {
            if i > 0 {
                out.push_str(",\n");
            }
            out.push_str("    {\n      \"name\": ");
            push_json_str(&mut out, &c.name);
            out.push_str(",\n      \"description\": ");
            push_json_str(&mut out, &c.description);
            out.push_str(",\n      \"effects\": \"");
            out.push_str(match c.effects {
                Effects::ReadOnly => "read_only",
                Effects::Idempotent => "idempotent",
                Effects::NonIdempotent => "non_idempotent",
            });
            out.push_str("\",\n      \"output_kind\": \"");
            out.push_str(match c.output_kind {
                OutputKind::Data => "data",
                OutputKind::Stream => "stream",
                OutputKind::Opaque => "opaque",
            });
            out.push('"');
            if let Some(card) = c.cardinality {
                out.push_str(",\n      \"cardinality\": \"");
                out.push_str(match card {
                    Cardinality::Single => "single",
                    Cardinality::Bounded => "bounded",
                    Cardinality::Unbounded => "unbounded",
                });
                out.push('"');
            }
            if let Some(pag) = &c.pagination {
                out.push_str(",\n      \"pagination\": {\n        \"style\": \"");
                out.push_str(match pag.style {
                    PaginationStyle::Cursor => "cursor",
                    PaginationStyle::Offset => "offset",
                    PaginationStyle::None => "none",
                });
                out.push('"');
                if let Some(cf) = &pag.cursor_field {
                    out.push_str(",\n        \"cursor_field\": ");
                    push_json_str(&mut out, cf);
                }
                if let Some(ca) = &pag.cursor_arg {
                    out.push_str(",\n        \"cursor_arg\": ");
                    push_json_str(&mut out, ca);
                }
                if let Some(oa) = &pag.offset_arg {
                    out.push_str(",\n        \"offset_arg\": ");
                    push_json_str(&mut out, oa);
                }
                if let Some(la) = &pag.limit_arg {
                    out.push_str(",\n        \"limit_arg\": ");
                    push_json_str(&mut out, la);
                }
                out.push_str("\n      }");
            }
            if let Some(fa) = &c.fields_arg {
                out.push_str(",\n      \"fields_arg\": ");
                push_json_str(&mut out, fa);
            }
            if let Some(sf) = &c.stream_format {
                out.push_str(",\n      \"stream_format\": ");
                push_json_str(&mut out, sf);
            }
            if let Some(mt) = &c.media_type {
                out.push_str(",\n      \"media_type\": ");
                push_json_str(&mut out, mt);
            }
            if let Some(cb) = &c.confirmation_bypass_arg {
                out.push_str(",\n      \"confirmation_bypass_arg\": ");
                push_json_str(&mut out, cb);
            }
            if let Some(ik) = &c.idempotency_key_arg {
                out.push_str(",\n      \"idempotency_key_arg\": ");
                push_json_str(&mut out, ik);
            }
            if c.requires_tty {
                out.push_str(",\n      \"requires_tty\": true");
            }
            if !c.args.is_empty() {
                out.push_str(",\n      \"args\": [\n");
                for (j, a) in c.args.iter().enumerate() {
                    if j > 0 {
                        out.push_str(",\n");
                    }
                    out.push_str("        {\n          \"name\": ");
                    push_json_str(&mut out, &a.name);
                    if let Some(short) = &a.short {
                        out.push_str(",\n          \"short\": ");
                        push_json_str(&mut out, short);
                    }
                    out.push_str(",\n          \"type\": ");
                    push_json_str(&mut out, &a.arg_type);
                    out.push_str(",\n          \"required\": ");
                    out.push_str(if a.required { "true" } else { "false" });
                    if let Some(def) = &a.default {
                        out.push_str(",\n          \"default\": ");
                        push_json_value_pretty(&mut out, def, 10);
                    }
                    if let Some(desc) = &a.description {
                        out.push_str(",\n          \"description\": ");
                        push_json_str(&mut out, desc);
                    }
                    out.push_str("\n        }");
                }
                out.push_str("\n      ]");
            }
            if !c.output_fields.is_empty() {
                out.push_str(",\n      \"output_fields\": ");
                push_output_fields_pretty(&mut out, &c.output_fields, 6);
            }
            if let Some(schema) = &c.stdout_schema {
                out.push_str(",\n      \"stdout_schema\": ");
                push_json_value_pretty(&mut out, schema, 6);
            }
            if !c.errors.is_empty() {
                out.push_str(",\n      \"errors\": [\n");
                for (j, err) in c.errors.iter().enumerate() {
                    if j > 0 {
                        out.push_str(",\n");
                    }
                    out.push_str("        ");
                    push_json_str(&mut out, err);
                }
                out.push_str("\n      ]");
            }
            out.push_str("\n    }");
        }
        out.push_str("\n  ]");
    }

    out.push_str(",\n  \"errors\": ");
    if doc.errors.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (i, e) in doc.errors.iter().enumerate() {
            if i > 0 {
                out.push_str(",\n");
            }
            out.push_str("    {\n      \"kind\": ");
            push_json_str(&mut out, &e.kind);
            out.push_str(",\n      \"exit_code\": ");
            push_i64(&mut out, i64::from(e.exit_code));
            out.push_str(",\n      \"retryable\": ");
            out.push_str(if e.retryable { "true" } else { "false" });
            out.push_str(",\n      \"description\": ");
            push_json_str(&mut out, &e.description);
            out.push_str("\n    }");
        }
        out.push_str("\n  ]");
    }

    if !doc.outcomes.is_empty() {
        out.push_str(",\n  \"outcomes\": [\n");
        for (i, o) in doc.outcomes.iter().enumerate() {
            if i > 0 {
                out.push_str(",\n");
            }
            out.push_str("    {\n      \"code\": ");
            push_i64(&mut out, i64::from(o.code));
            out.push_str(",\n      \"name\": ");
            push_json_str(&mut out, &o.name);
            out.push_str(",\n      \"description\": ");
            push_json_str(&mut out, &o.description);
            out.push_str("\n    }");
        }
        out.push_str("\n  ]");
    }

    out.push_str("\n}");
    out
}

/// Renders a companion OpenCLI JSON specification directly to pretty-printed JSON
/// without building an intermediate `serde_json::Value` tree or `Vec` of wrappers.
pub fn render_opencli_json_pretty(doc: &CliSpecDocument) -> Result<String, serde_json::Error> {
    let mut out = String::with_capacity(256 + doc.commands.len() * 384);
    out.push_str("{\n  \"opencli\": \"0.1\",\n  \"info\": {\n    \"title\": ");
    push_json_str(&mut out, &doc.name);
    out.push_str(",\n    \"version\": ");
    push_json_str(&mut out, &doc.version);
    out.push_str(",\n    \"summary\": ");
    push_json_str(&mut out, doc.description.as_deref().unwrap_or(""));
    out.push_str("\n  },\n  \"commands\": ");
    if doc.commands.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (i, c) in doc.commands.iter().enumerate() {
            if i > 0 {
                out.push_str(",\n");
            }
            out.push_str("    {\n      \"name\": ");
            push_json_str(&mut out, &c.name);
            out.push_str(",\n      \"description\": ");
            push_json_str(&mut out, &c.description);
            out.push_str(",\n      \"arguments\": ");
            let mut arg_count = 0usize;
            for a in &c.args {
                if !a.name.starts_with('-') {
                    if arg_count == 0 {
                        out.push_str("[\n");
                    } else {
                        out.push_str(",\n");
                    }
                    arg_count += 1;
                    out.push_str("        {\n          \"name\": ");
                    push_json_str(&mut out, &a.name);
                    out.push_str(",\n          \"required\": ");
                    out.push_str(if a.required { "true" } else { "false" });
                    out.push_str(",\n          \"description\": ");
                    match &a.description {
                        Some(d) => push_json_str(&mut out, d),
                        None => out.push_str("null"),
                    }
                    out.push_str("\n        }");
                }
            }
            if arg_count == 0 {
                out.push_str("[]");
            } else {
                out.push_str("\n      ]");
            }
            out.push_str(",\n      \"options\": ");
            let mut opt_count = 0usize;
            for a in &c.args {
                if a.name.starts_with('-') {
                    if opt_count == 0 {
                        out.push_str("[\n");
                    } else {
                        out.push_str(",\n");
                    }
                    opt_count += 1;
                    out.push_str("        {\n          \"name\": ");
                    push_json_str(&mut out, &a.name);
                    out.push_str(",\n          \"type\": ");
                    push_json_str(&mut out, &a.arg_type);
                    out.push_str(",\n          \"required\": ");
                    out.push_str(if a.required { "true" } else { "false" });
                    out.push_str(",\n          \"description\": ");
                    match &a.description {
                        Some(d) => push_json_str(&mut out, d),
                        None => out.push_str("null"),
                    }
                    out.push_str("\n        }");
                }
            }
            if opt_count == 0 {
                out.push_str("[]");
            } else {
                out.push_str("\n      ]");
            }
            out.push_str("\n    }");
        }
        out.push_str("\n  ]");
    }
    out.push_str("\n}");
    Ok(out)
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
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc = match b {
            b'\\' => "\\\\",
            b'"' => "\\\"",
            b'\n' => "\\n",
            b'\r' => "\\r",
            b'\t' => "\\t",
            0x00..=0x1f => {
                if start < i {
                    out.push_str(&s[start..i]);
                }
                let esc_buf = [
                    b'\\',
                    b'u',
                    b'{',
                    HEX[(b >> 4) as usize],
                    HEX[(b & 0x0f) as usize],
                    b'}',
                ];
                if let Ok(esc_str) = std::str::from_utf8(&esc_buf) {
                    out.push_str(esc_str);
                }
                start = i + 1;
                continue;
            }
            _ => continue,
        };
        if start < i {
            out.push_str(&s[start..i]);
        }
        out.push_str(esc);
        start = i + 1;
    }
    if start < bytes.len() {
        out.push_str(&s[start..]);
    }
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

        let expected_clispec = serde_json::to_string_pretty(&doc).unwrap();
        let actual_clispec = render_clispec_json_pretty(&doc);
        assert_eq!(actual_clispec, expected_clispec);
    }

    #[test]
    fn render_usage_kdl_escapes_control_chars_and_short_flag() {
        let mut doc = CliSpecDocument {
            clispec: "0.3".to_string(),
            name: "demo".to_string(),
            version: "1.0.0".to_string(),
            description: Some("line1\nline2\r\t\x00\x1f".to_string()),
            output: OutputDefaults::default(),
            global_args: vec![crate::clispec::GlobalArg {
                name: "--opt".to_string(),
                short: Some("-x\"\\\n".to_string()),
                arg_type: "string".to_string(),
                enum_values: vec![],
                default: None,
                description: "desc\nwith\tcontrols\x07".to_string(),
            }],
            commands: vec![],
            errors: CliSpecDocument::standard_errors(),
            outcomes: vec![],
        };
        doc.commands.push(CommandSpec {
            name: "ping".to_string(),
            description: "Ping\r\nnow".to_string(),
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
            args: vec![],
            output_fields: vec![],
            stdout_schema: Some(serde_json::json!({})),
            errors: vec!["usage".to_string()],
        });
        let kdl = render_usage_kdl(&doc);
        assert!(kdl.contains(r#"about "line1\nline2\r\t\u{00}\u{1f}""#), "{kdl}");
        assert!(
            kdl.contains(r#"flag "-x\"\\\n --opt" help="desc\nwith\tcontrols\u{07}" global=#true"#),
            "{kdl}"
        );
        assert!(kdl.contains(r#"cmd "ping" help="Ping\r\nnow""#), "{kdl}");
    }
}
