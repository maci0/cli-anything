use crate::clispec::{
    ArgSpec, Cardinality, CliSpecDocument, CommandSpec, Effects, FieldType, OutputDefaults,
    OutputField, OutputKind, PaginationStyle,
};
use crate::target::{AuthFlow, EndpointSpec, TargetSpec};
use std::borrow::Cow;

const RESERVED_GLOBAL_FLAGS: &[&str] = &[
    "output",
    "json",
    "quiet",
    "no-input",
    "read-only",
    "max-bytes",
    "record-har",
    "help",
    "version",
];

/// Rewrites a command flag that collides with a generated CLI reserved flag to `--param-<flag>`.
pub fn remap_reserved_cli_flag(ep: &EndpointSpec, flag: &str) -> String {
    if !flag.starts_with('-') {
        return flag.to_string();
    }
    let trimmed = flag.trim_start_matches('-');
    if is_command_reserved_flag(ep, trimmed) {
        format!("--param-{trimmed}")
    } else {
        flag.to_string()
    }
}

fn is_command_reserved_flag(ep: &EndpointSpec, flag_no_dashes: &str) -> bool {
    if RESERVED_GLOBAL_FLAGS.contains(&flag_no_dashes) {
        return true;
    }
    if flag_no_dashes == "dry-run" && ep.effects != Effects::ReadOnly {
        return true;
    }
    if flag_no_dashes == "yes" && ep.destructive {
        return true;
    }
    if flag_no_dashes == "fields"
        && ep.output_kind == OutputKind::Data
        && (ep.cardinality == Some(Cardinality::Unbounded) || ep.output_fields.len() > 10)
    {
        return true;
    }
    if flag_no_dashes == "idempotency-key" && ep.effects == Effects::NonIdempotent {
        return true;
    }
    false
}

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
        let mut args: Vec<ArgSpec> = Vec::with_capacity(ep.params.len() + 6);
        for p in ep.params.iter().filter(|p| p.param_type != "const") {
            // Several body fields may share one secret flag.
            let cli_flag = remap_reserved_cli_flag(ep, &p.cli_flag);
            if p.param_type.starts_with("secret") && args.iter().any(|a| a.name == cli_flag) {
                continue;
            }
            args.push(ArgSpec {
                name: cli_flag,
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
                Some(serde_json::Value::Number(20u64.into())),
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
                                Some(serde_json::Value::Number(0u64.into())),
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
                Some(serde_json::Value::Bool(false)),
                "Preview redacted wire request without executing",
            );
        }

        let confirmation_bypass_arg = if ep.destructive {
            ensure_arg(
                &mut args,
                "--yes",
                "boolean",
                Some(serde_json::Value::Bool(false)),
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
    if !bytes.iter().any(|&b| b < 0x20 || b == b'"' || b == b'\\') {
        out.push_str(s);
        out.push('"');
        return;
    }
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
    if !bytes.iter().any(|&b| b < 0x20 || b == b'"' || b == b'\\') {
        out.push_str(s);
        return;
    }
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

/// Pre-rendered enriched companion spec strings produced directly from a [`TargetSpec`]
/// without materializing an intermediate [`CliSpecDocument`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrichedSpecStrings {
    pub clispec_json: String,
    pub usage_kdl: String,
    pub opencli_json: String,
}

#[derive(Clone, Copy)]
enum ArgDefaultView<'a> {
    Borrowed(&'a serde_json::Value),
    Int(i64),
    Bool(bool),
}

struct ArgView<'a> {
    name: Cow<'a, str>,
    arg_type: &'a str,
    required: bool,
    default: Option<ArgDefaultView<'a>>,
    description: Option<&'a str>,
}

fn ensure_arg_view<'a>(
    args: &mut Vec<ArgView<'a>>,
    name: &'a str,
    arg_type: &'a str,
    default: Option<ArgDefaultView<'a>>,
    desc: &'a str,
) {
    if args.iter().any(|a| a.name == name) {
        return;
    }
    args.push(ArgView {
        name: Cow::Borrowed(name),
        arg_type,
        required: false,
        default,
        description: Some(desc),
    });
}

const ENRICHED_GLOBAL_ARGS_JSON: &str = r#",
  "output": {
    "tty": "text",
    "piped": "json"
  },
  "global_args": [
    {
      "name": "--output",
      "short": "-o",
      "type": "string",
      "enum": [
        "auto",
        "text",
        "json",
        "ndjson",
        "yaml",
        "toon"
      ],
      "default": "auto",
      "description": "Output format; auto emits text on TTY and JSON when piped"
    },
    {
      "name": "--quiet",
      "short": "-q",
      "type": "boolean",
      "default": false,
      "description": "Suppress non-error diagnostics on stderr"
    },
    {
      "name": "--no-input",
      "type": "boolean",
      "default": false,
      "description": "Force non-interactive mode even on a TTY"
    },
    {
      "name": "--read-only",
      "type": "boolean",
      "default": false,
      "description": "Block any mutating command before execution"
    },
    {
      "name": "--max-bytes",
      "type": "integer",
      "default": 65536,
      "description": "Maximum bytes for structured JSON output before spilling to a temp file"
    },
    {
      "name": "--record-har",
      "type": "string",
      "description": "Record redacted HTTP request/response exchanges to a HAR 1.2 file"
    },
    {
      "name": "--plain",
      "type": "boolean",
      "default": false,
      "description": "Linear plain-text output without tables or ANSI escapes"
    },
    {
      "name": "--no-color",
      "type": "boolean",
      "default": false,
      "description": "Disable ANSI color and table formatting; also honored via NO_COLOR"
    },
    {
      "name": "--images",
      "type": "string",
      "enum": [
        "off",
        "kitty"
      ],
      "default": "off",
      "description": "Listing photo rendering; kitty emits Kitty graphics only when requested"
    },
    {
      "name": "--kitty-images",
      "type": "boolean",
      "default": false,
      "description": "Alias for --images kitty; never implied by TTY, JSON, or plain modes"
    },
    {
      "name": "--cookie-jar",
      "type": "string",
      "description": "Path to a Netscape cookies.txt or session config; cookie values stay off argv"
    }
  ],
  "commands": [
"#;

const BUILTIN_BASE_COMMANDS_JSON: &str = r#"    {
      "name": "schema",
      "description": "Print clispec v0.3 schema (offline, zero auth)",
      "effects": "read_only",
      "output_kind": "data",
      "cardinality": "single",
      "args": [
        {
          "name": "subpath",
          "type": "string[]",
          "required": false,
          "description": "Optional command prefix to narrow schema output"
        }
      ],
      "stdout_schema": {},
      "errors": [
        "usage"
      ]
    },
    {
      "name": "doctor",
      "description": "Check installation, config, and auth readiness",
      "effects": "read_only",
      "output_kind": "data",
      "cardinality": "single",
      "output_fields": [
        {
          "name": "ok",
          "type": "boolean"
        },
        {
          "name": "version",
          "type": "string"
        }
      ],
      "errors": [
        "internal"
      ]
    },
    {
      "name": "completions",
      "description": "Generate shell completion script",
      "effects": "read_only",
      "output_kind": "opaque",
      "media_type": "text/plain",
      "args": [
        {
          "name": "shell",
          "type": "string",
          "required": true,
          "description": "Target shell (bash, zsh, fish, powershell)"
        }
      ],
      "errors": [
        "usage"
      ]
    }"#;

const AUTH_STATUS_CMD_JSON: &str = r#",
    {
      "name": "auth status",
      "description": "Check active profile authentication state",
      "effects": "read_only",
      "output_kind": "data",
      "cardinality": "single",
      "output_fields": [
        {
          "name": "authenticated",
          "type": "boolean"
        },
        {
          "name": "profile",
          "type": "string"
        }
      ],
      "errors": [
        "auth"
      ]
    }"#;

const MCP_SERVE_CMD_JSON: &str = r#",
    {
      "name": "mcp-serve",
      "description": "Run embedded MCP JSON-RPC 2.0 server over stdio",
      "effects": "read_only",
      "output_kind": "stream",
      "stream_format": "jsonrpc",
      "args": [
        {
          "name": "--families",
          "type": "string",
          "required": false,
          "description": "Optional comma-separated command families to expose via MCP"
        }
      ],
      "errors": [
        "usage",
        "internal"
      ]
    }"#;

const AUTH_LOGIN_TOKEN_CMD_JSON: &str = r#",
    {
      "name": "auth login",
      "description": "Store credentials securely via --token-stdin or env var",
      "effects": "idempotent",
      "output_kind": "data",
      "cardinality": "single",
      "args": [
        {
          "name": "--token-stdin",
          "type": "boolean",
          "required": false,
          "default": false,
          "description": "Read credential token from stdin (never pass secrets in argv)"
        },
        {
          "name": "--profile",
          "type": "string",
          "required": false,
          "default": "default",
          "description": "Profile name to save credentials under"
        }
      ],
      "output_fields": [
        {
          "name": "authenticated",
          "type": "boolean"
        },
        {
          "name": "profile",
          "type": "string"
        },
        {
          "name": "auth_kind",
          "type": "string"
        }
      ],
      "errors": [
        "usage",
        "internal"
      ]
    }"#;

const AUTH_LOGIN_PASSWORD_CMD_JSON: &str = r#",
    {
      "name": "auth login",
      "description": "Log in with username and password and store the session",
      "effects": "idempotent",
      "output_kind": "data",
      "cardinality": "single",
      "args": [
        {
          "name": "--username",
          "type": "string",
          "required": false,
          "description": "Account username or email"
        },
        {
          "name": "--password-stdin",
          "type": "boolean",
          "required": false,
          "default": false,
          "description": "Read the password from the first line of stdin (never pass secrets in argv)"
        },
        {
          "name": "--profile",
          "type": "string",
          "required": false,
          "default": "default",
          "description": "Profile name to save credentials under"
        }
      ],
      "output_fields": [
        {
          "name": "authenticated",
          "type": "boolean"
        },
        {
          "name": "profile",
          "type": "string"
        },
        {
          "name": "auth_kind",
          "type": "string"
        }
      ],
      "errors": [
        "usage",
        "internal"
      ]
    }"#;

const AUTH_LOGOUT_CMD_JSON: &str = r#",
    {
      "name": "auth logout",
      "description": "Remove stored credentials for a profile",
      "effects": "idempotent",
      "output_kind": "data",
      "cardinality": "single",
      "args": [
        {
          "name": "--profile",
          "type": "string",
          "required": false,
          "default": "default",
          "description": "Profile name to remove"
        }
      ],
      "output_fields": [
        {
          "name": "logged_out",
          "type": "boolean"
        },
        {
          "name": "profile",
          "type": "string"
        }
      ],
      "errors": [
        "internal"
      ]
    }"#;

const AUTH_PROFILES_CMD_JSON: &str = r#",
    {
      "name": "auth profiles",
      "description": "List stored authentication profiles",
      "effects": "read_only",
      "output_kind": "data",
      "cardinality": "single",
      "output_fields": [
        {
          "name": "active_profile",
          "type": "string"
        },
        {
          "name": "profiles",
          "type": "array",
          "items": {
            "type": "string"
          }
        }
      ],
      "errors": [
        "internal"
      ]
    }"#;

const ENRICHED_GLOBAL_FLAGS_KDL: &str = "\nflag \"-o --output\" help=\"Output format; auto emits text on TTY and JSON when piped\" global=#true\nflag \"-q --quiet\" help=\"Suppress non-error diagnostics on stderr\" global=#true\nflag \"--no-input\" help=\"Force non-interactive mode even on a TTY\" global=#true\nflag \"--read-only\" help=\"Block any mutating command before execution\" global=#true\nflag \"--max-bytes\" help=\"Maximum bytes for structured JSON output before spilling to a temp file\" global=#true\nflag \"--record-har\" help=\"Record redacted HTTP request/response exchanges to a HAR 1.2 file\" global=#true\nflag \"--plain\" help=\"Linear plain-text output without tables or ANSI escapes\" global=#true\nflag \"--no-color\" help=\"Disable ANSI color and table formatting; also honored via NO_COLOR\" global=#true\nflag \"--images\" help=\"Listing photo rendering; kitty emits Kitty graphics only when requested\" global=#true\nflag \"--kitty-images\" help=\"Alias for --images kitty; never implied by TTY, JSON, or plain modes\" global=#true\nflag \"--cookie-jar\" help=\"Path to a Netscape cookies.txt or session config; cookie values stay off argv\" global=#true\n\ncmd \"schema\" help=\"Print clispec v0.3 schema (offline, zero auth)\" {\n  arg \"<subpath>\" help=\"Optional command prefix to narrow schema output\"\n}\ncmd \"doctor\" help=\"Check installation, config, and auth readiness\" {\n}\ncmd \"completions\" help=\"Generate shell completion script\" {\n  arg \"<shell>\" help=\"Target shell (bash, zsh, fish, powershell)\"\n}\n";

const AUTH_STATUS_CMD_KDL: &str =
    "cmd \"auth status\" help=\"Check active profile authentication state\" {\n}\n";

const MCP_SERVE_CMD_KDL: &str = "cmd \"mcp-serve\" help=\"Run embedded MCP JSON-RPC 2.0 server over stdio\" {\n  flag \"--families\" help=\"Optional comma-separated command families to expose via MCP\"\n}\n";

const AUTH_LOGIN_TOKEN_CMD_KDL: &str = "cmd \"auth login\" help=\"Store credentials securely via --token-stdin or env var\" {\n  flag \"--token-stdin\" help=\"Read credential token from stdin (never pass secrets in argv)\"\n  flag \"--profile\" help=\"Profile name to save credentials under\"\n}\n";

const AUTH_LOGIN_PASSWORD_CMD_KDL: &str = "cmd \"auth login\" help=\"Log in with username and password and store the session\" {\n  flag \"--username\" help=\"Account username or email\"\n  flag \"--password-stdin\" help=\"Read the password from the first line of stdin (never pass secrets in argv)\"\n  flag \"--profile\" help=\"Profile name to save credentials under\"\n}\n";

const AUTH_LOGOUT_CMD_KDL: &str = "cmd \"auth logout\" help=\"Remove stored credentials for a profile\" {\n  flag \"--profile\" help=\"Profile name to remove\"\n}\n";

const AUTH_PROFILES_CMD_KDL: &str =
    "cmd \"auth profiles\" help=\"List stored authentication profiles\" {\n}\n";

const BUILTIN_BASE_COMMANDS_OPENCLI: &str = r#"    {
      "name": "schema",
      "description": "Print clispec v0.3 schema (offline, zero auth)",
      "arguments": [
        {
          "name": "subpath",
          "required": false,
          "description": "Optional command prefix to narrow schema output"
        }
      ],
      "options": []
    },
    {
      "name": "doctor",
      "description": "Check installation, config, and auth readiness",
      "arguments": [],
      "options": []
    },
    {
      "name": "completions",
      "description": "Generate shell completion script",
      "arguments": [
        {
          "name": "shell",
          "required": true,
          "description": "Target shell (bash, zsh, fish, powershell)"
        }
      ],
      "options": []
    }"#;

const AUTH_STATUS_CMD_OPENCLI: &str = r#",
    {
      "name": "auth status",
      "description": "Check active profile authentication state",
      "arguments": [],
      "options": []
    }"#;

const MCP_SERVE_CMD_OPENCLI: &str = r#",
    {
      "name": "mcp-serve",
      "description": "Run embedded MCP JSON-RPC 2.0 server over stdio",
      "arguments": [],
      "options": [
        {
          "name": "--families",
          "type": "string",
          "required": false,
          "description": "Optional comma-separated command families to expose via MCP"
        }
      ]
    }"#;

const AUTH_LOGIN_TOKEN_CMD_OPENCLI: &str = r#",
    {
      "name": "auth login",
      "description": "Store credentials securely via --token-stdin or env var",
      "arguments": [],
      "options": [
        {
          "name": "--token-stdin",
          "type": "boolean",
          "required": false,
          "description": "Read credential token from stdin (never pass secrets in argv)"
        },
        {
          "name": "--profile",
          "type": "string",
          "required": false,
          "description": "Profile name to save credentials under"
        }
      ]
    }"#;

const AUTH_LOGIN_PASSWORD_CMD_OPENCLI: &str = r#",
    {
      "name": "auth login",
      "description": "Log in with username and password and store the session",
      "arguments": [],
      "options": [
        {
          "name": "--username",
          "type": "string",
          "required": false,
          "description": "Account username or email"
        },
        {
          "name": "--password-stdin",
          "type": "boolean",
          "required": false,
          "description": "Read the password from the first line of stdin (never pass secrets in argv)"
        },
        {
          "name": "--profile",
          "type": "string",
          "required": false,
          "description": "Profile name to save credentials under"
        }
      ]
    }"#;

const AUTH_LOGOUT_CMD_OPENCLI: &str = r#",
    {
      "name": "auth logout",
      "description": "Remove stored credentials for a profile",
      "arguments": [],
      "options": [
        {
          "name": "--profile",
          "type": "string",
          "required": false,
          "description": "Profile name to remove"
        }
      ]
    }"#;

const AUTH_PROFILES_CMD_OPENCLI: &str = r#",
    {
      "name": "auth profiles",
      "description": "List stored authentication profiles",
      "arguments": [],
      "options": []
    }"#;

/// Renders enriched `clispec.v0.3.json`, `usage.kdl`, and `opencli.json` directly from a
/// [`TargetSpec`] in a single pass without materializing an intermediate [`CliSpecDocument`].
///
/// Output is byte-identical to compiling via [`compile_target_to_clispec`], applying codegen
/// enrichment (`--max-bytes`, `--record-har`, `mcp-serve`, `auth login/logout/profiles`), and
/// calling [`render_clispec_json_pretty`], [`render_usage_kdl`], and [`render_opencli_json_pretty`].
pub fn render_enriched_specs_from_target(target: &TargetSpec) -> EnrichedSpecStrings {
    let ep_count = target.endpoints.len();
    let has_primary_auth = !matches!(target.auth, AuthFlow::None);
    let has_any_auth = has_primary_auth
        || target
            .auth_alternatives
            .iter()
            .any(|a| !matches!(a, AuthFlow::None));
    let has_password_login = matches!(target.auth, AuthFlow::PasswordLogin { .. })
        || target
            .auth_alternatives
            .iter()
            .any(|a| matches!(a, AuthFlow::PasswordLogin { .. }));

    let mut clispec = String::with_capacity(6144 + ep_count * 1280);
    let mut kdl = String::with_capacity(1024 + ep_count * 256);
    let mut opencli = String::with_capacity(2048 + ep_count * 512);

    // 1. Headers + global args + built-in base commands
    clispec.push_str("{\n  \"clispec\": \"0.3\",\n  \"name\": ");
    push_json_str(&mut clispec, &target.cli_name);
    clispec.push_str(",\n  \"version\": ");
    push_json_str(&mut clispec, &target.version);
    clispec.push_str(",\n  \"description\": ");
    push_json_str(&mut clispec, &target.description);
    clispec.push_str(ENRICHED_GLOBAL_ARGS_JSON);
    clispec.push_str(BUILTIN_BASE_COMMANDS_JSON);

    kdl.push_str("name \"");
    push_escaped_kdl(&mut kdl, &target.cli_name);
    kdl.push_str("\"\nbin \"");
    push_escaped_kdl(&mut kdl, &target.cli_name);
    kdl.push_str("\"\nversion \"");
    push_escaped_kdl(&mut kdl, &target.version);
    kdl.push_str("\"\nabout \"");
    push_escaped_kdl(&mut kdl, &target.description);
    kdl.push_str("\"\n");
    kdl.push_str(ENRICHED_GLOBAL_FLAGS_KDL);

    opencli.push_str("{\n  \"opencli\": \"0.1\",\n  \"info\": {\n    \"title\": ");
    push_json_str(&mut opencli, &target.cli_name);
    opencli.push_str(",\n    \"version\": ");
    push_json_str(&mut opencli, &target.version);
    opencli.push_str(",\n    \"summary\": ");
    push_json_str(&mut opencli, &target.description);
    opencli.push_str("\n  },\n  \"commands\": [\n");
    opencli.push_str(BUILTIN_BASE_COMMANDS_OPENCLI);

    if has_primary_auth {
        clispec.push_str(AUTH_STATUS_CMD_JSON);
        kdl.push_str(AUTH_STATUS_CMD_KDL);
        opencli.push_str(AUTH_STATUS_CMD_OPENCLI);
    }

    // 2. Endpoint commands (single pass with one reusable ArgView buffer)
    let mut has_mcp_serve = false;
    let mut has_auth_status = has_primary_auth;
    let mut has_auth_login = false;
    let mut has_auth_logout = false;
    let mut has_auth_profiles = false;
    let mut injected_login_username = false;

    let mut args: Vec<ArgView<'_>> = Vec::with_capacity(16);
    for ep in &target.endpoints {
        match ep.command_path.as_str() {
            "mcp-serve" => has_mcp_serve = true,
            "auth status" => has_auth_status = true,
            "auth login" => has_auth_login = true,
            "auth logout" => has_auth_logout = true,
            "auth profiles" => has_auth_profiles = true,
            _ => {}
        }

        args.clear();
        for p in ep.params.iter().filter(|p| p.param_type != "const") {
            let cli_flag = remap_reserved_cli_flag(ep, &p.cli_flag);
            if p.param_type.starts_with("secret") && args.iter().any(|a| a.name == cli_flag) {
                continue;
            }
            args.push(ArgView {
                name: Cow::Owned(cli_flag),
                arg_type: match p.param_type.as_str() {
                    "json" | "query_string" | "file" => "string",
                    "json_body" => "object",
                    "secret" | "secret_md5" => "boolean",
                    other => other,
                },
                required: p.required && !p.param_type.starts_with("secret"),
                default: p.default.as_ref().map(ArgDefaultView::Borrowed),
                description: p.description.as_deref(),
            });
        }

        let mut fields_arg: Option<&str> = None;
        if ep.output_kind == OutputKind::Data && ep.cardinality == Some(Cardinality::Unbounded) {
            ensure_arg_view(
                &mut args,
                "--limit",
                "integer",
                Some(ArgDefaultView::Int(20)),
                "Maximum items per page",
            );
            if let Some(pag) = &ep.pagination {
                match pag.style {
                    PaginationStyle::Cursor => {
                        if let Some(carg) = &pag.cursor_arg {
                            ensure_arg_view(
                                &mut args,
                                carg.as_str(),
                                "string",
                                None,
                                "Cursor for next page",
                            );
                        }
                    }
                    PaginationStyle::Offset => {
                        if let Some(oarg) = &pag.offset_arg {
                            ensure_arg_view(
                                &mut args,
                                oarg.as_str(),
                                "integer",
                                Some(ArgDefaultView::Int(0)),
                                "Offset into collection",
                            );
                        }
                    }
                    PaginationStyle::None => {}
                }
            }
            ensure_arg_view(
                &mut args,
                "--fields",
                "string[]",
                None,
                "Comma-separated output fields to project",
            );
            fields_arg = Some("--fields");
        } else if ep.output_fields.len() > 10 {
            ensure_arg_view(
                &mut args,
                "--fields",
                "string[]",
                None,
                "Comma-separated output fields to project",
            );
            fields_arg = Some("--fields");
        }

        if ep.effects != Effects::ReadOnly {
            ensure_arg_view(
                &mut args,
                "--dry-run",
                "boolean",
                Some(ArgDefaultView::Bool(false)),
                "Preview redacted wire request without executing",
            );
        }

        let confirmation_bypass_arg = if ep.destructive {
            ensure_arg_view(
                &mut args,
                "--yes",
                "boolean",
                Some(ArgDefaultView::Bool(false)),
                "Confirm destructive operation without a TTY",
            );
            Some("--yes")
        } else {
            None
        };

        let idempotency_key_arg = if ep.effects == Effects::NonIdempotent {
            ensure_arg_view(
                &mut args,
                "--idempotency-key",
                "string",
                None,
                "Caller-supplied key making retries safe",
            );
            Some("--idempotency-key")
        } else {
            None
        };

        if has_password_login && !injected_login_username && ep.command_path == "auth login" {
            injected_login_username = true;
            if !args.iter().any(|a| a.name == "--username") {
                args.insert(
                    0,
                    ArgView {
                        name: Cow::Borrowed("--username"),
                        arg_type: "string",
                        required: false,
                        default: None,
                        description: Some("Account username or email"),
                    },
                );
            }
        }

        // --- Emit clispec JSON for this endpoint ---
        clispec.push_str(",\n    {\n      \"name\": ");
        push_json_str(&mut clispec, &ep.command_path);
        clispec.push_str(",\n      \"description\": ");
        push_json_str(&mut clispec, &ep.description);
        clispec.push_str(",\n      \"effects\": \"");
        clispec.push_str(match ep.effects {
            Effects::ReadOnly => "read_only",
            Effects::Idempotent => "idempotent",
            Effects::NonIdempotent => "non_idempotent",
        });
        clispec.push_str("\",\n      \"output_kind\": \"");
        clispec.push_str(match ep.output_kind {
            OutputKind::Data => "data",
            OutputKind::Stream => "stream",
            OutputKind::Opaque => "opaque",
        });
        clispec.push('"');
        if ep.output_kind == OutputKind::Data {
            let card = ep.cardinality.unwrap_or(Cardinality::Single);
            clispec.push_str(",\n      \"cardinality\": \"");
            clispec.push_str(match card {
                Cardinality::Single => "single",
                Cardinality::Bounded => "bounded",
                Cardinality::Unbounded => "unbounded",
            });
            clispec.push('"');
        }
        if let Some(pag) = &ep.pagination {
            clispec.push_str(",\n      \"pagination\": {\n        \"style\": \"");
            clispec.push_str(match pag.style {
                PaginationStyle::Cursor => "cursor",
                PaginationStyle::Offset => "offset",
                PaginationStyle::None => "none",
            });
            clispec.push('"');
            if let Some(cf) = &pag.cursor_field {
                clispec.push_str(",\n        \"cursor_field\": ");
                push_json_str(&mut clispec, cf);
            }
            if let Some(ca) = &pag.cursor_arg {
                clispec.push_str(",\n        \"cursor_arg\": ");
                push_json_str(&mut clispec, ca);
            }
            if let Some(oa) = &pag.offset_arg {
                clispec.push_str(",\n        \"offset_arg\": ");
                push_json_str(&mut clispec, oa);
            }
            if let Some(la) = &pag.limit_arg {
                clispec.push_str(",\n        \"limit_arg\": ");
                push_json_str(&mut clispec, la);
            }
            clispec.push_str("\n      }");
        }
        if let Some(fa) = fields_arg {
            clispec.push_str(",\n      \"fields_arg\": ");
            push_json_str(&mut clispec, fa);
        }
        if ep.output_kind == OutputKind::Stream {
            clispec.push_str(",\n      \"stream_format\": \"ndjson\"");
        }
        if ep.output_kind == OutputKind::Opaque {
            let mt = ep
                .media_type
                .as_deref()
                .unwrap_or("application/octet-stream");
            clispec.push_str(",\n      \"media_type\": ");
            push_json_str(&mut clispec, mt);
        }
        if let Some(cb) = confirmation_bypass_arg {
            clispec.push_str(",\n      \"confirmation_bypass_arg\": ");
            push_json_str(&mut clispec, cb);
        }
        if let Some(ik) = idempotency_key_arg {
            clispec.push_str(",\n      \"idempotency_key_arg\": ");
            push_json_str(&mut clispec, ik);
        }
        if !args.is_empty() {
            clispec.push_str(",\n      \"args\": [\n");
            for (j, a) in args.iter().enumerate() {
                if j > 0 {
                    clispec.push_str(",\n");
                }
                clispec.push_str("        {\n          \"name\": ");
                push_json_str(&mut clispec, a.name.as_ref());
                clispec.push_str(",\n          \"type\": ");
                push_json_str(&mut clispec, a.arg_type);
                clispec.push_str(",\n          \"required\": ");
                clispec.push_str(if a.required { "true" } else { "false" });
                if let Some(def) = a.default {
                    clispec.push_str(",\n          \"default\": ");
                    match def {
                        ArgDefaultView::Borrowed(v) => push_json_value_pretty(&mut clispec, v, 10),
                        ArgDefaultView::Int(n) => push_i64(&mut clispec, n),
                        ArgDefaultView::Bool(b) => {
                            clispec.push_str(if b { "true" } else { "false" });
                        }
                    }
                }
                if let Some(desc) = a.description {
                    clispec.push_str(",\n          \"description\": ");
                    push_json_str(&mut clispec, desc);
                }
                clispec.push_str("\n        }");
            }
            clispec.push_str("\n      ]");
        }
        if ep.output_kind == OutputKind::Data {
            if ep.output_fields.is_empty() {
                clispec.push_str(",\n      \"stdout_schema\": {}");
            } else {
                clispec.push_str(",\n      \"output_fields\": ");
                push_output_fields_pretty(&mut clispec, &ep.output_fields, 6);
            }
        }
        clispec.push_str(
            ",\n      \"errors\": [\n        \"usage\",\n        \"network\",\n        \"rate_limit\",\n        \"internal\"",
        );
        if has_primary_auth {
            clispec.push_str(",\n        \"auth\"");
        }
        if ep.destructive {
            clispec.push_str(",\n        \"confirmation_required\"");
        }
        if ep.effects != Effects::ReadOnly {
            clispec.push_str(",\n        \"policy_denied\",\n        \"conflict\"");
        } else {
            clispec.push_str(",\n        \"not_found\"");
        }
        clispec.push_str("\n      ]\n    }");

        // --- Emit usage.kdl for this endpoint ---
        kdl.push_str("cmd \"");
        push_escaped_kdl(&mut kdl, &ep.command_path);
        kdl.push_str("\" help=\"");
        push_escaped_kdl(&mut kdl, &ep.description);
        kdl.push_str("\" {\n");
        for a in &args {
            let help = a.description.unwrap_or("");
            if a.name.starts_with('-') {
                kdl.push_str("  flag \"");
                push_escaped_kdl(&mut kdl, a.name.as_ref());
                kdl.push_str("\" help=\"");
                push_escaped_kdl(&mut kdl, help);
                kdl.push_str("\"\n");
            } else {
                kdl.push_str("  arg \"<");
                push_escaped_kdl(&mut kdl, a.name.as_ref());
                kdl.push_str(">\" help=\"");
                push_escaped_kdl(&mut kdl, help);
                kdl.push_str("\"\n");
            }
        }
        kdl.push_str("}\n");

        // --- Emit opencli.json for this endpoint ---
        opencli.push_str(",\n    {\n      \"name\": ");
        push_json_str(&mut opencli, &ep.command_path);
        opencli.push_str(",\n      \"description\": ");
        push_json_str(&mut opencli, &ep.description);
        opencli.push_str(",\n      \"arguments\": ");
        let mut arg_count = 0usize;
        for a in &args {
            if !a.name.starts_with('-') {
                if arg_count == 0 {
                    opencli.push_str("[\n");
                } else {
                    opencli.push_str(",\n");
                }
                arg_count += 1;
                opencli.push_str("        {\n          \"name\": ");
                push_json_str(&mut opencli, a.name.as_ref());
                opencli.push_str(",\n          \"required\": ");
                opencli.push_str(if a.required { "true" } else { "false" });
                opencli.push_str(",\n          \"description\": ");
                match a.description {
                    Some(d) => push_json_str(&mut opencli, d),
                    None => opencli.push_str("null"),
                }
                opencli.push_str("\n        }");
            }
        }
        if arg_count == 0 {
            opencli.push_str("[]");
        } else {
            opencli.push_str("\n      ]");
        }
        opencli.push_str(",\n      \"options\": ");
        let mut opt_count = 0usize;
        for a in &args {
            if a.name.starts_with('-') {
                if opt_count == 0 {
                    opencli.push_str("[\n");
                } else {
                    opencli.push_str(",\n");
                }
                opt_count += 1;
                opencli.push_str("        {\n          \"name\": ");
                push_json_str(&mut opencli, a.name.as_ref());
                opencli.push_str(",\n          \"type\": ");
                push_json_str(&mut opencli, a.arg_type);
                opencli.push_str(",\n          \"required\": ");
                opencli.push_str(if a.required { "true" } else { "false" });
                opencli.push_str(",\n          \"description\": ");
                match a.description {
                    Some(d) => push_json_str(&mut opencli, d),
                    None => opencli.push_str("null"),
                }
                opencli.push_str("\n        }");
            }
        }
        if opt_count == 0 {
            opencli.push_str("[]");
        } else {
            opencli.push_str("\n      ]");
        }
        opencli.push_str("\n    }");
    }

    // 3. Enriched trailing commands (matching enrich_clispec_in_place exact order)
    if !has_mcp_serve {
        clispec.push_str(MCP_SERVE_CMD_JSON);
        kdl.push_str(MCP_SERVE_CMD_KDL);
        opencli.push_str(MCP_SERVE_CMD_OPENCLI);
    }
    if has_any_auth {
        if !has_auth_status {
            clispec.push_str(AUTH_STATUS_CMD_JSON);
            kdl.push_str(AUTH_STATUS_CMD_KDL);
            opencli.push_str(AUTH_STATUS_CMD_OPENCLI);
        }
        if !has_auth_login {
            if has_password_login {
                clispec.push_str(AUTH_LOGIN_PASSWORD_CMD_JSON);
                kdl.push_str(AUTH_LOGIN_PASSWORD_CMD_KDL);
                opencli.push_str(AUTH_LOGIN_PASSWORD_CMD_OPENCLI);
            } else {
                clispec.push_str(AUTH_LOGIN_TOKEN_CMD_JSON);
                kdl.push_str(AUTH_LOGIN_TOKEN_CMD_KDL);
                opencli.push_str(AUTH_LOGIN_TOKEN_CMD_OPENCLI);
            }
        }
        if !has_auth_logout {
            clispec.push_str(AUTH_LOGOUT_CMD_JSON);
            kdl.push_str(AUTH_LOGOUT_CMD_KDL);
            opencli.push_str(AUTH_LOGOUT_CMD_OPENCLI);
        }
        if !has_auth_profiles {
            clispec.push_str(AUTH_PROFILES_CMD_JSON);
            kdl.push_str(AUTH_PROFILES_CMD_KDL);
            opencli.push_str(AUTH_PROFILES_CMD_OPENCLI);
        }
    }

    // 4. Top-level errors in clispec JSON + closing braces
    clispec.push_str("\n  ],\n  \"errors\": [\n");
    for (i, &k) in cli_anything_evidence::ErrorKind::ALL.iter().enumerate() {
        if i > 0 {
            clispec.push_str(",\n");
        }
        clispec.push_str("    {\n      \"kind\": ");
        push_json_str(&mut clispec, k.as_str());
        clispec.push_str(",\n      \"exit_code\": ");
        push_i64(&mut clispec, i64::from(k.exit_code()));
        clispec.push_str(",\n      \"retryable\": ");
        clispec.push_str(if k.retryable() { "true" } else { "false" });
        clispec.push_str(",\n      \"description\": ");
        push_json_str(&mut clispec, k.description());
        clispec.push_str("\n    }");
    }
    clispec.push_str("\n  ]\n}");
    opencli.push_str("\n  ]\n}");

    EnrichedSpecStrings {
        clispec_json: clispec,
        usage_kdl: kdl,
        opencli_json: opencli,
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
        assert!(
            kdl.contains(r#"about "line1\nline2\r\t\u{00}\u{1f}""#),
            "{kdl}"
        );
        assert!(
            kdl.contains(r#"flag "-x\"\\\n --opt" help="desc\nwith\tcontrols\u{07}" global=#true"#),
            "{kdl}"
        );
        assert!(kdl.contains(r#"cmd "ping" help="Ping\r\nnow""#), "{kdl}");
    }

    #[test]
    fn reserved_version_flag_is_remapped_in_clispec() {
        let target = TargetSpec {
            schema_version: 1,
            cli_name: "demo".to_string(),
            version: "1.0.0".to_string(),
            description: "Demo".to_string(),
            kind: TargetKind::Spec,
            policy: PolicyMode::CleanRoom,
            base_url: "https://api.example.com".to_string(),
            extra_origins: vec![],
            auth: AuthFlow::None,
            auth_alternatives: vec![],
            endpoints: vec![EndpointSpec {
                command_path: "search get".to_string(),
                description: "Search".to_string(),
                method: "GET".to_string(),
                path_template: "/rpc/v{version}/search/{arg}".to_string(),
                effects: Effects::ReadOnly,
                output_kind: OutputKind::Data,
                cardinality: Some(Cardinality::Single),
                pagination: None,
                destructive: false,
                idempotency_header: None,
                static_headers: vec![],
                params: vec![ParamSpec {
                    name: "version".to_string(),
                    cli_flag: "--version".to_string(),
                    location: ParamLocation::Path,
                    required: true,
                    param_type: "integer".to_string(),
                    description: None,
                    default: None,
                }],
                output_fields: vec![],
                media_type: None,
                evidence_ids: vec![],
            }],
            unknowns: vec![],
        };
        let doc = compile_target_to_clispec(&target);
        let cmd = doc
            .commands
            .iter()
            .find(|c| c.name == "search get")
            .unwrap();
        assert!(
            cmd.args.iter().any(|a| a.name == "--param-version"),
            "args={:?}",
            cmd.args
        );
        let rendered = render_enriched_specs_from_target(&target);
        assert!(rendered.clispec_json.contains("--param-version"));
        assert!(!rendered.clispec_json.contains("\"name\": \"--version\""));
    }
}
