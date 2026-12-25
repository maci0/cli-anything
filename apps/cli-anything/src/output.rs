use clap::ValueEnum;
use cli_anything_evidence::{ErrorKind, ToolError};
use serde::Serialize;
use serde_json::Value;
use std::io::Write;

/// User-selectable output format (`-o, --output`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum OutputArg {
    #[default]
    Auto,
    Text,
    Json,
    Ndjson,
    Yaml,
    Toon,
}

/// Concrete resolved output format after TTY and `--json` resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedFormat {
    Text,
    Json,
    Ndjson,
    Yaml,
    Toon,
}

/// Resolves `-o/--output` and hidden `--json` against stdout TTY state.
///
/// Explicit `-o <fmt>` ALWAYS wins (including explicit `-o text` when piped).
/// In `auto` mode, `--json` or non-TTY stdout emits JSON; interactive TTY emits text.
pub fn resolve_format(arg: OutputArg, json_alias: bool, is_tty: bool) -> ResolvedFormat {
    match arg {
        OutputArg::Text => ResolvedFormat::Text,
        OutputArg::Json => ResolvedFormat::Json,
        OutputArg::Ndjson => ResolvedFormat::Ndjson,
        OutputArg::Yaml => ResolvedFormat::Yaml,
        OutputArg::Toon => ResolvedFormat::Toon,
        OutputArg::Auto => {
            if json_alias || !is_tty {
                ResolvedFormat::Json
            } else {
                ResolvedFormat::Text
            }
        }
    }
}

/// Returns true if the resolved output format is machine-structured (non-text).
pub fn is_structured(fmt: ResolvedFormat) -> bool {
    !matches!(fmt, ResolvedFormat::Text)
}

/// Determines whether ANSI color/style codes may be emitted.
///
/// Always false when stdout is piped, `NO_COLOR` is set, or `TERM=dumb`.
pub fn color_enabled(is_tty: bool) -> bool {
    if !is_tty {
        return false;
    }
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if std::env::var("TERM").is_ok_and(|t| t == "dumb") {
        return false;
    }
    true
}

/// Renders a serializable value in the requested format and writes it to `writer`.
pub fn write_rendered<T: Serialize, W: Write>(
    writer: &mut W,
    value: &T,
    format: ResolvedFormat,
    ansi: bool,
) -> Result<(), ToolError> {
    let json_val = serde_json::to_value(value).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to convert output value to JSON: {e}"),
        )
    })?;
    let rendered = render_value(&json_val, format, ansi)?;
    writer.write_all(rendered.as_bytes()).map_err(|e| {
        ToolError::new(ErrorKind::Internal, format!("failed to write stdout: {e}"))
    })?;
    Ok(())
}

/// Renders a [`serde_json::Value`] into the selected output format string.
pub fn render_value(
    value: &Value,
    format: ResolvedFormat,
    ansi: bool,
) -> Result<String, ToolError> {
    match format {
        ResolvedFormat::Json => {
            let mut s = serde_json::to_string_pretty(value).map_err(|e| {
                ToolError::new(ErrorKind::Internal, format!("failed to serialize JSON: {e}"))
            })?;
            s.push('\n');
            Ok(s)
        }
        ResolvedFormat::Ndjson => render_ndjson(value),
        ResolvedFormat::Yaml => Ok(render_yaml(value)),
        ResolvedFormat::Toon => Ok(render_toon(value)),
        ResolvedFormat::Text => Ok(render_text(value, ansi)),
    }
}

/// Formats an error for `stderr` matching the active output mode:
/// - Structured modes: single-line JSON error envelope on the last line of `stderr`.
/// - Text mode: clean human-readable message with optional hint.
pub fn format_error_for_stderr(err: &ToolError, format: ResolvedFormat) -> String {
    if is_structured(format) {
        err.to_envelope_json()
    } else {
        err.format_human()
    }
}

/// Renders NDJSON (one compact JSON object per line for arrays or collection envelopes).
pub fn render_ndjson(value: &Value) -> Result<String, ToolError> {
    let mut out = String::new();
    match value {
        Value::Array(items) => {
            for item in items {
                let line = serde_json::to_string(item).map_err(|e| {
                    ToolError::new(ErrorKind::Internal, format!("failed to encode NDJSON: {e}"))
                })?;
                out.push_str(&line);
                out.push('\n');
            }
        }
        Value::Object(map) => {
            let collection = map
                .get("items")
                .or_else(|| map.get("commands"))
                .and_then(Value::as_array)
                .filter(|arr| !arr.is_empty());
            if let Some(items) = collection {
                for item in items {
                    let line = serde_json::to_string(item).map_err(|e| {
                        ToolError::new(
                            ErrorKind::Internal,
                            format!("failed to encode NDJSON item: {e}"),
                        )
                    })?;
                    out.push_str(&line);
                    out.push('\n');
                }
            } else {
                let line = serde_json::to_string(value).map_err(|e| {
                    ToolError::new(ErrorKind::Internal, format!("failed to encode NDJSON: {e}"))
                })?;
                out.push_str(&line);
                out.push('\n');
            }
        }
        other => {
            let line = serde_json::to_string(other).map_err(|e| {
                ToolError::new(ErrorKind::Internal, format!("failed to encode NDJSON: {e}"))
            })?;
            out.push_str(&line);
            out.push('\n');
        }
    }
    Ok(out)
}

/// Deterministic zero-dependency JSON -> YAML 1.2 serializer.
pub fn render_yaml(value: &Value) -> String {
    let mut out = String::new();
    write_yaml_value(value, 0, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn write_yaml_value(value: &Value, indent: usize, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&yaml_scalar_string(s)),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                push_indent(out, indent);
                match item {
                    Value::Object(map) if !map.is_empty() => {
                        out.push_str("- ");
                        write_yaml_map_entries(map, indent + 2, true, out);
                    }
                    Value::Array(nested) if !nested.is_empty() => {
                        out.push_str("-\n");
                        write_yaml_value(item, indent + 2, out);
                    }
                    _ => {
                        out.push_str("- ");
                        write_yaml_value(item, indent + 2, out);
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            write_yaml_map_entries(map, indent, false, out);
        }
    }
}

fn write_yaml_map_entries(
    map: &serde_json::Map<String, Value>,
    indent: usize,
    first_inline: bool,
    out: &mut String,
) {
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if idx > 0 || !first_inline {
            push_indent(out, indent);
        }
        out.push_str(&yaml_key(k));
        match v {
            Value::Object(child) if !child.is_empty() => {
                out.push_str(":\n");
                write_yaml_map_entries(child, indent + 2, false, out);
            }
            Value::Array(child) if !child.is_empty() => {
                out.push_str(":\n");
                write_yaml_value(v, indent + 2, out);
            }
            _ => {
                out.push_str(": ");
                write_yaml_value(v, indent + 2, out);
            }
        }
    }
}

fn yaml_key(k: &str) -> String {
    if is_safe_yaml_plain(k) && !k.contains(':') && !k.contains(' ') {
        k.to_string()
    } else {
        yaml_double_quote(k)
    }
}

fn yaml_scalar_string(s: &str) -> String {
    if is_safe_yaml_plain(s) {
        s.to_string()
    } else {
        yaml_double_quote(s)
    }
}

fn is_safe_yaml_plain(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if s.starts_with(' ') || s.ends_with(' ') {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "null"
            | "~"
            | "true"
            | "false"
            | "yes"
            | "no"
            | "on"
            | "off"
            | ".nan"
            | ".inf"
            | "-.inf"
            | "+.inf"
    ) {
        return false;
    }
    if lower.starts_with("0x") || lower.starts_with("0o") || lower.starts_with("0b") {
        return false;
    }
    if s.parse::<f64>().is_ok() {
        return false;
    }
    let first = s.as_bytes()[0];
    if matches!(
        first,
        b'-' | b'?' | b':' | b',' | b'[' | b']' | b'{' | b'}' | b'#' | b'&' | b'*' | b'!' | b'|'
            | b'>' | b'\'' | b'"' | b'%' | b'@' | b'`'
    ) {
        return false;
    }
    if s.contains(": ") || s.contains(" #") || s.ends_with(':') {
        return false;
    }
    s.chars().all(|c| !c.is_control() && !matches!(c, '[' | ']' | '{' | '}' | '"'))
}

fn yaml_double_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Renders Token-Oriented Object Notation (TOON) — compact indentation-based key-value
/// format with header-once tabular arrays saving 40%+ tokens on uniform object lists.
pub fn render_toon(value: &Value) -> String {
    let mut out = String::new();
    write_toon_root(value, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn write_toon_root(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => write_toon_object(map, 0, out),
        Value::Array(items) => write_toon_array(None, items, 0, out),
        other => out.push_str(&toon_scalar(other)),
    }
}

fn write_toon_object(map: &serde_json::Map<String, Value>, indent: usize, out: &mut String) {
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        match v {
            Value::Array(items) => write_toon_array(Some(k), items, indent, out),
            Value::Object(child) => {
                push_indent(out, indent);
                out.push_str(&toon_key(k));
                if child.is_empty() {
                    out.push_str(": {}");
                } else {
                    out.push_str(":\n");
                    write_toon_object(child, indent + 2, out);
                }
            }
            scalar => {
                push_indent(out, indent);
                out.push_str(&toon_key(k));
                out.push_str(": ");
                out.push_str(&toon_scalar(scalar));
            }
        }
    }
}

fn write_toon_array(key: Option<&str>, items: &[Value], indent: usize, out: &mut String) {
    push_indent(out, indent);
    if let Some(k) = key {
        out.push_str(&toon_key(k));
    }
    let len = items.len();

    if len == 0 {
        out.push_str("[0]:");
        return;
    }

    // Primitive array -> compact single-line CSV
    if items.iter().all(is_primitive) {
        out.push_str(&format!("[{len}]: "));
        for (idx, item) in items.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&toon_cell(item));
        }
        return;
    }

    // Tabular array -> uniform objects with primitive values emit header ONCE!
    if let Some(columns) = tabular_columns(items) {
        out.push_str(&format!("[{len}]{{{}}}:", columns.join(",")));
        for item in items {
            out.push('\n');
            push_indent(out, indent + 2);
            if let Value::Object(map) = item {
                for (cidx, col) in columns.iter().enumerate() {
                    if cidx > 0 {
                        out.push(',');
                    }
                    let val = map.get(col).unwrap_or(&Value::Null);
                    out.push_str(&toon_cell(val));
                }
            }
        }
        return;
    }

    // Fallback for nested/heterogeneous arrays
    out.push_str(&format!("[{len}]:"));
    for item in items {
        out.push('\n');
        push_indent(out, indent + 2);
        match item {
            Value::Object(map) if !map.is_empty() => {
                out.push_str("- ");
                for (fidx, (k, v)) in map.iter().enumerate() {
                    if fidx > 0 {
                        out.push('\n');
                        push_indent(out, indent + 4);
                    }
                    match v {
                        Value::Array(sub) => {
                            write_toon_array_inline_key(k, sub, indent + 4, out);
                        }
                        Value::Object(sub) => {
                            out.push_str(&toon_key(k));
                            if sub.is_empty() {
                                out.push_str(": {}");
                            } else {
                                out.push_str(":\n");
                                write_toon_object(sub, indent + 6, out);
                            }
                        }
                        scalar => {
                            out.push_str(&toon_key(k));
                            out.push_str(": ");
                            out.push_str(&toon_scalar(scalar));
                        }
                    }
                }
            }
            Value::Array(sub) => {
                out.push_str("- ");
                write_toon_array_inline_key("", sub, indent + 4, out);
            }
            scalar => {
                out.push_str("- ");
                out.push_str(&toon_scalar(scalar));
            }
        }
    }
}

fn write_toon_array_inline_key(key: &str, items: &[Value], indent: usize, out: &mut String) {
    if !key.is_empty() {
        out.push_str(&toon_key(key));
    }
    let len = items.len();
    if len == 0 {
        out.push_str("[0]:");
        return;
    }
    if items.iter().all(is_primitive) {
        out.push_str(&format!("[{len}]: "));
        for (idx, item) in items.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&toon_cell(item));
        }
        return;
    }
    if let Some(columns) = tabular_columns(items) {
        out.push_str(&format!("[{len}]{{{}}}:", columns.join(",")));
        for item in items {
            out.push('\n');
            push_indent(out, indent + 2);
            if let Value::Object(map) = item {
                for (cidx, col) in columns.iter().enumerate() {
                    if cidx > 0 {
                        out.push(',');
                    }
                    let val = map.get(col).unwrap_or(&Value::Null);
                    out.push_str(&toon_cell(val));
                }
            }
        }
        return;
    }
    out.push_str(&format!("[{len}]:"));
    for item in items {
        out.push('\n');
        push_indent(out, indent + 2);
        out.push_str("- ");
        out.push_str(&toon_scalar(item));
    }
}

fn is_primitive(v: &Value) -> bool {
    matches!(
        v,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)
    )
}

/// Checks if an array consists solely of objects with primitive fields, returning the
/// deterministic ordered union of column keys.
fn tabular_columns(items: &[Value]) -> Option<Vec<String>> {
    if items.is_empty() {
        return None;
    }
    let mut columns: Vec<String> = Vec::new();
    for item in items {
        let Value::Object(map) = item else {
            return None;
        };
        if map.is_empty() {
            return None;
        }
        for (k, v) in map {
            if !is_primitive(v) {
                return None;
            }
            if !columns.contains(k) {
                columns.push(k.clone());
            }
        }
    }
    if columns.is_empty() {
        None
    } else {
        Some(columns)
    }
}

fn toon_key(k: &str) -> String {
    if !k.is_empty()
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        k.to_string()
    } else {
        yaml_double_quote(k)
    }
}

fn toon_scalar(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => {
            if s.is_empty()
                || s.starts_with(' ')
                || s.ends_with(' ')
                || s.contains('\n')
                || s.contains('\r')
                || s.contains('"')
            {
                yaml_double_quote(s)
            } else {
                s.clone()
            }
        }
        other => serde_json::to_string(other).unwrap_or_else(|_| "null".to_string()),
    }
}

fn toon_cell(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => {
            if s.is_empty()
                || s.starts_with(' ')
                || s.ends_with(' ')
                || s.contains(',')
                || s.contains('\n')
                || s.contains('\r')
                || s.contains('"')
                || matches!(s.as_str(), "true" | "false" | "null")
            {
                yaml_double_quote(s)
            } else {
                s.clone()
            }
        }
        other => yaml_double_quote(&serde_json::to_string(other).unwrap_or_default()),
    }
}

/// Clean human-readable text renderer with aligned tables for arrays of objects.
///
/// Emits zero ANSI escape codes when `ansi` is false (piped or `NO_COLOR`).
pub fn render_text(value: &Value, ansi: bool) -> String {
    let mut out = String::new();
    write_text_value(value, 0, ansi, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn write_text_value(value: &Value, indent: usize, ansi: bool, out: &mut String) {
    match value {
        Value::Object(map) => {
            if map.is_empty() {
                push_indent(out, indent);
                out.push_str("(empty)\n");
                return;
            }
            for (k, v) in map {
                match v {
                    Value::Array(items) => {
                        push_indent(out, indent);
                        write_label(k, ansi, out);
                        if items.is_empty() {
                            out.push_str(": (none)\n");
                        } else if items.iter().all(is_primitive) {
                            let joined: Vec<String> = items.iter().map(text_scalar).collect();
                            out.push_str(&format!(": {}\n", joined.join(", ")));
                        } else if let Some(cols) = text_table_columns(items) {
                            out.push_str(&format!(": ({})\n", items.len()));
                            write_text_table(&cols, items, indent + 2, ansi, out);
                        } else {
                            out.push_str(&format!(": ({})\n", items.len()));
                            for (idx, item) in items.iter().enumerate() {
                                push_indent(out, indent + 2);
                                out.push_str(&format!("[{}]\n", idx + 1));
                                write_text_value(item, indent + 4, ansi, out);
                            }
                        }
                    }
                    Value::Object(child) => {
                        push_indent(out, indent);
                        write_label(k, ansi, out);
                        if child.is_empty() {
                            out.push_str(": {}\n");
                        } else {
                            out.push_str(":\n");
                            write_text_value(v, indent + 2, ansi, out);
                        }
                    }
                    scalar => {
                        push_indent(out, indent);
                        write_label(k, ansi, out);
                        out.push_str(": ");
                        write_text_scalar(k, scalar, ansi, out);
                        out.push('\n');
                    }
                }
            }
        }
        Value::Array(items) => {
            if items.is_empty() {
                push_indent(out, indent);
                out.push_str("(none)\n");
            } else if let Some(cols) = text_table_columns(items) {
                write_text_table(&cols, items, indent, ansi, out);
            } else {
                for item in items {
                    push_indent(out, indent);
                    out.push_str("- ");
                    out.push_str(&text_scalar(item));
                    out.push('\n');
                }
            }
        }
        scalar => {
            push_indent(out, indent);
            out.push_str(&text_scalar(scalar));
            out.push('\n');
        }
    }
}

fn write_label(label: &str, ansi: bool, out: &mut String) {
    if ansi {
        out.push_str("\x1b[1m");
        out.push_str(label);
        out.push_str("\x1b[0m");
    } else {
        out.push_str(label);
    }
}

fn write_text_scalar(key: &str, val: &Value, ansi: bool, out: &mut String) {
    if ansi
        && let Value::Bool(b) = val
        && matches!(
            key,
            "ok" | "passed" | "valid" | "matched" | "caught" | "all_satisfied"
        )
    {
        if *b {
            out.push_str("\x1b[32mtrue\x1b[0m");
        } else {
            out.push_str("\x1b[31mfalse\x1b[0m");
        }
        return;
    }
    out.push_str(&text_scalar(val));
}

fn text_scalar(v: &Value) -> String {
    match v {
        Value::Null => "-".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(arr) => {
            if arr.is_empty() {
                "-".to_string()
            } else if arr.iter().all(is_primitive) {
                arr.iter().map(text_scalar).collect::<Vec<_>>().join(", ")
            } else {
                format!("[{} items]", arr.len())
            }
        }
        Value::Object(map) => format!("{{{} keys}}", map.len()),
    }
}

fn text_table_columns(items: &[Value]) -> Option<Vec<String>> {
    if items.is_empty() {
        return None;
    }
    let mut cols: Vec<String> = Vec::new();
    for item in items {
        let Value::Object(map) = item else {
            return None;
        };
        if map.is_empty() {
            return None;
        }
        for k in map.keys() {
            if !cols.contains(k) {
                cols.push(k.clone());
            }
        }
    }
    // Keep tables readable (up to 6 columns; wider objects print better as blocks)
    if cols.is_empty() || cols.len() > 6 {
        return None;
    }
    Some(cols)
}

fn write_text_table(
    cols: &[String],
    items: &[Value],
    indent: usize,
    ansi: bool,
    out: &mut String,
) {
    let mut widths: Vec<usize> = cols.iter().map(|c| c.chars().count()).collect();
    let mut rows: Vec<Vec<String>> = Vec::with_capacity(items.len());
    for item in items {
        let mut row = Vec::with_capacity(cols.len());
        if let Value::Object(map) = item {
            for (idx, col) in cols.iter().enumerate() {
                let cell = map.get(col).map_or_else(|| "-".to_string(), text_scalar);
                let clean = cell.replace('\n', " ");
                let char_count = clean.chars().count();
                let display = if char_count > 60 {
                    let mut truncated: String = clean.chars().take(59).collect();
                    truncated.push('…');
                    truncated
                } else {
                    clean
                };
                let display_width = display.chars().count();
                if display_width > widths[idx] {
                    widths[idx] = display_width;
                }
                row.push(display);
            }
        }
        rows.push(row);
    }

    push_indent(out, indent);
    for (idx, col) in cols.iter().enumerate() {
        if idx > 0 {
            out.push_str("  ");
        }
        let upper = col.to_ascii_uppercase();
        if ansi {
            out.push_str("\x1b[1m");
        }
        if idx + 1 == cols.len() {
            out.push_str(&upper);
        } else {
            out.push_str(&format!("{:<width$}", upper, width = widths[idx]));
        }
        if ansi {
            out.push_str("\x1b[0m");
        }
    }
    out.push('\n');

    for row in rows {
        push_indent(out, indent);
        for (idx, cell) in row.iter().enumerate() {
            if idx > 0 {
                out.push_str("  ");
            }
            if idx + 1 == row.len() {
                out.push_str(cell);
            } else {
                out.push_str(&format!("{:<width$}", cell, width = widths[idx]));
            }
        }
        out.push('\n');
    }
}

fn push_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push(' ');
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn output_resolution_honors_tty_piped_and_explicit_text() {
        assert_eq!(resolve_format(OutputArg::Auto, false, true), ResolvedFormat::Text);
        assert_eq!(resolve_format(OutputArg::Auto, false, false), ResolvedFormat::Json);
        assert_eq!(resolve_format(OutputArg::Auto, true, true), ResolvedFormat::Json);
        // Explicit -o text ALWAYS wins even when piped
        assert_eq!(resolve_format(OutputArg::Text, false, false), ResolvedFormat::Text);
        assert_eq!(resolve_format(OutputArg::Text, true, false), ResolvedFormat::Text);
        assert_eq!(resolve_format(OutputArg::Toon, false, true), ResolvedFormat::Toon);
    }

    #[test]
    fn text_mode_strips_ansi_when_piped() {
        let sample = json!({
            "passed": true,
            "score": 100,
            "checks": [
                {"id": "MUT001", "caught": true, "detail": "ok"},
                {"id": "MUT002", "caught": true, "detail": "ok"}
            ]
        });
        let plain = render_text(&sample, false);
        assert!(!plain.contains('\x1b'), "piped text must contain zero ANSI escapes");
        assert!(plain.contains("passed: true"));
        assert!(plain.contains("MUT001"));
    }

    #[test]
    fn ndjson_emits_one_valid_json_line_per_item() {
        let sample = json!({
            "items": [
                {"id": 1, "name": "alpha"},
                {"id": 2, "name": "beta"}
            ]
        });
        let rendered = render_ndjson(&sample).unwrap();
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 2);
        for line in lines {
            let parsed: Value = serde_json::from_str(line).unwrap();
            assert!(parsed.is_object());
        }
    }

    #[test]
    fn yaml_renders_clean_nested_structure() {
        let sample = json!({
            "ok": true,
            "version": "0.1.0",
            "checks": [
                {"name": "rustc", "ok": true, "detail": "rustc 1.97"},
                {"name": "note", "ok": false, "detail": "missing: value"}
            ]
        });
        let y = render_yaml(&sample);
        assert!(y.contains("ok: true\n"));
        assert!(y.contains("version: 0.1.0\n"));
        assert!(y.contains("checks:\n"));
        assert!(y.contains("  - name: rustc\n"));
        assert!(y.contains("    detail: \"missing: value\"\n"));
    }

    #[test]
    fn toon_saves_over_40_percent_on_object_arrays() {
        let items: Vec<Value> = (1..=12)
            .map(|i| {
                json!({
                    "id": format!("MUT{i:03}"),
                    "category": "header_mismatch",
                    "caught": true,
                    "detail": format!("findings={i}")
                })
            })
            .collect();
        let sample = json!({"passed": true, "checks": items});
        let json_compact = serde_json::to_string(&sample).unwrap();
        let toon = render_toon(&sample);
        assert!(toon.contains("checks[12]{id,category,caught,detail}:"));
        assert!(
            toon.len() * 100 <= json_compact.len() * 60,
            "expected >=40% savings: toon={} bytes vs json={} bytes\n{}",
            toon.len(),
            json_compact.len(),
            toon
        );
    }

    #[test]
    fn structured_error_envelope_is_single_line() {
        let err = ToolError::new(ErrorKind::PolicyDenied, "blocked by --read-only")
            .with_hint("Re-run without --read-only");
        let stderr_json = format_error_for_stderr(&err, ResolvedFormat::Json);
        assert!(!stderr_json.contains('\n'));
        let parsed: Value = serde_json::from_str(&stderr_json).unwrap();
        assert_eq!(parsed["error"]["kind"], "policy_denied");
        assert_eq!(parsed["error"]["exit_code"], 10);

        let stderr_text = format_error_for_stderr(&err, ResolvedFormat::Text);
        assert!(stderr_text.contains("Error [policy_denied]"));
        assert!(stderr_text.contains("Hint: Re-run without --read-only"));
    }

    #[test]
    fn text_table_uses_char_width_and_truncates_long_cells() {
        let long_cell = "é".repeat(65);
        let sample = json!([
            {"name": "café", "val": "ok"},
            {"name": "abcd", "val": "ok"},
            {"name": long_cell, "val": "tail"}
        ]);
        let rendered = render_text(&sample, false);
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 4);
        // Header + rows align on char count (60 chars + 2 spaces before VAL)
        let header_val_col = lines[0].chars().position(|c| c == 'V').unwrap();
        let row1_val_col = lines[1].chars().position(|c| c == 'o').unwrap();
        let row2_val_col = lines[2].chars().position(|c| c == 'o').unwrap();
        let row3_val_col = lines[3].chars().position(|c| c == 't').unwrap();
        assert_eq!(header_val_col, 62);
        assert_eq!(row1_val_col, 62);
        assert_eq!(row2_val_col, 62);
        assert_eq!(row3_val_col, 62);
        assert!(lines[3].contains('…'));
    }

    #[test]
    fn yaml_quotes_hex_octal_binary_and_plus_inf() {
        let sample = json!({
            "hex": "0x1a",
            "hex_upper": "0XFF",
            "oct": "0o755",
            "bin": "0b1010",
            "pos_inf": "+.inf",
            "pos_inf_upper": "+.INF",
            "plain": "hello"
        });
        let y = render_yaml(&sample);
        assert!(y.contains("hex: \"0x1a\"\n"));
        assert!(y.contains("hex_upper: \"0XFF\"\n"));
        assert!(y.contains("oct: \"0o755\"\n"));
        assert!(y.contains("bin: \"0b1010\"\n"));
        assert!(y.contains("pos_inf: \"+.inf\"\n"));
        assert!(y.contains("pos_inf_upper: \"+.INF\"\n"));
        assert!(y.contains("plain: hello\n"));
    }
}
