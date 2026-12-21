//! GraphQL SDL parser and Apollo/Relay Automatic Persisted Queries (APQ) manifest parser.

use crate::SynthesisBundle;
use cli_anything_evidence::{Confidence, ErrorKind, EvidenceLedger, EvidenceRecord, SourceKind, ToolError};
use cli_anything_ir::clispec::{
    Cardinality, Effects, FieldItems, FieldType, OutputField, OutputKind, PaginationSpec,
    PaginationStyle,
};
use cli_anything_ir::{AuthFlow, EndpointSpec, ParamLocation, ParamSpec, PolicyMode, TargetKind, TargetSpec};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
struct GqlField {
    name: String,
    args: Vec<GqlArg>,
    return_type: String,
    description: Option<String>,
}

#[derive(Debug, Clone)]
struct GqlArg {
    name: String,
    arg_type: String,
    has_default: bool,
}

#[derive(Debug, Default)]
struct ParsedSchema {
    query_type: String,
    mutation_type: String,
    subscription_type: String,
    objects: BTreeMap<String, Vec<GqlField>>,
    enums: BTreeMap<String, Vec<String>>,
}

/// Synthesizes a [`TargetSpec`] and [`EvidenceLedger`] from a GraphQL SDL schema (`CleanRoom`).
pub fn synthesize_from_graphql_sdl(
    cli_name: &str,
    source_name: &str,
    sdl: &str,
    base_url: &str,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let parsed = parse_sdl(sdl);

    let endpoint_path = url::Url::parse(base_url)
        .ok()
        .map(|u| {
            let p = u.path();
            if p.is_empty() || p == "/" {
                "/graphql".to_string()
            } else {
                p.to_string()
            }
        })
        .unwrap_or_else(|| "/graphql".to_string());

    let origin_url = url::Url::parse(base_url)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|_| base_url.to_string());

    let mut ledger = EvidenceLedger::new();
    let mut endpoints = Vec::new();

    let root_sections: [(&str, &str, Effects, OutputKind); 3] = [
        (&parsed.query_type, "query", Effects::ReadOnly, OutputKind::Data),
        (
            &parsed.mutation_type,
            "mutation",
            Effects::NonIdempotent,
            OutputKind::Data,
        ),
        (
            &parsed.subscription_type,
            "subscription",
            Effects::ReadOnly,
            OutputKind::Stream,
        ),
    ];

    for (type_name, op_kind, effects, output_kind) in root_sections {
        let Some(fields) = parsed.objects.get(type_name) else {
            continue;
        };

        for field in fields {
            let cmd_verb = to_kebab_case(&field.name);
            let command_path = format!("{op_kind} {cmd_verb}");
            let return_base = unwrap_gql_type(&field.return_type);
            let is_list_return = field.return_type.trim_start().starts_with('[');
            let is_connection = is_relay_connection(return_base, &parsed.objects);

            let (cardinality, pagination) = if output_kind == OutputKind::Stream {
                (None, None)
            } else if is_connection {
                let cursor_arg = if field.args.iter().any(|a| a.name == "after") {
                    "--after"
                } else {
                    "--cursor"
                };
                let limit_arg = if field.args.iter().any(|a| a.name == "first") {
                    "--first"
                } else {
                    "--limit"
                };
                (
                    Some(Cardinality::Unbounded),
                    Some(PaginationSpec {
                        style: PaginationStyle::Cursor,
                        cursor_field: Some("pageInfo.endCursor".to_string()),
                        cursor_arg: Some(cursor_arg.to_string()),
                        offset_arg: None,
                        limit_arg: Some(limit_arg.to_string()),
                    }),
                )
            } else if is_list_return && op_kind == "query" {
                let has_cursor_arg = field
                    .args
                    .iter()
                    .any(|a| matches!(a.name.as_str(), "cursor" | "after" | "pageToken"));
                if has_cursor_arg {
                    (
                        Some(Cardinality::Unbounded),
                        Some(PaginationSpec {
                            style: PaginationStyle::Cursor,
                            cursor_field: Some("nextCursor".to_string()),
                            cursor_arg: Some("--cursor".to_string()),
                            offset_arg: None,
                            limit_arg: Some("--limit".to_string()),
                        }),
                    )
                } else {
                    (
                        Some(Cardinality::Unbounded),
                        Some(PaginationSpec {
                            style: PaginationStyle::Offset,
                            cursor_field: None,
                            cursor_arg: None,
                            offset_arg: Some("--offset".to_string()),
                            limit_arg: Some("--limit".to_string()),
                        }),
                    )
                }
            } else {
                (Some(Cardinality::Single), None)
            };

            let mut params = Vec::new();
            let mut seen_flags = BTreeSet::new();
            for arg in &field.args {
                let flag = format!("--{}", to_kebab_case(&arg.name));
                if seen_flags.insert(flag.clone()) {
                    let required = arg.arg_type.trim_end().ends_with('!') && !arg.has_default;
                    params.push(ParamSpec {
                        default: None,
                        name: arg.name.clone(),
                        cli_flag: flag,
                        location: ParamLocation::Body,
                        param_type: map_gql_param_type(&arg.arg_type),
                        required,
                        description: Some(format!("GraphQL argument '{}' ({})", arg.name, arg.arg_type)),
                    });
                }
            }

            let output_fields = infer_gql_output_fields(return_base, &parsed, 0);
            let destructive = op_kind == "mutation" && is_destructive_name(&field.name);
            let description = field
                .description
                .clone()
                .unwrap_or_else(|| format!("GraphQL {op_kind} {} -> {}", field.name, field.return_type));

            let rec = EvidenceRecord::new(
                SourceKind::GraphQlSdl,
                format!("{source_name}#{type_name}.{}", field.name),
                format!("{type_name}.{} -> {}", field.name, field.return_type),
                Confidence::Verified,
                serde_json::json!({
                    "operation_kind": op_kind,
                    "type": type_name,
                    "field": field.name,
                    "return_type": field.return_type,
                    "relay_connection": is_connection,
                }),
            );
            let ev_id = ledger.insert(rec);

            endpoints.push(EndpointSpec {
                command_path,
                description,
                method: "POST".to_string(),
                path_template: endpoint_path.clone(),
                effects,
                output_kind,
                cardinality,
                pagination,
                destructive,
                idempotency_header: None,
                static_headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                params,
                output_fields,
                media_type: None,
                evidence_ids: vec![ev_id],
            });
        }
    }

    if endpoints.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "GraphQL SDL contains no Query, Mutation, or Subscription fields",
        ));
    }

    Ok(SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version: "0.1.0".to_string(),
            description: format!("CLI generated from GraphQL SDL '{source_name}'"),
            kind: TargetKind::Spec,
            policy,
            base_url: origin_url,
            extra_origins: Vec::new(),
            auth: AuthFlow::None,
            auth_alternatives: Vec::new(),
            endpoints,
            unknowns: Vec::new(),
        },
        scrubbed_exchanges: Vec::new(),
        ledger,
    })
}

/// Extracts Apollo or Relay Automatic Persisted Queries (APQ) `(operation_name, sha256_hash)` pairs.
pub fn parse_apq_manifest(json: &str) -> Result<Vec<(String, String)>, ToolError> {
    let val: serde_json::Value = serde_json::from_str(json)
        .map_err(|e| ToolError::new(ErrorKind::Usage, format!("invalid APQ manifest JSON: {e}")))?;

    let mut pairs: BTreeMap<String, String> = BTreeMap::new();

    match &val {
        serde_json::Value::Object(map) => {
            if let Some(ops) = map.get("operations").and_then(serde_json::Value::as_array) {
                extract_apq_array(ops, &mut pairs);
            } else if let Some(queries) = map.get("queries").and_then(serde_json::Value::as_object) {
                extract_apq_object(queries, &mut pairs);
            } else {
                extract_apq_object(map, &mut pairs);
            }
        }
        serde_json::Value::Array(arr) => {
            extract_apq_array(arr, &mut pairs);
        }
        _ => {
            return Err(ToolError::new(
                ErrorKind::Usage,
                "APQ manifest must be a JSON object or array",
            ));
        }
    }

    if pairs.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "no persisted query operations found in APQ manifest",
        ));
    }

    Ok(pairs.into_iter().collect())
}

fn extract_apq_array(arr: &[serde_json::Value], out: &mut BTreeMap<String, String>) {
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let hash = obj
            .get("id")
            .or_else(|| obj.get("sha256Hash"))
            .or_else(|| obj.get("hash"))
            .and_then(serde_json::Value::as_str);
        let name = obj
            .get("name")
            .or_else(|| obj.get("operationName"))
            .and_then(serde_json::Value::as_str)
            .map(ToString::to_string)
            .or_else(|| {
                obj.get("body")
                    .or_else(|| obj.get("source"))
                    .and_then(serde_json::Value::as_str)
                    .and_then(extract_operation_name_from_query)
            });

        if let (Some(op_name), Some(sha)) = (name, hash)
            && !op_name.is_empty()
            && !sha.is_empty()
        {
            out.insert(op_name, sha.to_string());
        }
    }
}

fn extract_apq_object(
    map: &serde_json::Map<String, serde_json::Value>,
    out: &mut BTreeMap<String, String>,
) {
    for (k, v) in map {
        let Some(s) = v.as_str() else {
            continue;
        };
        if is_sha256_hex(s) {
            out.insert(k.clone(), s.to_ascii_lowercase());
        } else if is_sha256_hex(k) {
            let op_name = extract_operation_name_from_query(s)
                .unwrap_or_else(|| format!("op_{}", &k[..8]));
            out.insert(op_name, k.to_ascii_lowercase());
        }
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn extract_operation_name_from_query(body: &str) -> Option<String> {
    let trimmed = body.trim();
    for kw in ["query", "mutation", "subscription"] {
        if let Some(rest) = trimmed.strip_prefix(kw) {
            let after_kw = rest.trim_start();
            let name: String = after_kw
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    None
}

fn parse_sdl(sdl: &str) -> ParsedSchema {
    let mut schema = ParsedSchema {
        query_type: "Query".to_string(),
        mutation_type: "Mutation".to_string(),
        subscription_type: "Subscription".to_string(),
        objects: BTreeMap::new(),
        enums: BTreeMap::new(),
    };

    let cleaned = strip_sdl_comments(sdl);
    let bytes = cleaned.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        i = skip_ws_and_commas(&cleaned, i);
        if i >= len {
            break;
        }

        // Skip optional leading description string before top-level definition.
        if bytes[i..].starts_with(b"\"\"\"") {
            if let Some(end) = cleaned[i + 3..].find("\"\"\"") {
                i = i + 3 + end + 3;
                continue;
            }
            break;
        }
        if bytes[i] == b'"' {
            i = skip_quoted_string(&cleaned, i);
            continue;
        }

        let (word, next_i) = read_ident(&cleaned, i);
        if word.is_empty() {
            i += 1;
            continue;
        }
        i = next_i;

        // Handle optional `extend` prefix.
        let keyword = if word == "extend" {
            i = skip_ws_and_commas(&cleaned, i);
            let (kw, ni) = read_ident(&cleaned, i);
            i = ni;
            kw
        } else {
            word
        };

        match keyword.as_str() {
            "schema" => {
                if let Some((body, after)) = extract_braced_block(&cleaned, i) {
                    for line in body.lines() {
                        let line = line.trim();
                        if let Some((k, v)) = line.split_once(':') {
                            let val = v.trim().to_string();
                            match k.trim() {
                                "query" if !val.is_empty() => schema.query_type = val,
                                "mutation" if !val.is_empty() => schema.mutation_type = val,
                                "subscription" if !val.is_empty() => schema.subscription_type = val,
                                _ => {}
                            }
                        }
                    }
                    i = after;
                }
            }
            "type" | "interface" => {
                i = skip_ws_and_commas(&cleaned, i);
                let (type_name, ni) = read_ident(&cleaned, i);
                i = ni;
                if let Some((body, after)) = extract_braced_block(&cleaned, i) {
                    let fields = parse_object_fields(body);
                    schema.objects.entry(type_name).or_default().extend(fields);
                    i = after;
                }
            }
            "enum" => {
                i = skip_ws_and_commas(&cleaned, i);
                let (enum_name, ni) = read_ident(&cleaned, i);
                i = ni;
                if let Some((body, after)) = extract_braced_block(&cleaned, i) {
                    let values: Vec<String> = body
                        .split_whitespace()
                        .filter(|t| !t.starts_with('@'))
                        .map(ToString::to_string)
                        .collect();
                    schema.enums.insert(enum_name, values);
                    i = after;
                }
            }
            "input" | "union" | "scalar" | "directive" => {
                if let Some((_, after)) = extract_braced_block(&cleaned, i) {
                    i = after;
                } else {
                    while i < len && bytes[i] != b'\n' {
                        i += 1;
                    }
                }
            }
            _ => {}
        }
    }

    schema
}

fn strip_sdl_comments(sdl: &str) -> String {
    let mut out = String::with_capacity(sdl.len());
    let mut chars = sdl.char_indices().peekable();
    let mut in_block_string = false;
    let mut in_string = false;

    while let Some((idx, ch)) = chars.next() {
        if in_block_string {
            out.push(ch);
            if ch == '"' && sdl[idx..].starts_with("\"\"\"") {
                out.push('"');
                out.push('"');
                chars.next();
                chars.next();
                in_block_string = false;
            }
            continue;
        }
        if in_string {
            out.push(ch);
            if ch == '\\' {
                if let Some((_, escaped)) = chars.next() {
                    out.push(escaped);
                }
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '"' {
            if sdl[idx..].starts_with("\"\"\"") {
                out.push_str("\"\"\"");
                chars.next();
                chars.next();
                in_block_string = true;
            } else {
                out.push(ch);
                in_string = true;
            }
        } else if ch == '#' {
            for (_, c2) in chars.by_ref() {
                if c2 == '\n' {
                    out.push('\n');
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }

    out
}

fn parse_object_fields(body: &str) -> Vec<GqlField> {
    let mut fields = Vec::new();
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut pending_desc: Option<String> = None;

    while i < len {
        i = skip_ws_and_commas(body, i);
        if i >= len {
            break;
        }

        // Capture field description string if present.
        if bytes[i..].starts_with(b"\"\"\"") {
            if let Some(end) = body[i + 3..].find("\"\"\"") {
                let desc = body[i + 3..i + 3 + end].trim().to_string();
                if !desc.is_empty() {
                    pending_desc = Some(desc);
                }
                i = i + 3 + end + 3;
                continue;
            }
            break;
        }
        if bytes[i] == b'"' {
            let end = skip_quoted_string(body, i);
            let content_end = if end > i + 1 && bytes.get(end - 1) == Some(&b'"') {
                end - 1
            } else {
                end
            };
            if let Some(raw) = body.get(i + 1..content_end)
                && !raw.trim().is_empty()
            {
                pending_desc = Some(raw.trim().to_string());
            }
            i = end;
            continue;
        }

        let (field_name, ni) = read_ident(body, i);
        if field_name.is_empty() {
            i += 1;
            continue;
        }
        i = skip_ws_and_commas(body, ni);

        let mut args = Vec::new();
        if i < len
            && bytes[i] == b'('
            && let Some((arg_block, after_args)) = extract_paren_block(body, i)
        {
            args = parse_field_args(arg_block);
            i = skip_ws_and_commas(body, after_args);
        }

        if i < len && bytes[i] == b':' {
            i = skip_ws_and_commas(body, i + 1);
            let (ret_type, after_type) = read_type_ref(body, i);
            i = after_type;

            // Skip optional field directives like `@deprecated(reason: "...")`.
            loop {
                i = skip_ws_and_commas(body, i);
                if i < len && bytes[i] == b'@' {
                    let (_, after_dir) = read_ident(body, i + 1);
                    i = skip_ws_and_commas(body, after_dir);
                    if i < len
                        && bytes[i] == b'('
                        && let Some((_, after_paren)) = extract_paren_block(body, i)
                    {
                        i = after_paren;
                    }
                } else {
                    break;
                }
            }

            if !ret_type.is_empty() {
                fields.push(GqlField {
                    name: field_name,
                    args,
                    return_type: ret_type,
                    description: pending_desc.take(),
                });
            }
        } else {
            pending_desc = None;
        }
    }

    fields
}

fn parse_field_args(arg_block: &str) -> Vec<GqlArg> {
    let mut args = Vec::new();
    let bytes = arg_block.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        i = skip_ws_and_commas(arg_block, i);
        if i >= len {
            break;
        }
        if bytes[i..].starts_with(b"\"\"\"") {
            if let Some(end) = arg_block[i + 3..].find("\"\"\"") {
                i = i + 3 + end + 3;
                continue;
            }
            break;
        }
        if bytes[i] == b'"' {
            i = skip_quoted_string(arg_block, i);
            continue;
        }

        let (arg_name, ni) = read_ident(arg_block, i);
        if arg_name.is_empty() {
            i += 1;
            continue;
        }
        i = skip_ws_and_commas(arg_block, ni);
        if i < len && bytes[i] == b':' {
            i = skip_ws_and_commas(arg_block, i + 1);
            let (arg_type, after_type) = read_type_ref(arg_block, i);
            i = skip_ws_and_commas(arg_block, after_type);

            let mut has_default = false;
            if i < len && bytes[i] == b'=' {
                has_default = true;
                i = skip_default_value(arg_block, i + 1);
            }

            if !arg_type.is_empty() {
                args.push(GqlArg {
                    name: arg_name,
                    arg_type,
                    has_default,
                });
            }
        }
    }

    args
}

fn skip_default_value(s: &str, mut i: usize) -> usize {
    let bytes = s.as_bytes();
    let len = bytes.len();
    i = skip_ws_and_commas(s, i);
    if i >= len {
        return i;
    }
    if bytes[i] == b'"' {
        return skip_quoted_string(s, i);
    }
    if bytes[i] == b'[' || bytes[i] == b'{' {
        let open = bytes[i];
        let close = if open == b'[' { b']' } else { b'}' };
        let mut depth = 0usize;
        while i < len {
            if bytes[i] == b'"' {
                i = skip_quoted_string(s, i);
                continue;
            }
            if bytes[i] == open {
                depth += 1;
            } else if bytes[i] == close {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            i += 1;
        }
        return i;
    }
    while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b',' {
        i += 1;
    }
    i
}

fn skip_ws_and_commas(s: &str, mut i: usize) -> usize {
    let bytes = s.as_bytes();
    while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
        i += 1;
    }
    i
}

fn skip_quoted_string(s: &str, mut i: usize) -> usize {
    let bytes = s.as_bytes();
    if i >= bytes.len() || bytes[i] != b'"' {
        return i;
    }
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn read_ident(s: &str, start: usize) -> (String, usize) {
    let bytes = s.as_bytes();
    let mut i = start;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    if i == start {
        return (String::new(), start);
    }
    (s[start..i].to_string(), i)
}

fn read_type_ref(s: &str, start: usize) -> (String, usize) {
    let bytes = s.as_bytes();
    let mut i = start;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric()
            || matches!(bytes[i], b'_' | b'[' | b']' | b'!'))
    {
        i += 1;
    }
    if i == start {
        return (String::new(), start);
    }
    (s[start..i].to_string(), i)
}

fn extract_braced_block(s: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    let mut i = start;
    while i < bytes.len() && bytes[i] != b'{' {
        if bytes[i] == b'"' {
            i = skip_quoted_string(s, i);
            continue;
        }
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    let body_start = i + 1;
    let mut depth = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"\"\"\"") {
            if let Some(end) = s[i + 3..].find("\"\"\"") {
                i = i + 3 + end + 3;
                continue;
            }
            return None;
        }
        if bytes[i] == b'"' {
            i = skip_quoted_string(s, i);
            continue;
        }
        if bytes[i] == b'{' {
            depth += 1;
        } else if bytes[i] == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some((&s[body_start..i], i + 1));
            }
        }
        i += 1;
    }
    None
}

fn extract_paren_block(s: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    if start >= bytes.len() || bytes[start] != b'(' {
        return None;
    }
    let body_start = start + 1;
    let mut i = start;
    let mut depth = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"\"\"\"") {
            if let Some(end) = s[i + 3..].find("\"\"\"") {
                i = i + 3 + end + 3;
                continue;
            }
            return None;
        }
        if bytes[i] == b'"' {
            i = skip_quoted_string(s, i);
            continue;
        }
        if bytes[i] == b'(' {
            depth += 1;
        } else if bytes[i] == b')' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some((&s[body_start..i], i + 1));
            }
        }
        i += 1;
    }
    None
}

fn unwrap_gql_type(ty: &str) -> &str {
    ty.trim()
        .trim_matches(|c| matches!(c, '[' | ']' | '!'))
}

fn is_relay_connection(type_name: &str, objects: &BTreeMap<String, Vec<GqlField>>) -> bool {
    if type_name.ends_with("Connection") {
        return true;
    }
    if let Some(fields) = objects.get(type_name) {
        let has_edges = fields.iter().any(|f| f.name == "edges" || f.name == "nodes");
        let has_page_info = fields
            .iter()
            .any(|f| f.name == "pageInfo" || unwrap_gql_type(&f.return_type) == "PageInfo");
        return has_edges && has_page_info;
    }
    false
}

fn map_gql_param_type(ty: &str) -> String {
    let trimmed = ty.trim();
    if trimmed.starts_with('[') {
        return "string[]".to_string();
    }
    match unwrap_gql_type(trimmed) {
        "Int" => "integer".to_string(),
        "Float" => "number".to_string(),
        "Boolean" => "boolean".to_string(),
        _ => "string".to_string(),
    }
}

fn infer_gql_output_fields(
    type_name: &str,
    schema: &ParsedSchema,
    depth: usize,
) -> Vec<OutputField> {
    if depth >= 2 {
        return Vec::new();
    }
    let Some(fields) = schema.objects.get(type_name) else {
        return Vec::new();
    };
    fields
        .iter()
        .map(|f| {
            let trimmed = f.return_type.trim();
            let nullable = !trimmed.ends_with('!');
            let is_list = trimmed.starts_with('[');
            let inner = unwrap_gql_type(trimmed);

            if is_list {
                let elem_type = map_gql_field_type(inner, schema);
                OutputField {
                    name: f.name.clone(),
                    field_type: FieldType::Array,
                    nullable,
                    enum_values: Vec::new(),
                    items: Some(Box::new(FieldItems {
                        field_type: elem_type,
                        fields: None,
                    })),
                    fields: None,
                }
            } else if let Some(enum_vals) = schema.enums.get(inner) {
                OutputField {
                    name: f.name.clone(),
                    field_type: FieldType::String,
                    nullable,
                    enum_values: enum_vals.clone(),
                    items: None,
                    fields: None,
                }
            } else {
                let ft = map_gql_field_type(inner, schema);
                let nested = if ft == FieldType::Object {
                    let sub = infer_gql_output_fields(inner, schema, depth + 1);
                    if sub.is_empty() { None } else { Some(sub) }
                } else {
                    None
                };
                OutputField {
                    name: f.name.clone(),
                    field_type: ft,
                    nullable,
                    enum_values: Vec::new(),
                    items: None,
                    fields: nested,
                }
            }
        })
        .collect()
}

fn map_gql_field_type(inner: &str, schema: &ParsedSchema) -> FieldType {
    match inner {
        "Int" => FieldType::Integer,
        "Float" => FieldType::Number,
        "Boolean" => FieldType::Boolean,
        "String" | "ID" => FieldType::String,
        other if schema.objects.contains_key(other) => FieldType::Object,
        _ => FieldType::String,
    }
}

fn is_destructive_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("delete")
        || lower.starts_with("remove")
        || lower.starts_with("destroy")
        || lower.starts_with("revoke")
        || lower.starts_with("purge")
}

pub(crate) fn to_kebab_case(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    let mut prev_is_lower_or_digit = false;
    for ch in input.chars() {
        if ch == '_' || ch == '-' || ch.is_whitespace() || ch == '.' {
            if !out.ends_with('-') && !out.is_empty() {
                out.push('-');
            }
            prev_is_lower_or_digit = false;
        } else if ch.is_ascii_uppercase() {
            if prev_is_lower_or_digit && !out.ends_with('-') {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
            prev_is_lower_or_digit = false;
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_is_lower_or_digit = true;
        }
    }
    out.trim_matches('-').to_string()
}
