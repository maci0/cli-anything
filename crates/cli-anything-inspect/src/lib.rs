#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Layer 1: Multi-target inspection, target routing, Clean-Room vs Authorized-Deep policy
//! enforcement, HAR/OpenAPI/JS route synthesis, and auth lifecycle inference.

use cli_anything_evidence::{
    Confidence, CoverageSummary, ErrorKind, EvidenceLedger, EvidenceRecord, ResidualUnknown,
    SourceKind, ToolError,
};
use cli_anything_ir::clispec::{
    Cardinality, Effects, FieldItems, FieldType, OutputField, OutputKind, PaginationSpec,
    PaginationStyle,
};
use cli_anything_ir::{
    AuthFlow, EndpointSpec, ParamLocation, ParamSpec, PolicyMode, TargetKind, TargetSpec, WireBody,
    WireExchange,
};
use cli_anything_wire::{HarImportOptions, Redactor, parse_har_1_2};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Result of inspecting a target input prior to or during synthesis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectionSummary {
    pub input: String,
    pub detected_kind: TargetKind,
    pub format: String,
    pub policy_used: PolicyMode,
    pub discovered_origins: Vec<String>,
    pub discovered_endpoints: usize,
    pub auth_detected: AuthFlow,
    pub evidence_count: usize,
    pub residual_unknowns: Vec<ResidualUnknown>,
}

/// Complete synthesis output ready to persist to a `.cli-anything` workspace.
#[derive(Debug, Clone)]
pub struct SynthesisBundle {
    pub target: TargetSpec,
    pub scrubbed_exchanges: Vec<WireExchange>,
    pub ledger: EvidenceLedger,
}

/// Classifies a target path or URL and identifies the appropriate inspection adapter.
pub fn classify_input(input: &str) -> (TargetKind, &'static str) {
    let lower = input.to_ascii_lowercase();
    if lower.ends_with(".har") {
        (TargetKind::Web, "har-1.2")
    } else if lower.ends_with(".apk") {
        (TargetKind::Android, "android-apk")
    } else if lower.ends_with(".ipa") || lower.ends_with(".app") {
        (TargetKind::Ios, "ios-bundle")
    } else if lower.ends_with(".asar") {
        (TargetKind::Desktop, "electron-asar")
    } else if lower.ends_with(".graphql") || lower.ends_with(".gql") {
        (TargetKind::Spec, "graphql-sdl")
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".ts") {
        (TargetKind::Web, "js-bundle")
    } else if lower.ends_with(".json") || lower.ends_with(".yaml") || lower.ends_with(".yml") {
        (TargetKind::Spec, "openapi-or-json")
    } else if lower.starts_with("http://") || lower.starts_with("https://") {
        (TargetKind::Web, "live-web-url")
    } else {
        (TargetKind::Desktop, "local-path")
    }
}

/// Enforces Clean-Room vs Authorized-Deep policy boundaries before inspecting sensitive targets.
pub fn enforce_policy(format: &str, policy: PolicyMode) -> Result<(), ToolError> {
    let requires_deep = matches!(format, "android-apk" | "ios-bundle" | "electron-asar" | "js-bundle");
    if requires_deep && policy == PolicyMode::CleanRoom {
        return Err(ToolError::new(
            ErrorKind::PolicyDenied,
            format!("inspecting '{format}' artifacts is refused in clean-room mode"),
        )
        .with_hint(
            "Only inspect software you own or are authorized to examine; pass --policy authorized-deep or supply a HAR/OpenAPI spec",
        ));
    }
    Ok(())
}

/// Inspects a file on disk and returns a structured inventory summary.
pub fn inspect_path(path: &Path, policy: PolicyMode) -> Result<InspectionSummary, ToolError> {
    let path_str = path.to_string_lossy().into_owned();
    let (kind, format) = classify_input(&path_str);
    enforce_policy(format, policy)?;

    let raw = std::fs::read_to_string(path).map_err(|e| {
        ToolError::new(
            ErrorKind::NotFound,
            format!("cannot read target '{}': {e}", path.display()),
        )
    })?;

    match format {
        "har-1.2" => {
            let bundle = synthesize_from_har("preview", &path_str, &raw, policy)?;
            let mut origins = vec![bundle.target.base_url.clone()];
            origins.extend(bundle.target.extra_origins.clone());
            Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: origins,
                discovered_endpoints: bundle.target.endpoints.len(),
                auth_detected: bundle.target.auth,
                evidence_count: bundle.ledger.len(),
                residual_unknowns: bundle.target.unknowns,
            })
        }
        "openapi-or-json" => {
            let bundle = synthesize_from_openapi("preview", &path_str, &raw, policy)?;
            Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: "openapi-3".to_string(),
                policy_used: policy,
                discovered_origins: vec![bundle.target.base_url],
                discovered_endpoints: bundle.target.endpoints.len(),
                auth_detected: bundle.target.auth,
                evidence_count: bundle.ledger.len(),
                residual_unknowns: bundle.target.unknowns,
            })
        }
        "js-bundle" => {
            let routes = extract_js_routes(&raw);
            Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: Vec::new(),
                discovered_endpoints: routes.len(),
                auth_detected: AuthFlow::None,
                evidence_count: routes.len(),
                residual_unknowns: vec![ResidualUnknown {
                    id: "unk_js_capture".to_string(),
                    kind: "runtime_wire_capture".to_string(),
                    question: "Static JS inspection discovered candidate routes without wire responses.".to_string(),
                    suggested_action: "Record an authorized HAR capture to verify headers, auth, and output schemas.".to_string(),
                    resolved: false,
                }],
            })
        }
        _ => Err(ToolError::new(
            ErrorKind::Usage,
            format!("format '{format}' is planned in milestone R3; provide a HAR 1.2, OpenAPI JSON, or JS file"),
        )
        .with_hint("See docs/ROADMAP.md (R1-R3) for mobile/desktop binary provider milestones")),
    }
}

/// Synthesizes a canonical [`TargetSpec`] + scrubbed cassettes + [`EvidenceLedger`] from a HAR 1.2 recording.
pub fn synthesize_from_har(
    cli_name: &str,
    source_name: &str,
    har_json: &str,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let mut exchanges = parse_har_1_2(source_name, har_json, &HarImportOptions::default())?;
    if exchanges.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "no API exchanges remained in HAR after filtering static assets",
        ));
    }

    // Mandatory pre-disk scrubbing BEFORE any synthesis or persistence.
    let mut redactor = Redactor::new();
    for ex in &mut exchanges {
        redactor.scrub_exchange(ex);
    }

    let mut ledger = EvidenceLedger::new();
    let mut origins = BTreeSet::new();
    for ex in &exchanges {
        if let Ok(u) = url::Url::parse(&ex.request.url) {
            origins.insert(u.origin().ascii_serialization());
        }
    }
    let mut origins_iter = origins.into_iter();
    let base_url = origins_iter
        .next()
        .unwrap_or_else(|| "https://api.example.com".to_string());
    let extra_origins: Vec<String> = origins_iter.collect();

    let auth = infer_auth_flow(&exchanges, cli_name);

    // Group exchanges by (method, normalized path template).
    let mut groups: BTreeMap<(String, String), Vec<&WireExchange>> = BTreeMap::new();
    for ex in &exchanges {
        let template = parameterize_url_path(&ex.request.url);
        groups
            .entry((ex.request.method.clone(), template))
            .or_default()
            .push(ex);
    }

    let mut endpoints = Vec::new();
    let mut unknowns = Vec::new();
    let mut observed_rate_limit = false;

    for ((method, path_template), group) in groups {
        let mut status_codes = BTreeSet::new();
        for ex in &group {
            status_codes.insert(ex.response.status);
            if ex.response.status == 429 {
                observed_rate_limit = true;
            }
        }

        let command_path = derive_command_path(&method, &path_template);
        let has_id_param = path_template.contains('{');
        let idempotency_header = group.iter().find_map(|ex| {
            ex.request
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("idempotency-key") || h.name.eq_ignore_ascii_case("x-idempotency-key"))
                .map(|h| h.name.clone())
        });

        let effects = match method.as_str() {
            "GET" | "HEAD" | "OPTIONS" => Effects::ReadOnly,
            "PUT" | "DELETE" => Effects::Idempotent,
            _ => Effects::NonIdempotent,
        };
        let destructive = method == "DELETE";

        // Infer pagination & cardinality from query params and response envelope.
        let (cardinality, pagination) = infer_cardinality_and_pagination(&method, has_id_param, &group);

        // Extract path, query, and body parameters.
        let params = extract_params(&path_template, &group, &pagination);

        // Preserve consistent non-auth, non-volatile headers observed on this endpoint.
        let static_headers = extract_static_headers(&group);

        // Infer output fields from observed JSON responses.
        let output_fields = infer_output_fields(&group);

        let mut rec = EvidenceRecord::new(
            SourceKind::HarCapture,
            format!("{source_name}#{method}:{path_template}"),
            format!("{method} {path_template} -> {command_path}"),
            Confidence::High,
            serde_json::json!({
                "method": method,
                "path_template": path_template,
                "command_path": command_path,
                "observed_count": group.len(),
            }),
        );
        rec.coverage = CoverageSummary {
            observed_requests: group.len(),
            distinct_status_codes: status_codes.into_iter().collect(),
            notes: Vec::new(),
        };
        let ev_id = ledger.insert(rec);

        endpoints.push(EndpointSpec {
            command_path: command_path.clone(),
            description: format!("{} {}", describe_verb(&command_path), path_template),
            method,
            path_template,
            effects,
            output_kind: OutputKind::Data,
            cardinality: Some(cardinality),
            pagination,
            destructive,
            idempotency_header,
            static_headers,
            params,
            output_fields,
            media_type: None,
            evidence_ids: vec![ev_id],
        });
    }

    if !observed_rate_limit {
        unknowns.push(ResidualUnknown {
            id: "unk_rate_limit".to_string(),
            kind: "rate_limit_headers".to_string(),
            question: "No HTTP 429 response observed; exact Retry-After header semantics unverified.".to_string(),
            suggested_action: "Verify backoff behavior against chaos replay (429 Retry-After).".to_string(),
            resolved: false,
        });
    }

    Ok(SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version: "0.1.0".to_string(),
            description: format!("Wire-faithful CLI generated for {base_url}"),
            kind: TargetKind::Web,
            policy,
            base_url,
            extra_origins,
            auth,
            endpoints,
            unknowns,
        },
        scrubbed_exchanges: exchanges,
        ledger,
    })
}

/// Synthesizes a [`TargetSpec`] from an OpenAPI 3.x JSON specification (`CleanRoom`).
pub fn synthesize_from_openapi(
    cli_name: &str,
    source_name: &str,
    spec_json: &str,
    policy: PolicyMode,
) -> Result<SynthesisBundle, ToolError> {
    let val: serde_json::Value = serde_json::from_str(spec_json).map_err(|e| {
        ToolError::new(ErrorKind::Usage, format!("invalid OpenAPI JSON: {e}"))
    })?;
    let paths = val
        .get("paths")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| ToolError::new(ErrorKind::Usage, "OpenAPI document missing 'paths' object"))?;

    let base_url = val
        .get("servers")
        .and_then(serde_json::Value::as_array)
        .and_then(|s| s.first())
        .and_then(|s| s.get("url"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("https://api.example.com")
        .to_string();

    let title = val
        .get("info")
        .and_then(|i| i.get("title"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or(cli_name);

    let mut ledger = EvidenceLedger::new();
    let mut endpoints = Vec::new();

    for (path_tpl, item) in paths {
        let Some(methods) = item.as_object() else {
            continue;
        };
        for (method_raw, op) in methods {
            let method = method_raw.to_ascii_uppercase();
            if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
                continue;
            }
            let command_path = derive_command_path(&method, path_tpl);
            let summary = op
                .get("summary")
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("{method} {path_tpl}"));
            let effects = match method.as_str() {
                "GET" => Effects::ReadOnly,
                "PUT" | "DELETE" => Effects::Idempotent,
                _ => Effects::NonIdempotent,
            };
            let rec = EvidenceRecord::new(
                SourceKind::OpenApi,
                format!("{source_name}#/paths/{path_tpl}/{method_raw}"),
                summary.clone(),
                Confidence::Verified,
                serde_json::json!({"method": method, "path": path_tpl}),
            );
            let ev_id = ledger.insert(rec);
            endpoints.push(EndpointSpec {
                command_path,
                description: summary,
                method: method.clone(),
                path_template: path_tpl.clone(),
                effects,
                output_kind: OutputKind::Data,
                cardinality: Some(Cardinality::Single),
                pagination: None,
                destructive: method == "DELETE",
                idempotency_header: None,
                static_headers: Vec::new(),
                params: Vec::new(),
                output_fields: Vec::new(),
                media_type: None,
                evidence_ids: vec![ev_id],
            });
        }
    }

    Ok(SynthesisBundle {
        target: TargetSpec {
            schema_version: 1,
            cli_name: cli_name.to_string(),
            version: "0.1.0".to_string(),
            description: format!("CLI generated from OpenAPI spec '{title}'"),
            kind: TargetKind::Spec,
            policy,
            base_url,
            extra_origins: Vec::new(),
            auth: AuthFlow::None,
            endpoints,
            unknowns: Vec::new(),
        },
        scrubbed_exchanges: Vec::new(),
        ledger,
    })
}

/// Pure-Rust static JS/TS route scanner extracting candidate `fetch`/`axios`/API paths.
pub fn extract_js_routes(source: &str) -> Vec<String> {
    let mut routes = BTreeSet::new();
    if let Ok(re) = Regex::new(r#"["'`](/(?:api|v[0-9]+)/[A-Za-z0-9_./{}$:-]+)["'`]"#) {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                routes.insert(m.as_str().to_string());
            }
        }
    }
    routes.into_iter().collect()
}

fn infer_auth_flow(exchanges: &[WireExchange], cli_name: &str) -> AuthFlow {
    let env_prefix = cli_name.to_ascii_uppercase().replace('-', "_");
    for ex in exchanges {
        if let Some(auth) = ex.request.header_ci("authorization")
            && auth.to_ascii_lowercase().starts_with("bearer ")
        {
            return AuthFlow::BearerToken {
                env_var: format!("{env_prefix}_TOKEN"),
                refresh_url: None,
            };
        }
        for key_header in ["x-api-key", "api-key", "x-auth-token"] {
            if ex.request.header_ci(key_header).is_some() {
                return AuthFlow::ApiKey {
                    placement: ParamLocation::Header,
                    name: key_header.to_string(),
                    env_var: format!("{env_prefix}_API_KEY"),
                };
            }
        }
        if ex.request.header_ci("cookie").is_some() {
            let csrf = ex
                .request
                .headers
                .iter()
                .find(|h| h.name.to_ascii_lowercase().contains("csrf") || h.name.to_ascii_lowercase().contains("xsrf"))
                .map(|h| h.name.clone());
            return AuthFlow::BrowserSession {
                login_url: String::new(),
                cookie_names: vec!["session".to_string()],
                csrf_header: csrf,
            };
        }
    }
    AuthFlow::None
}

fn parameterize_url_path(raw_url: &str) -> String {
    let path = url::Url::parse(raw_url)
        .map(|u| u.path().to_string())
        .unwrap_or_else(|_| raw_url.split('?').next().unwrap_or("/").to_string());

    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut out = Vec::with_capacity(segments.len());
    for (idx, seg) in segments.iter().enumerate() {
        if is_dynamic_id_segment(seg) {
            let parent = idx
                .checked_sub(1)
                .and_then(|p| segments.get(p))
                .copied()
                .unwrap_or("item");
            let singular = parent.strip_suffix('s').unwrap_or(parent);
            out.push(format!("{{{singular}_id}}"));
        } else {
            out.push((*seg).to_string());
        }
    }
    format!("/{}", out.join("/"))
}

fn is_dynamic_id_segment(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    // Pure integer IDs
    if seg.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    // Prefixed IDs like todo_101, usr_abc123
    if let Some((_, suffix)) = seg.split_once('_')
        && !suffix.is_empty()
        && suffix.chars().any(|c| c.is_ascii_digit())
    {
        return true;
    }
    // UUID-like segments
    seg.len() == 36 && seg.chars().filter(|&c| c == '-').count() == 4
}

fn derive_command_path(method: &str, path_template: &str) -> String {
    let segs: Vec<&str> = path_template
        .split('/')
        .filter(|s| !s.is_empty() && !s.starts_with('{'))
        .filter(|s| !(s.starts_with('v') && s[1..].chars().all(|c| c.is_ascii_digit())))
        .filter(|s| *s != "api")
        .collect();

    let resource = segs.last().copied().unwrap_or("root").replace('_', "-");
    let has_trailing_param = path_template.trim_end_matches('/').ends_with('}');
    let verb = match (method, has_trailing_param) {
        ("GET", false) => "list",
        ("GET", true) => "get",
        ("POST", _) => "create",
        ("PUT" | "PATCH", _) => "update",
        ("DELETE", _) => "delete",
        _ => "call",
    };
    format!("{resource} {verb}")
}

fn describe_verb(cmd: &str) -> &'static str {
    if cmd.ends_with(" list") {
        "List resources from"
    } else if cmd.ends_with(" get") {
        "Fetch single resource from"
    } else if cmd.ends_with(" create") {
        "Create resource via"
    } else if cmd.ends_with(" update") {
        "Update resource via"
    } else if cmd.ends_with(" delete") {
        "Delete resource via"
    } else {
        "Invoke"
    }
}

fn infer_cardinality_and_pagination(
    method: &str,
    has_id_param: bool,
    group: &[&WireExchange],
) -> (Cardinality, Option<PaginationSpec>) {
    if method != "GET" || has_id_param {
        return (Cardinality::Single, None);
    }

    let mut has_cursor = false;
    let mut has_offset = false;
    let mut cursor_field = None;
    let mut looks_like_collection = false;

    for ex in group {
        if let Ok(u) = url::Url::parse(&ex.request.url) {
            for (k, _) in u.query_pairs() {
                if k == "cursor" || k == "after" || k == "page_token" {
                    has_cursor = true;
                } else if k == "offset" || k == "page" {
                    has_offset = true;
                }
            }
        }
        if let WireBody::Json { value, .. } = &ex.response.body {
            if value.is_array() {
                looks_like_collection = true;
            } else if let Some(obj) = value.as_object() {
                if obj.get("items").is_some_and(serde_json::Value::is_array)
                    || obj.get("data").is_some_and(serde_json::Value::is_array)
                {
                    looks_like_collection = true;
                }
                for key in ["next_cursor", "nextCursor", "next_page_token"] {
                    if obj.contains_key(key) {
                        has_cursor = true;
                        cursor_field = Some(key.to_string());
                    }
                }
            }
        }
    }

    if has_cursor {
        return (
            Cardinality::Unbounded,
            Some(PaginationSpec {
                style: PaginationStyle::Cursor,
                cursor_field: cursor_field.or_else(|| Some("next_cursor".to_string())),
                cursor_arg: Some("--cursor".to_string()),
                offset_arg: None,
                limit_arg: Some("--limit".to_string()),
            }),
        );
    }
    if has_offset || looks_like_collection {
        return (
            Cardinality::Unbounded,
            Some(PaginationSpec {
                style: PaginationStyle::Offset,
                cursor_field: None,
                cursor_arg: None,
                offset_arg: Some("--offset".to_string()),
                limit_arg: Some("--limit".to_string()),
            }),
        );
    }
    (Cardinality::Single, None)
}

fn extract_params(
    path_template: &str,
    group: &[&WireExchange],
    pagination: &Option<PaginationSpec>,
) -> Vec<ParamSpec> {
    let mut params = Vec::new();
    let mut seen = BTreeSet::new();

    for seg in path_template.split('/') {
        if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            let flag = format!("--{}", inner.replace('_', "-"));
            if seen.insert(flag.clone()) {
                params.push(ParamSpec {
                    name: inner.to_string(),
                    cli_flag: flag,
                    location: ParamLocation::Path,
                    param_type: "string".to_string(),
                    required: true,
                    description: Some(format!("Path parameter '{inner}'")),
                });
            }
        }
    }

    for ex in group {
        if let Ok(u) = url::Url::parse(&ex.request.url) {
            for (k, v) in u.query_pairs() {
                let flag = format!("--{}", k.replace('_', "-"));
                if seen.insert(flag.clone()) {
                    let ptype = if v.parse::<i64>().is_ok() {
                        "integer"
                    } else if v == "true" || v == "false" {
                        "boolean"
                    } else {
                        "string"
                    };
                    params.push(ParamSpec {
                        name: k.into_owned(),
                        cli_flag: flag,
                        location: ParamLocation::Query,
                        param_type: ptype.to_string(),
                        required: false,
                        description: Some("Query parameter".to_string()),
                    });
                }
            }
        }
        if let WireBody::Json {
            value: serde_json::Value::Object(map),
            ..
        } = &ex.request.body
        {
            for (k, v) in map {
                let flag = format!("--{}", k.replace('_', "-"));
                if seen.insert(flag.clone()) {
                    let ptype = match v {
                        serde_json::Value::Bool(_) => "boolean",
                        serde_json::Value::Number(n) if n.is_i64() => "integer",
                        serde_json::Value::Number(_) => "number",
                        _ => "string",
                    };
                    params.push(ParamSpec {
                        name: k.clone(),
                        cli_flag: flag,
                        location: ParamLocation::Body,
                        param_type: ptype.to_string(),
                        required: true,
                        description: Some(format!("JSON request body field '{k}'")),
                    });
                }
            }
        }
    }

    // Ensure pagination query args exist cleanly
    if let Some(pag) = pagination {
        for flag_opt in [&pag.limit_arg, &pag.cursor_arg, &pag.offset_arg] {
            if let Some(flag) = flag_opt
                && seen.insert(flag.clone())
            {
                let name = flag.trim_start_matches('-').replace('-', "_");
                let ptype = if flag == "--cursor" { "string" } else { "integer" };
                params.push(ParamSpec {
                    name,
                    cli_flag: flag.clone(),
                    location: ParamLocation::Query,
                    param_type: ptype.to_string(),
                    required: false,
                    description: Some("Pagination parameter".to_string()),
                });
            }
        }
    }

    params
}

fn extract_static_headers(group: &[&WireExchange]) -> Vec<(String, String)> {
    let Some(first) = group.first() else {
        return Vec::new();
    };
    const SKIP: &[&str] = &[
        "authorization",
        "cookie",
        "host",
        "content-length",
        "x-request-id",
        "x-trace-id",
        "idempotency-key",
        "x-idempotency-key",
        "date",
    ];
    first
        .request
        .headers
        .iter()
        .filter(|h| !SKIP.contains(&h.name.to_ascii_lowercase().as_str()))
        .map(|h| (h.name.clone(), h.value.clone()))
        .collect()
}

fn infer_output_fields(group: &[&WireExchange]) -> Vec<OutputField> {
    let mut field_map: BTreeMap<String, OutputField> = BTreeMap::new();
    for ex in group {
        if let WireBody::Json { value, .. } = &ex.response.body {
            // For collection envelopes {"items": [...]}, describe one item record per clispec v0.3!
            let sample_obj = if let Some(items) = value.get("items").and_then(serde_json::Value::as_array) {
                items.first().and_then(serde_json::Value::as_object)
            } else if let Some(arr) = value.as_array() {
                arr.first().and_then(serde_json::Value::as_object)
            } else {
                value.as_object()
            };

            if let Some(obj) = sample_obj {
                for (k, v) in obj {
                    let inferred = infer_field_from_value(k, v);
                    field_map
                        .entry(k.clone())
                        .and_modify(|existing| {
                            if inferred.nullable {
                                existing.nullable = true;
                            }
                        })
                        .or_insert(inferred);
                }
            }
        }
    }
    field_map.into_values().collect()
}

fn infer_field_from_value(name: &str, v: &serde_json::Value) -> OutputField {
    match v {
        serde_json::Value::Null => OutputField {
            name: name.to_string(),
            field_type: FieldType::String,
            nullable: true,
            enum_values: Vec::new(),
            items: None,
            fields: None,
        },
        serde_json::Value::Bool(_) => OutputField {
            name: name.to_string(),
            field_type: FieldType::Boolean,
            nullable: false,
            enum_values: Vec::new(),
            items: None,
            fields: None,
        },
        serde_json::Value::Number(n) => OutputField {
            name: name.to_string(),
            field_type: if n.is_i64() || n.is_u64() {
                FieldType::Integer
            } else {
                FieldType::Number
            },
            nullable: false,
            enum_values: Vec::new(),
            items: None,
            fields: None,
        },
        serde_json::Value::String(_) => OutputField {
            name: name.to_string(),
            field_type: FieldType::String,
            nullable: false,
            enum_values: Vec::new(),
            items: None,
            fields: None,
        },
        serde_json::Value::Array(arr) => {
            let elem_type = arr
                .first()
                .map(|first| infer_field_from_value("item", first).field_type)
                .unwrap_or(FieldType::String);
            OutputField {
                name: name.to_string(),
                field_type: FieldType::Array,
                nullable: false,
                enum_values: Vec::new(),
                items: Some(Box::new(FieldItems {
                    field_type: elem_type,
                    fields: None,
                })),
                fields: None,
            }
        }
        serde_json::Value::Object(map) => OutputField {
            name: name.to_string(),
            field_type: FieldType::Object,
            nullable: false,
            enum_values: Vec::new(),
            items: None,
            fields: Some(
                map.iter()
                    .map(|(ck, cv)| infer_field_from_value(ck, cv))
                    .collect(),
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cli_anything_ir::{compile_target_to_clispec, validate_clispec};

    #[test]
    fn synthesizes_sample_har_into_100_score_clispec() {
        let har = include_str!("../../../fixtures/sample-todo.har");
        let bundle = synthesize_from_har("todo-cli", "sample-todo.har", har, PolicyMode::CleanRoom).unwrap();
        assert_eq!(bundle.target.endpoints.len(), 4);
        assert!(matches!(bundle.target.auth, AuthFlow::BearerToken { .. }));

        let spec = compile_target_to_clispec(&bundle.target);
        let report = validate_clispec(&spec);
        assert!(report.valid, "clispec findings: {:?}", report.findings);
        assert_eq!(report.score, 100, "findings: {:?}", report.findings);
    }

    #[test]
    fn clean_room_policy_blocks_deep_binary_targets() {
        let err = enforce_policy("android-apk", PolicyMode::CleanRoom).unwrap_err();
        assert_eq!(err.kind, ErrorKind::PolicyDenied);
        assert!(enforce_policy("android-apk", PolicyMode::AuthorizedDeep).is_ok());
    }

    #[test]
    fn extracts_static_js_routes() {
        let js = r#"fetch("/api/v2/projects"); axios.post('/v1/tasks/{id}');"#;
        let routes = extract_js_routes(js);
        assert_eq!(routes, vec!["/api/v2/projects", "/v1/tasks/{id}"]);
    }
}
