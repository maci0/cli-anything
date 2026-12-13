#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Layer 1: Multi-target inspection, target routing, Clean-Room vs Authorized-Deep policy
//! enforcement, HAR/OpenAPI/JS route synthesis, and auth lifecycle inference.

pub mod cdp;
pub mod desktop;
pub mod fuse;
pub mod graphql;
pub mod ipc_pipes;
pub mod js_ast;
pub mod mobile;
pub mod taint;
pub mod web_frontend;

pub use cdp::{HydrationExtraction, extract_web_hydration};
pub use desktop::{
    AsarReport, MacosAppReport, NativeBinaryReport, PersistedFormatReport,
    detect_native_binary_format, inspect_electron_asar_bytes, inspect_macos_app_zip_bytes,
    inspect_native_binary_bytes, inspect_persisted_format_bytes, introspect_live_dbus,
    synthesize_from_dbus_xml, synthesize_from_native_binary_bytes, synthesize_from_sdef_xml,
};
pub use fuse::{FusionConflict, FusionResult, fuse_specs};
pub use graphql::{parse_apq_manifest, synthesize_from_graphql_sdl};
pub use ipc_pipes::{
    DiscoveredDevice, NamedPipeSpec, list_adb_devices, list_ios_simulators, normalize_ipc_endpoint,
    parse_adb_devices_output, parse_ios_simulators_json,
};
pub use js_ast::{JsEndpointCandidate, extract_js_ast_endpoints};
pub use mobile::{
    AndroidApkReport, DeviceCapturePlan, IosBundleReport, extract_dex_strings,
    inspect_android_apk_bytes, inspect_ios_ipa_bytes, parse_bplist00_strings,
    plan_adb_debug_capture, plan_ios_simctl_capture, synthesize_from_apk_bytes,
    synthesize_from_ipa_bytes,
};
pub use taint::{TaintEdge, analyze_dataflow_taint};
pub use web_frontend::{
    CurlWebFetcher, WebFetcher, WebFrontendOptions, WebFrontendReport, WebResponse,
    extract_script_urls, inspect_web_frontend, inspect_web_frontend_with, synthesize_from_web_url,
    synthesize_from_web_url_with,
};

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
    if lower.starts_with("http://") || lower.starts_with("https://") {
        (TargetKind::Web, "live-web-url")
    } else if lower.ends_with(".har") {
        (TargetKind::Web, "har-1.2")
    } else if lower.ends_with(".apk") {
        (TargetKind::Android, "android-apk")
    } else if lower.ends_with(".ipa") || lower.ends_with(".app") {
        (TargetKind::Ios, "ios-bundle")
    } else if lower.ends_with(".asar") {
        (TargetKind::Desktop, "electron-asar")
    } else if lower.ends_with(".zip") {
        (TargetKind::Desktop, "macos-app-zip")
    } else if lower.ends_with(".sdef") {
        (TargetKind::Desktop, "sdef-xml")
    } else if lower.ends_with(".xml") {
        (TargetKind::Desktop, "dbus-xml")
    } else if lower.ends_with(".graphql") || lower.ends_with(".gql") {
        (TargetKind::Spec, "graphql-sdl")
    } else if lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".jsx")
    {
        (TargetKind::Web, "js-bundle")
    } else if lower.ends_with(".html") || lower.ends_with(".htm") {
        (TargetKind::Web, "web-html")
    } else if lower.ends_with(".json") || lower.ends_with(".yaml") || lower.ends_with(".yml") {
        (TargetKind::Spec, "openapi-or-json")
    } else {
        (TargetKind::Desktop, "local-path")
    }
}

/// Enforces Clean-Room vs Authorized-Deep policy boundaries before inspecting sensitive targets.
pub fn enforce_policy(format: &str, policy: PolicyMode) -> Result<(), ToolError> {
    let requires_deep = matches!(
        format,
        "android-apk"
            | "ios-bundle"
            | "electron-asar"
            | "macos-app-zip"
            | "native-binary"
            | "js-bundle"
    );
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

/// Inspects a file on disk or live `http(s)://` web URL and returns a structured inventory summary.
pub fn inspect_path(path: &Path, policy: PolicyMode) -> Result<InspectionSummary, ToolError> {
    let path_str = path.to_string_lossy().into_owned();
    let (kind, format) = classify_input(&path_str);
    enforce_policy(format, policy)?;

    // Live URLs and binary formats do not read UTF-8 text from local disk.
    match format {
        "live-web-url" => {
            let report = inspect_web_frontend(&path_str, &WebFrontendOptions::default())?;
            let evidence_count = report.endpoints.len()
                + report.bundles_fetched.len()
                + report.hydration.json_ld_types.len();
            return Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: report.api_origins,
                discovered_endpoints: report.endpoints.len(),
                auth_detected: report.auth_detected,
                evidence_count,
                residual_unknowns: vec![ResidualUnknown {
                    id: "unk_web_frontend_wire_capture".to_string(),
                    kind: "runtime_wire_capture".to_string(),
                    question: "Live web frontend inspection discovered candidate endpoints from HTML/JS bundles without recorded wire cassettes.".to_string(),
                    suggested_action: "Run `cli-anything synthesize <url> --name <cli> --out <ws> --probe-get` for safe read-only GET schema probing or supply an authorized HAR 1.2 capture.".to_string(),
                    resolved: false,
                }],
            });
        }
        "android-apk" => {
            let bytes = std::fs::read(path).map_err(|e| {
                ToolError::new(
                    ErrorKind::NotFound,
                    format!("cannot read target '{}': {e}", path.display()),
                )
            })?;
            let report = inspect_android_apk_bytes(&path_str, &bytes, policy)?;
            let origins = extract_origins_from_urls(&report.endpoints);
            let mut unknowns = vec![ResidualUnknown {
                id: "unk_apk_wire_capture".to_string(),
                kind: "runtime_wire_capture".to_string(),
                question: "Static APK inspection discovered candidate endpoints without live wire responses.".to_string(),
                suggested_action: "Record an authorized HAR or proxy capture to verify auth and schemas (never bypass SSL pinning).".to_string(),
                resolved: false,
            }];
            if report.has_network_security_config {
                unknowns.push(ResidualUnknown {
                    id: "unk_apk_pinning".to_string(),
                    kind: "network_security_config".to_string(),
                    question: "APK includes a network_security_config.xml; TLS pinning policies may apply.".to_string(),
                    suggested_action: "Use an authorized debug build or official API credentials; do not bypass SSL pinning.".to_string(),
                    resolved: false,
                });
            }
            return Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: origins,
                discovered_endpoints: report.endpoints.len(),
                auth_detected: AuthFlow::None,
                evidence_count: report.entries.len(),
                residual_unknowns: unknowns,
            });
        }
        "ios-bundle" => {
            let bytes = std::fs::read(path).map_err(|e| {
                ToolError::new(
                    ErrorKind::NotFound,
                    format!("cannot read target '{}': {e}", path.display()),
                )
            })?;
            let report = inspect_ios_ipa_bytes(&path_str, &bytes, policy)?;
            let origins = extract_origins_from_urls(&report.endpoints);
            return Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: origins,
                discovered_endpoints: report.endpoints.len(),
                auth_detected: AuthFlow::None,
                evidence_count: report.entries.len(),
                residual_unknowns: vec![ResidualUnknown {
                    id: "unk_ipa_wire_capture".to_string(),
                    kind: "runtime_wire_capture".to_string(),
                    question: "Static IPA inspection discovered metadata and candidate endpoints without live wire responses.".to_string(),
                    suggested_action: "Record an authorized HAR capture or supply an OpenAPI spec to verify schemas.".to_string(),
                    resolved: false,
                }],
            });
        }
        "electron-asar" => {
            let bytes = std::fs::read(path).map_err(|e| {
                ToolError::new(
                    ErrorKind::NotFound,
                    format!("cannot read target '{}': {e}", path.display()),
                )
            })?;
            let report = inspect_electron_asar_bytes(&path_str, &bytes, policy)?;
            let origins = extract_origins_from_urls(&report.api_routes);
            return Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: origins,
                discovered_endpoints: report.ipc_channels.len() + report.api_routes.len(),
                auth_detected: AuthFlow::None,
                evidence_count: report.files.len(),
                residual_unknowns: vec![ResidualUnknown {
                    id: "unk_asar_runtime".to_string(),
                    kind: "desktop_ipc_schema".to_string(),
                    question: "Static ASAR inspection discovered IPC channels and routes without runtime payload schemas.".to_string(),
                    suggested_action: "Verify IPC payload contracts against an authorized Electron session.".to_string(),
                    resolved: false,
                }],
            });
        }
        "macos-app-zip" => {
            let bytes = std::fs::read(path).map_err(|e| {
                ToolError::new(
                    ErrorKind::NotFound,
                    format!("cannot read target '{}': {e}", path.display()),
                )
            })?;
            let report = inspect_macos_app_zip_bytes(&path_str, &bytes, policy)?;
            let origins = extract_origins_from_urls(&report.api_routes);
            return Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: origins,
                discovered_endpoints: report.sdef_commands.len()
                    + report.ipc_channels.len()
                    + report.api_routes.len(),
                auth_detected: AuthFlow::None,
                evidence_count: report.entries_count,
                residual_unknowns: vec![ResidualUnknown {
                    id: "unk_macos_app_runtime".to_string(),
                    kind: "desktop_runtime_schema".to_string(),
                    question: "Static macOS .app.zip inspection discovered bundle metadata and routes without live runtime schemas.".to_string(),
                    suggested_action: "Verify commands and payload contracts against an authorized macOS installation or HAR capture.".to_string(),
                    resolved: false,
                }],
            });
        }
        "local-path" => {
            let bytes = std::fs::read(path).map_err(|e| {
                ToolError::new(
                    ErrorKind::NotFound,
                    format!("cannot read target '{}': {e}", path.display()),
                )
            })?;
            if detect_native_binary_format(&bytes).is_some() {
                enforce_policy("native-binary", policy)?;
                let report = inspect_native_binary_bytes(&path_str, &bytes, policy)?;
                return Ok(InspectionSummary {
                    input: path_str,
                    detected_kind: kind,
                    format: format!("native-{}", report.format),
                    policy_used: policy,
                    discovered_origins: report.origins,
                    discovered_endpoints: report.endpoints.len(),
                    auth_detected: AuthFlow::None,
                    evidence_count: report.endpoints.len(),
                    residual_unknowns: vec![ResidualUnknown {
                        id: "unk_native_binary_wire_capture".to_string(),
                        kind: "runtime_wire_capture".to_string(),
                        question: "Static native binary inspection discovered candidate endpoints without live wire responses.".to_string(),
                        suggested_action: "Record an authorized HAR or proxy capture to verify auth and schemas.".to_string(),
                        resolved: false,
                    }],
                });
            }
            return Err(ToolError::new(
                ErrorKind::Usage,
                format!("unsupported inspection format '{format}'; provide a HAR 1.2, OpenAPI JSON, GraphQL SDL, D-Bus XML, .sdef, JS, APK, IPA, ASAR, macOS .app.zip, or native ELF/PE/Mach-O binary"),
            ));
        }
        _ => {}
    }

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
            let is_swagger2 = serde_json::from_str::<serde_json::Value>(&raw)
                .ok()
                .and_then(|v| {
                    v.get("swagger")
                        .and_then(serde_json::Value::as_str)
                        .map(|s| s.starts_with("2."))
                })
                .unwrap_or(false);
            let bundle = synthesize_from_openapi("preview", &path_str, &raw, policy)?;
            Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: if is_swagger2 {
                    "swagger-2".to_string()
                } else {
                    "openapi-3".to_string()
                },
                policy_used: policy,
                discovered_origins: vec![bundle.target.base_url],
                discovered_endpoints: bundle.target.endpoints.len(),
                auth_detected: bundle.target.auth,
                evidence_count: bundle.ledger.len(),
                residual_unknowns: bundle.target.unknowns,
            })
        }
        "web-html" => {
            let extraction = extract_web_hydration(&raw);
            let evidence_count = extraction.api_routes.len()
                + extraction.json_ld_types.len()
                + usize::from(extraction.next_build_id.is_some());
            Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: Vec::new(),
                discovered_endpoints: extraction.api_routes.len(),
                auth_detected: AuthFlow::None,
                evidence_count,
                residual_unknowns: vec![ResidualUnknown {
                    id: "unk_html_wire_capture".to_string(),
                    kind: "runtime_wire_capture".to_string(),
                    question: "Static HTML hydration inspection discovered routes/metadata without live wire responses.".to_string(),
                    suggested_action: "Record a HAR 1.2 capture or supply an OpenAPI/Swagger spec to verify schemas and auth.".to_string(),
                    resolved: false,
                }],
            })
        }
        "graphql-sdl" => {
            let bundle = synthesize_from_graphql_sdl(
                "preview",
                &path_str,
                &raw,
                "https://api.example.com/graphql",
                policy,
            )?;
            Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: vec![bundle.target.base_url],
                discovered_endpoints: bundle.target.endpoints.len(),
                auth_detected: bundle.target.auth,
                evidence_count: bundle.ledger.len(),
                residual_unknowns: bundle.target.unknowns,
            })
        }
        "dbus-xml" => {
            let bundle = synthesize_from_dbus_xml("preview", &path_str, &raw, policy)?;
            Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: vec![bundle.target.base_url],
                discovered_endpoints: bundle.target.endpoints.len(),
                auth_detected: bundle.target.auth,
                evidence_count: bundle.ledger.len(),
                residual_unknowns: bundle.target.unknowns,
            })
        }
        "sdef-xml" => {
            let bundle = synthesize_from_sdef_xml("preview", &path_str, &raw, policy)?;
            Ok(InspectionSummary {
                input: path_str,
                detected_kind: kind,
                format: format.to_string(),
                policy_used: policy,
                discovered_origins: vec![bundle.target.base_url],
                discovered_endpoints: bundle.target.endpoints.len(),
                auth_detected: bundle.target.auth,
                evidence_count: bundle.ledger.len(),
                residual_unknowns: bundle.target.unknowns,
            })
        }
        "js-bundle" => {
            let mut routes: BTreeSet<String> = extract_js_routes(&raw).into_iter().collect();
            if let Ok(ast_endpoints) = extract_js_ast_endpoints(&raw, &path_str) {
                for ep in ast_endpoints {
                    routes.insert(ep.path);
                }
            }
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
            format!("unsupported inspection format '{format}'; provide a HAR 1.2, OpenAPI JSON, GraphQL SDL, D-Bus XML, .sdef, JS, APK, IPA, or ASAR file"),
        )),
    }
}

fn extract_origins_from_urls(urls: &[String]) -> Vec<String> {
    let mut origins = BTreeSet::new();
    for raw in urls {
        if let Ok(u) = url::Url::parse(raw) {
            origins.insert(u.origin().ascii_serialization());
        }
    }
    origins.into_iter().collect()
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

    deduplicate_command_paths(&mut endpoints);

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

/// Synthesizes a [`TargetSpec`] from an OpenAPI 3.x or Swagger 2.0 JSON specification (`CleanRoom`).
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

    let base_url = resolve_openapi_base_url(&val);

    let title = val
        .get("info")
        .and_then(|i| i.get("title"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or(cli_name);

    let auth = infer_openapi_auth_flow(&val, cli_name, &base_url);

    let mut ledger = EvidenceLedger::new();
    let mut endpoints = Vec::new();

    for (path_tpl, item) in paths {
        let Some(methods) = item.as_object() else {
            continue;
        };
        let path_params = item.get("parameters").and_then(serde_json::Value::as_array);
        for (method_raw, op) in methods {
            let method = method_raw.to_ascii_uppercase();
            if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
                continue;
            }
            let command_path = derive_command_path(&method, path_tpl);
            let summary = op
                .get("summary")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    op.get("description")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("{method} {path_tpl}"));
            let effects = match method.as_str() {
                "GET" => Effects::ReadOnly,
                "PUT" | "DELETE" => Effects::Idempotent,
                _ => Effects::NonIdempotent,
            };
            let (params, media_type) = extract_openapi_params(&val, path_tpl, path_params, op);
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
                params,
                output_fields: Vec::new(),
                media_type,
                evidence_ids: vec![ev_id],
            });
        }
    }

    deduplicate_command_paths(&mut endpoints);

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
            auth,
            endpoints,
            unknowns: Vec::new(),
        },
        scrubbed_exchanges: Vec::new(),
        ledger,
    })
}

/// Pure-Rust static JS/TS route scanner extracting candidate `fetch`/`axios`/`ky`/API paths,
/// JS template literals with `${expr}` interpolation, and tRPC router procedure calls via `oxc_parser` AST
/// plus regex fallback for partial snippets.
pub fn extract_js_routes(source: &str) -> Vec<String> {
    let mut routes = BTreeSet::new();

    // 0. Real oxc_parser AST extraction across JS/TS/JSX/TSX call sites.
    if let Ok(ast_endpoints) = extract_js_ast_endpoints(source, "bundle.tsx") {
        for ep in ast_endpoints {
            routes.insert(ep.path);
        }
    }

    // 1. Standard single- and double-quoted API paths.
    if let Ok(re) = Regex::new(r#"["'](/(?:api|v[0-9]+)/[A-Za-z0-9_./{}:-]+)["']"#) {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                routes.insert(m.as_str().to_string());
            }
        }
    }

    // 2. JS template literals (e.g. `/api/v1/users/${userId}/posts` -> `/api/v1/users/{userId}/posts`).
    if let Ok(re) = Regex::new(r#"`(/(?:api|v[0-9]+)/[^`\r\n]+)`"#) {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1)
                && let Some(normalized) = normalize_js_template_route(m.as_str())
            {
                routes.insert(normalized);
            }
        }
    }

    // 3. tRPC-style router procedures (e.g. `trpc.todos.list.query` -> `/trpc/todos.list`).
    if let Ok(re) = Regex::new(
        r"\btrpc\.([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*)\.(?:query|mutate|useQuery|useMutation|subscribe)\b",
    ) {
        for cap in re.captures_iter(source) {
            if let Some(m) = cap.get(1) {
                routes.insert(format!("/trpc/{}", m.as_str()));
            }
        }
    }

    routes.into_iter().collect()
}

fn normalize_js_template_route(raw: &str) -> Option<String> {
    // Strip any query string or fragment after `?` or `#` outside `${...}` expressions.
    let path_part = raw.split(['?', '#']).next()?;
    let mut out = String::with_capacity(path_part.len());
    let mut rest = path_part;

    while let Some(idx) = rest.find("${") {
        out.push_str(&rest[..idx]);
        let after_open = &rest[idx + 2..];
        let close = after_open.find('}')?;
        let expr = after_open[..close].trim();
        let param = extract_template_param_name(expr)?;
        out.push('{');
        out.push_str(&param);
        out.push('}');
        rest = &after_open[close + 1..];
    }
    out.push_str(rest);

    if out.len() > 1
        && out.starts_with('/')
        && out.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '{' | '}' | ':' | '-')
        })
    {
        Some(out)
    } else {
        None
    }
}

fn extract_template_param_name(expr: &str) -> Option<String> {
    let inner = expr
        .strip_prefix("encodeURIComponent(")
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(expr)
        .trim();
    let candidate = inner.rsplit('.').next().unwrap_or(inner).trim();
    let cleaned: String = candidate
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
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

const RPC_TRAILING_VERBS: &[&str] = &[
    "get", "list", "create", "update", "delete", "refresh", "search", "cancel", "submit", "query",
    "generate",
];

fn strip_format_extension(seg: &str) -> &str {
    let lower = seg.to_ascii_lowercase();
    if lower.ends_with(".json") && seg.len() > 5 {
        &seg[..seg.len() - 5]
    } else if lower.ends_with(".xml") && seg.len() > 4 {
        &seg[..seg.len() - 4]
    } else {
        seg
    }
}

fn sanitize_command_segment(seg: &str) -> String {
    let stripped = strip_format_extension(seg);
    let chars: Vec<char> = stripped.chars().collect();
    let mut out = String::with_capacity(stripped.len() + 4);
    let mut prev_sep = true;
    for (i, &ch) in chars.iter().enumerate() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && !prev_sep {
                let prev = chars[i - 1];
                let next_is_lower = chars.get(i + 1).is_some_and(|c| c.is_ascii_lowercase());
                if prev.is_ascii_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_ascii_uppercase() && next_is_lower)
                {
                    out.push('-');
                }
            }
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep {
            out.push('-');
            prev_sep = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "root".to_string()
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn derive_command_path(method: &str, path_template: &str) -> String {
    let segs: Vec<&str> = path_template
        .split('/')
        .filter(|s| !s.is_empty() && !s.starts_with('{'))
        .filter(|s| !(s.starts_with('v') && s[1..].chars().all(|c| c.is_ascii_digit())))
        .filter(|s| *s != "api")
        .collect();

    let has_trailing_param = path_template.trim_end_matches('/').ends_with('}');

    if !has_trailing_param
        && segs.len() >= 2
        && let Some(&last_seg) = segs.last()
    {
        let last_lower = strip_format_extension(last_seg).to_ascii_lowercase();
        if RPC_TRAILING_VERBS.contains(&last_lower.as_str()) {
            let resource = segs[..segs.len() - 1]
                .iter()
                .map(|s| sanitize_command_segment(s))
                .collect::<Vec<_>>()
                .join("-");
            let resource = sanitize_command_segment(&resource);
            return format!("{resource} {last_lower}");
        }
    }

    let resource = segs
        .last()
        .map(|s| sanitize_command_segment(s))
        .unwrap_or_else(|| "root".to_string());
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

/// Deterministically disambiguates any colliding `command_path` values in `endpoints`
/// so `SPEC009` duplicate command name errors are structurally impossible.
pub(crate) fn deduplicate_command_paths(endpoints: &mut [EndpointSpec]) {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for ep in endpoints.iter_mut() {
        if seen.insert(ep.command_path.clone()) {
            continue;
        }
        let (resource, verb) = match ep.command_path.rsplit_once(' ') {
            Some((r, v)) => (r.to_string(), v.to_string()),
            None => (ep.command_path.clone(), "call".to_string()),
        };
        let mut suffix = 2usize;
        loop {
            let candidate = format!("{resource}-{suffix} {verb}");
            if seen.insert(candidate.clone()) {
                ep.command_path = candidate;
                break;
            }
            suffix += 1;
        }
    }
}

fn resolve_openapi_base_url(val: &serde_json::Value) -> String {
    // 1. OpenAPI 3.x `servers` array (preferring first absolute http/https URL; expanding server variables).
    if let Some(servers) = val.get("servers").and_then(serde_json::Value::as_array) {
        let mut first_relative: Option<String> = None;
        for srv in servers {
            let Some(raw_url) = srv.get("url").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let mut expanded = raw_url.trim().to_string();
            if expanded.is_empty() {
                continue;
            }
            if let Some(vars) = srv.get("variables").and_then(serde_json::Value::as_object) {
                for (var_name, var_def) in vars {
                    if let Some(default_val) =
                        var_def.get("default").and_then(serde_json::Value::as_str)
                    {
                        expanded = expanded.replace(&format!("{{{var_name}}}"), default_val);
                    }
                }
            }
            if expanded.starts_with("http://") || expanded.starts_with("https://") {
                let trimmed = expanded.trim_end_matches('/');
                return if trimmed.is_empty() {
                    "https://api.example.com".to_string()
                } else {
                    trimmed.to_string()
                };
            }
            if first_relative.is_none() {
                first_relative = Some(expanded);
            }
        }
        if let Some(rel) = first_relative {
            let rel_path = rel.trim_end_matches('/');
            if rel_path.is_empty() {
                return "https://api.example.com".to_string();
            }
            if rel_path.starts_with('/') {
                return format!("https://api.example.com{rel_path}");
            }
            return format!("https://api.example.com/{rel_path}");
        }
    }

    // 2. Swagger 2.0 `host` + `basePath` + `schemes`.
    if let Some(host) = val
        .get("host")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|h| !h.is_empty())
    {
        let scheme = val
            .get("schemes")
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                let strs: Vec<&str> = arr
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .collect();
                if strs.iter().any(|s| s.eq_ignore_ascii_case("https")) {
                    "https"
                } else {
                    strs.first().copied().unwrap_or("https")
                }
            })
            .unwrap_or("https");
        let base_path = val
            .get("basePath")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let clean_path = base_path.trim_end_matches('/');
        if clean_path.is_empty() {
            return format!("{scheme}://{host}");
        }
        if clean_path.starts_with('/') {
            return format!("{scheme}://{host}{clean_path}");
        }
        return format!("{scheme}://{host}/{clean_path}");
    }

    "https://api.example.com".to_string()
}

fn resolve_openapi_ref<'a>(
    root: &'a serde_json::Value,
    node: &'a serde_json::Value,
) -> &'a serde_json::Value {
    let mut current = node;
    for _ in 0..8 {
        let Some(ref_str) = current.get("$ref").and_then(serde_json::Value::as_str) else {
            break;
        };
        let Some(pointer) = ref_str.strip_prefix('#') else {
            break;
        };
        let Some(target) = root.pointer(pointer) else {
            break;
        };
        current = target;
    }
    current
}

pub(crate) fn to_kebab_flag(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 2);
    out.push_str("--");
    let mut prev_sep = true;
    let mut prev_lower_or_digit = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && prev_lower_or_digit && !prev_sep {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
            prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else if !prev_sep {
            out.push('-');
            prev_sep = true;
            prev_lower_or_digit = false;
        }
    }
    while out.ends_with('-') && out.len() > 2 {
        out.pop();
    }
    if out == "--" {
        "--param".to_string()
    } else {
        out
    }
}

fn openapi_schema_type(root: &serde_json::Value, schema: Option<&serde_json::Value>) -> String {
    let Some(s) = schema.map(|v| resolve_openapi_ref(root, v)) else {
        return "string".to_string();
    };
    match s.get("type").and_then(serde_json::Value::as_str) {
        Some("integer") => "integer".to_string(),
        Some("number") => "number".to_string(),
        Some("boolean") => "boolean".to_string(),
        Some("array") => "array".to_string(),
        Some("object") => "object".to_string(),
        _ => "string".to_string(),
    }
}

fn extract_schema_body_params(
    root: &serde_json::Value,
    raw_schema: &serde_json::Value,
    seen_flags: &mut BTreeSet<String>,
    params: &mut Vec<ParamSpec>,
) -> usize {
    let schema = resolve_openapi_ref(root, raw_schema);
    let mut added = 0usize;

    // Support `allOf` composition in OpenAPI 3 / Swagger 2.0 body schemas.
    if let Some(all_of) = schema.get("allOf").and_then(serde_json::Value::as_array) {
        for sub in all_of {
            added += extract_schema_body_params(root, sub, seen_flags, params);
        }
    }

    let required_props: BTreeSet<&str> = schema
        .get("required")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .collect()
        })
        .unwrap_or_default();

    if let Some(props) = schema
        .get("properties")
        .and_then(serde_json::Value::as_object)
    {
        for (prop_name, raw_prop_schema) in props {
            let flag = to_kebab_flag(prop_name);
            if !seen_flags.insert(flag.clone()) {
                continue;
            }
            let prop_schema = resolve_openapi_ref(root, raw_prop_schema);
            let param_type = openapi_schema_type(root, Some(prop_schema));
            let description = prop_schema
                .get("description")
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string)
                .or_else(|| Some(format!("JSON request body field '{prop_name}'")));
            params.push(ParamSpec {
                name: prop_name.clone(),
                cli_flag: flag,
                location: ParamLocation::Body,
                param_type,
                required: required_props.contains(prop_name.as_str()),
                description,
            });
            added += 1;
        }
    }

    added
}

fn extract_openapi_params(
    root: &serde_json::Value,
    path_template: &str,
    path_params: Option<&Vec<serde_json::Value>>,
    op: &serde_json::Value,
) -> (Vec<ParamSpec>, Option<String>) {
    let mut params = Vec::new();
    let mut seen_flags: BTreeSet<String> = BTreeSet::new();
    let mut media_type: Option<String> = None;

    let op_params = op.get("parameters").and_then(serde_json::Value::as_array);
    let all_raw_params: Vec<&serde_json::Value> = path_params
        .into_iter()
        .flatten()
        .chain(op_params.into_iter().flatten())
        .map(|p| resolve_openapi_ref(root, p))
        .collect();

    // Pass 1: Process `in: "path"` parameters first so they are never shadowed by query/body params.
    for param in &all_raw_params {
        if param.get("in").and_then(serde_json::Value::as_str) != Some("path") {
            continue;
        }
        let Some(name) = param.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let flag = to_kebab_flag(name);
        if !seen_flags.insert(flag.clone()) {
            continue;
        }
        // OpenAPI 3 uses `param.schema.type`; Swagger 2.0 puts `type` directly on `param`.
        let param_type = openapi_schema_type(root, param.get("schema").or(Some(*param)));
        let description = param
            .get("description")
            .and_then(serde_json::Value::as_str)
            .map(ToString::to_string);
        params.push(ParamSpec {
            name: name.to_string(),
            cli_flag: flag,
            location: ParamLocation::Path,
            param_type,
            required: true,
            description,
        });
    }

    // Ensure every `{param}` in the path template has a corresponding Path ParamSpec.
    for seg in path_template.split('/') {
        if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            let flag = to_kebab_flag(inner);
            if seen_flags.insert(flag.clone()) {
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

    // Pass 2: Process query, header, cookie, Swagger 2.0 `formData`, and Swagger 2.0 `body` params.
    for param in &all_raw_params {
        let Some(in_loc) = param.get("in").and_then(serde_json::Value::as_str) else {
            continue;
        };
        match in_loc {
            "path" => continue,
            "query" | "header" | "cookie" => {
                let Some(name) = param.get("name").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let location = match in_loc {
                    "query" => ParamLocation::Query,
                    "header" => ParamLocation::Header,
                    _ => ParamLocation::Cookie,
                };
                let flag = to_kebab_flag(name);
                if !seen_flags.insert(flag.clone()) {
                    continue;
                }
                let required = param
                    .get("required")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let param_type = openapi_schema_type(root, param.get("schema").or(Some(*param)));
                let description = param
                    .get("description")
                    .and_then(serde_json::Value::as_str)
                    .map(ToString::to_string);
                params.push(ParamSpec {
                    name: name.to_string(),
                    cli_flag: flag,
                    location,
                    param_type,
                    required,
                    description,
                });
            }
            "formData" => {
                let Some(name) = param.get("name").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let raw_type = param.get("type").and_then(serde_json::Value::as_str);
                if raw_type == Some("file") {
                    media_type = Some("multipart/form-data".to_string());
                } else if media_type.is_none() {
                    media_type = Some("application/x-www-form-urlencoded".to_string());
                }
                let flag = to_kebab_flag(name);
                if !seen_flags.insert(flag.clone()) {
                    continue;
                }
                let required = param
                    .get("required")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let param_type = openapi_schema_type(root, param.get("schema").or(Some(*param)));
                let description = param
                    .get("description")
                    .and_then(serde_json::Value::as_str)
                    .map(ToString::to_string);
                params.push(ParamSpec {
                    name: name.to_string(),
                    cli_flag: flag,
                    location: ParamLocation::Body,
                    param_type,
                    required,
                    description,
                });
            }
            "body" => {
                if media_type.is_none() {
                    media_type = Some("application/json".to_string());
                }
                let extracted = if let Some(raw_schema) = param.get("schema") {
                    extract_schema_body_params(root, raw_schema, &mut seen_flags, &mut params)
                } else {
                    0
                };
                if extracted == 0
                    && let Some(name) = param.get("name").and_then(serde_json::Value::as_str)
                {
                    let flag = to_kebab_flag(name);
                    if seen_flags.insert(flag.clone()) {
                        let required = param
                            .get("required")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false);
                        let param_type = openapi_schema_type(root, param.get("schema"));
                        let description = param
                            .get("description")
                            .and_then(serde_json::Value::as_str)
                            .map(ToString::to_string)
                            .or_else(|| Some(format!("Request body parameter '{name}'")));
                        params.push(ParamSpec {
                            name: name.to_string(),
                            cli_flag: flag,
                            location: ParamLocation::Body,
                            param_type,
                            required,
                            description,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    // Pass 3: OpenAPI 3.x `requestBody`.
    if let Some(raw_body) = op.get("requestBody") {
        let body = resolve_openapi_ref(root, raw_body);
        if let Some(content) = body.get("content").and_then(serde_json::Value::as_object) {
            let chosen = content
                .get("application/json")
                .map(|m| ("application/json", m))
                .or_else(|| {
                    content
                        .get("application/x-www-form-urlencoded")
                        .map(|m| ("application/x-www-form-urlencoded", m))
                })
                .or_else(|| {
                    content
                        .get("multipart/form-data")
                        .map(|m| ("multipart/form-data", m))
                });
            if let Some((mt, media_obj)) = chosen {
                media_type = Some(mt.to_string());
                if let Some(raw_schema) = media_obj.get("schema") {
                    extract_schema_body_params(root, raw_schema, &mut seen_flags, &mut params);
                }
            }
        }
    }

    (params, media_type)
}

fn resolve_oauth_url(base_url: &str, raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return trimmed.to_string();
    }
    url::Url::parse(base_url)
        .and_then(|base| base.join(trimmed))
        .map(|u| u.to_string())
        .unwrap_or_else(|_| trimmed.to_string())
}

fn openapi_scheme_priority(root: &serde_json::Value, raw_scheme: &serde_json::Value) -> u8 {
    let scheme = resolve_openapi_ref(root, raw_scheme);
    match scheme.get("type").and_then(serde_json::Value::as_str) {
        Some("http") => {
            let hs = scheme
                .get("scheme")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            match hs.as_str() {
                "bearer" => 0,
                "basic" => 2,
                _ => 4,
            }
        }
        Some("oauth2") => 1,
        Some("basic") => 2,
        Some("apiKey") => 3,
        _ => 4,
    }
}

fn infer_openapi_auth_flow(root: &serde_json::Value, cli_name: &str, base_url: &str) -> AuthFlow {
    let Some(schemes) = root
        .get("components")
        .and_then(|c| c.get("securitySchemes"))
        .and_then(serde_json::Value::as_object)
        .or_else(|| {
            root.get("securityDefinitions")
                .and_then(serde_json::Value::as_object)
        })
    else {
        return AuthFlow::None;
    };

    let env_prefix = cli_name.to_ascii_uppercase().replace('-', "_");
    // Prefer schemes referenced first in top-level `security` array; then fall back to
    // remaining defined schemes ordered by scheme priority (`bearer` > `oauth2` > `basic` > `apiKey`)
    // rather than arbitrary lexicographical key order.
    let mut ordered_keys: Vec<&str> = Vec::new();
    if let Some(sec_arr) = root.get("security").and_then(serde_json::Value::as_array) {
        for req in sec_arr {
            if let Some(obj) = req.as_object() {
                let mut req_keys: Vec<&str> = obj.keys().map(String::as_str).collect();
                req_keys.sort_by(|a, b| {
                    let pa = schemes
                        .get(*a)
                        .map(|s| openapi_scheme_priority(root, s))
                        .unwrap_or(5);
                    let pb = schemes
                        .get(*b)
                        .map(|s| openapi_scheme_priority(root, s))
                        .unwrap_or(5);
                    pa.cmp(&pb).then_with(|| a.cmp(b))
                });
                for key in req_keys {
                    if !ordered_keys.contains(&key) {
                        ordered_keys.push(key);
                    }
                }
            }
        }
    }
    let mut fallback_keys: Vec<&str> = schemes
        .keys()
        .map(String::as_str)
        .filter(|k| !ordered_keys.contains(k))
        .collect();
    fallback_keys.sort_by(|a, b| {
        let pa = schemes
            .get(*a)
            .map(|s| openapi_scheme_priority(root, s))
            .unwrap_or(5);
        let pb = schemes
            .get(*b)
            .map(|s| openapi_scheme_priority(root, s))
            .unwrap_or(5);
        pa.cmp(&pb).then_with(|| a.cmp(b))
    });
    ordered_keys.extend(fallback_keys);

    for key in ordered_keys {
        let Some(raw_scheme) = schemes.get(key) else {
            continue;
        };
        let scheme = resolve_openapi_ref(root, raw_scheme);
        let Some(kind) = scheme.get("type").and_then(serde_json::Value::as_str) else {
            continue;
        };
        match kind {
            "http" => {
                let http_scheme = scheme
                    .get("scheme")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if http_scheme == "bearer" {
                    return AuthFlow::BearerToken {
                        env_var: format!("{env_prefix}_TOKEN"),
                        refresh_url: None,
                    };
                }
                if http_scheme == "basic" {
                    return AuthFlow::BasicAuth {
                        env_var: format!("{env_prefix}_BASIC_AUTH"),
                    };
                }
            }
            "basic" => {
                return AuthFlow::BasicAuth {
                    env_var: format!("{env_prefix}_BASIC_AUTH"),
                };
            }
            "apiKey" => {
                let placement = match scheme.get("in").and_then(serde_json::Value::as_str) {
                    Some("header") => ParamLocation::Header,
                    Some("query") => ParamLocation::Query,
                    Some("cookie") => ParamLocation::Cookie,
                    _ => ParamLocation::Header,
                };
                let name = scheme
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("X-API-Key")
                    .to_string();
                return AuthFlow::ApiKey {
                    placement,
                    name,
                    env_var: format!("{env_prefix}_API_KEY"),
                };
            }
            "oauth2" => {
                // OpenAPI 3.x `flows` object
                if let Some(flows) = scheme.get("flows").and_then(serde_json::Value::as_object) {
                    if let Some(auth_code) = flows
                        .get("authorizationCode")
                        .and_then(serde_json::Value::as_object)
                    {
                        let authorize_url = resolve_oauth_url(
                            base_url,
                            auth_code
                                .get("authorizationUrl")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or(""),
                        );
                        let token_url = resolve_oauth_url(
                            base_url,
                            auth_code
                                .get("tokenUrl")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or(""),
                        );
                        let scopes = auth_code
                            .get("scopes")
                            .and_then(serde_json::Value::as_object)
                            .map(|m| m.keys().cloned().collect())
                            .unwrap_or_default();
                        return AuthFlow::OAuth2Pkce {
                            authorize_url,
                            token_url,
                            scopes,
                        };
                    }
                    let refresh_url = flows
                        .values()
                        .find_map(|f| f.get("tokenUrl").and_then(serde_json::Value::as_str))
                        .map(|u| resolve_oauth_url(base_url, u))
                        .filter(|u| !u.is_empty());
                    return AuthFlow::BearerToken {
                        env_var: format!("{env_prefix}_TOKEN"),
                        refresh_url,
                    };
                }
                // Swagger 2.0 flat `flow` / `authorizationUrl` / `tokenUrl` / `scopes`
                let flow = scheme
                    .get("flow")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let authorize_url = resolve_oauth_url(
                    base_url,
                    scheme
                        .get("authorizationUrl")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(""),
                );
                let token_url = resolve_oauth_url(
                    base_url,
                    scheme
                        .get("tokenUrl")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(""),
                );
                if flow == "accessCode" && (!authorize_url.is_empty() || !token_url.is_empty()) {
                    let scopes = scheme
                        .get("scopes")
                        .and_then(serde_json::Value::as_object)
                        .map(|m| m.keys().cloned().collect())
                        .unwrap_or_default();
                    return AuthFlow::OAuth2Pkce {
                        authorize_url,
                        token_url,
                        scopes,
                    };
                }
                let refresh_url = if token_url.is_empty() {
                    None
                } else {
                    Some(token_url)
                };
                return AuthFlow::BearerToken {
                    env_var: format!("{env_prefix}_TOKEN"),
                    refresh_url,
                };
            }
            _ => {}
        }
    }

    AuthFlow::None
}

pub(crate) fn describe_verb(cmd: &str) -> &'static str {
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

pub(crate) fn infer_cardinality_and_pagination(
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
                    || obj.get("hits").is_some_and(serde_json::Value::is_array)
                    || obj.get("results").is_some_and(serde_json::Value::is_array)
                    || obj.get("records").is_some_and(serde_json::Value::is_array)
                    || obj.get("entries").is_some_and(serde_json::Value::is_array)
                    || obj.get("docs").is_some_and(serde_json::Value::is_array)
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

pub(crate) fn infer_output_fields(group: &[&WireExchange]) -> Vec<OutputField> {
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

    #[test]
    fn synthesizes_graphql_sdl_queries_mutations_subscriptions_and_relay_pagination() {
        let sdl = r#"
            # Schema comment
            type PageInfo {
                hasNextPage: Boolean!
                endCursor: String
            }
            type Todo {
                id: ID!
                title: String!
                done: Boolean!
            }
            type TodoEdge {
                cursor: String!
                node: Todo!
            }
            type TodoConnection {
                edges: [TodoEdge!]!
                pageInfo: PageInfo!
            }
            type Query {
                "Fetch a single todo"
                todo(id: ID!): Todo
                todos(first: Int = 20, after: String): TodoConnection!
            }
            type Mutation {
                createTodo(title: String!, priority: Int): Todo!
                deleteTodo(id: ID!): Boolean!
            }
            type Subscription {
                todoUpdated(projectId: ID!): Todo!
            }
        "#;

        let bundle = synthesize_from_graphql_sdl(
            "gql-todo",
            "schema.graphql",
            sdl,
            "https://api.example.com/graphql",
            PolicyMode::CleanRoom,
        )
        .unwrap();

        assert_eq!(bundle.target.kind, TargetKind::Spec);
        assert_eq!(bundle.target.base_url, "https://api.example.com");
        assert_eq!(bundle.target.endpoints.len(), 5);

        let todos_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.command_path == "query todos")
            .unwrap();
        assert_eq!(todos_ep.effects, Effects::ReadOnly);
        assert_eq!(todos_ep.output_kind, OutputKind::Data);
        assert_eq!(todos_ep.cardinality, Some(Cardinality::Unbounded));
        let pag = todos_ep.pagination.as_ref().unwrap();
        assert_eq!(pag.style, PaginationStyle::Cursor);
        assert_eq!(pag.cursor_field.as_deref(), Some("pageInfo.endCursor"));
        assert_eq!(pag.cursor_arg.as_deref(), Some("--after"));
        assert_eq!(pag.limit_arg.as_deref(), Some("--first"));

        let create_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.command_path == "mutation create-todo")
            .unwrap();
        assert_eq!(create_ep.effects, Effects::NonIdempotent);
        assert!(!create_ep.destructive);
        assert_eq!(create_ep.params.len(), 2);

        let delete_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.command_path == "mutation delete-todo")
            .unwrap();
        assert_eq!(delete_ep.effects, Effects::NonIdempotent);
        assert!(delete_ep.destructive);

        let sub_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.command_path == "subscription todo-updated")
            .unwrap();
        assert_eq!(sub_ep.effects, Effects::ReadOnly);
        assert_eq!(sub_ep.output_kind, OutputKind::Stream);
    }

    #[test]
    fn parses_apollo_and_relay_apq_manifests() {
        let sha1 = "a".repeat(64);
        let sha2 = "b".repeat(64);

        let apollo_json = format!(
            r#"{{
                "format": "apollo-persisted-query-manifest",
                "version": 1,
                "operations": [
                    {{"id": "{sha1}", "name": "GetTodos", "body": "query GetTodos {{ todos {{ id }} }}"}},
                    {{"id": "{sha2}", "name": "CreateTodo", "body": "mutation CreateTodo {{ createTodo {{ id }} }}"}}
                ]
            }}"#
        );
        let parsed_apollo = parse_apq_manifest(&apollo_json).unwrap();
        assert_eq!(
            parsed_apollo,
            vec![
                ("CreateTodo".to_string(), sha2.clone()),
                ("GetTodos".to_string(), sha1.clone()),
            ]
        );

        let relay_json = format!(
            r#"{{
                "{sha1}": "query ListProjects {{ projects {{ id }} }}",
                "DeleteProject": "{sha2}"
            }}"#
        );
        let parsed_relay = parse_apq_manifest(&relay_json).unwrap();
        assert_eq!(
            parsed_relay,
            vec![
                ("DeleteProject".to_string(), sha2),
                ("ListProjects".to_string(), sha1),
            ]
        );
    }

    #[test]
    fn analyzes_cross_exchange_dataflow_taint() {
        use cli_anything_ir::{OrderedHeader, WireRequest, WireResponse};

        let ex1 = WireExchange {
            id: "ex_1".to_string(),
            evidence_id: None,
            captured_at: None,
            request: WireRequest {
                method: "POST".to_string(),
                url: "https://app.example.com/api/login".to_string(),
                protocol: Default::default(),
                headers: Vec::new(),
                content_encoding: Default::default(),
                body: WireBody::Empty,
            },
            response: WireResponse {
                status: 200,
                protocol: Default::default(),
                headers: vec![
                    OrderedHeader::new("Set-Cookie", "sid=sess_998877; Path=/; HttpOnly"),
                    OrderedHeader::new("Set-Cookie", "XSRF-TOKEN=csrf_abc123; Path=/"),
                ],
                content_encoding: Default::default(),
                body: WireBody::Json {
                    value: serde_json::json!({
                        "access_token": "tok_live_xyz789",
                        "id": "usr_42",
                        "next_cursor": "cur_page_2",
                        "buildId": "bld_2026_01"
                    }),
                    raw: None,
                },
                stream_frames: Vec::new(),
            },
            redactions: Vec::new(),
            volatile_pointers: Vec::new(),
        };

        let ex2 = WireExchange {
            id: "ex_2".to_string(),
            evidence_id: None,
            captured_at: None,
            request: WireRequest {
                method: "GET".to_string(),
                url: "https://app.example.com/_next/data/bld_2026_01/users/usr_42?cursor=cur_page_2".to_string(),
                protocol: Default::default(),
                headers: vec![
                    OrderedHeader::new("Cookie", "sid=sess_998877; XSRF-TOKEN=csrf_abc123"),
                    OrderedHeader::new("X-XSRF-TOKEN", "csrf_abc123"),
                    OrderedHeader::new("Authorization", "Bearer tok_live_xyz789"),
                ],
                content_encoding: Default::default(),
                body: WireBody::Empty,
            },
            response: WireResponse {
                status: 200,
                protocol: Default::default(),
                headers: Vec::new(),
                content_encoding: Default::default(),
                body: WireBody::Empty,
                stream_frames: Vec::new(),
            },
            redactions: Vec::new(),
            volatile_pointers: Vec::new(),
        };

        let edges = analyze_dataflow_taint(&[ex1, ex2]);
        assert!(edges.iter().any(|e| {
            e.source_exchange == "ex_1"
                && e.source_location == "response.header.set-cookie:sid"
                && e.sink_location == "request.header.cookie:sid"
                && e.token_kind == "cookie"
        }));
        assert!(edges.iter().any(|e| {
            e.source_location == "response.header.set-cookie:XSRF-TOKEN"
                && e.sink_location == "request.header.x-xsrf-token"
                && e.token_kind == "csrf_token"
        }));
        assert!(edges.iter().any(|e| {
            e.source_location == "response.body.access_token"
                && e.sink_location == "request.header.authorization"
                && e.token_kind == "access_token"
        }));
        assert!(edges.iter().any(|e| {
            e.source_location == "response.body.next_cursor"
                && e.sink_location == "request.query.cursor"
                && e.token_kind == "cursor"
        }));
        assert!(edges.iter().any(|e| {
            e.source_location == "response.body.id"
                && e.sink_location == "request.path"
                && e.token_kind == "id"
        }));
        assert!(edges.iter().any(|e| {
            e.source_location == "response.body.buildId"
                && e.sink_location == "request.path"
                && e.token_kind == "build_id"
        }));
    }

    fn build_stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd_entries: Vec<(String, u32, u32)> = Vec::new();

        for (name, data) in files {
            let local_offset = out.len() as u32;
            let size = data.len() as u32;
            let name_bytes = name.as_bytes();

            // Local file header (30 bytes + filename + data)
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method = STORED (0)
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc32 (unused in static test)
            out.extend_from_slice(&size.to_le_bytes()); // compressed size
            out.extend_from_slice(&size.to_le_bytes()); // uncompressed size
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            cd_entries.push(((*name).to_string(), size, local_offset));
        }

        let cd_offset = out.len() as u32;
        for (name, size, local_offset) in &cd_entries {
            let name_bytes = name.as_bytes();
            out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version made by
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method = STORED
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc32
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(&0u16.to_le_bytes()); // comment len
            out.extend_from_slice(&0u16.to_le_bytes()); // disk number
            out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            out.extend_from_slice(&local_offset.to_le_bytes());
            out.extend_from_slice(name_bytes);
        }

        let cd_size = (out.len() as u32) - cd_offset;
        let count = cd_entries.len() as u16;
        // End of Central Directory (22 bytes)
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // start disk
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out
    }

    fn build_synthetic_axml(strings: &[&str]) -> Vec<u8> {
        // Build UTF-8 ResStringPool chunk
        let mut pool_data = Vec::new();
        let mut offsets = Vec::new();
        for s in strings {
            offsets.push(pool_data.len() as u32);
            let char_len = s.encode_utf16().count() as u8;
            let byte_len = s.len() as u8;
            pool_data.push(char_len);
            pool_data.push(byte_len);
            pool_data.extend_from_slice(s.as_bytes());
            pool_data.push(0); // NUL terminator
        }
        while pool_data.len() % 4 != 0 {
            pool_data.push(0);
        }

        let strings_start = 28u32 + (offsets.len() as u32) * 4;
        let pool_chunk_size = strings_start + (pool_data.len() as u32);

        let mut pool_chunk = Vec::new();
        pool_chunk.extend_from_slice(&0x0001u16.to_le_bytes()); // RES_STRING_POOL_TYPE
        pool_chunk.extend_from_slice(&28u16.to_le_bytes()); // header size
        pool_chunk.extend_from_slice(&pool_chunk_size.to_le_bytes());
        pool_chunk.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        pool_chunk.extend_from_slice(&0u32.to_le_bytes()); // style count
        pool_chunk.extend_from_slice(&0x0100u32.to_le_bytes()); // UTF-8 flag
        pool_chunk.extend_from_slice(&strings_start.to_le_bytes());
        pool_chunk.extend_from_slice(&0u32.to_le_bytes()); // styles start
        for off in offsets {
            pool_chunk.extend_from_slice(&off.to_le_bytes());
        }
        pool_chunk.extend_from_slice(&pool_data);

        let total_size = 8u32 + (pool_chunk.len() as u32);
        let mut axml = Vec::new();
        axml.extend_from_slice(&0x0003u16.to_le_bytes()); // RES_XML_TYPE
        axml.extend_from_slice(&0x0008u16.to_le_bytes()); // header size
        axml.extend_from_slice(&total_size.to_le_bytes());
        axml.extend_from_slice(&pool_chunk);
        axml
    }

    #[test]
    fn inspects_synthetic_android_apk_and_enforces_policy() {
        let axml = build_synthetic_axml(&[
            "com.example.todo",
            "https://mobile.example.com/v1/sync",
        ]);
        let config_json = br#"{"baseUrl": "https://api.example.com/v2/items", "route": "/api/v2/tasks"}"#;
        let proto = b"syntax = \"proto3\"; message Task { string id = 1; }";
        let nsc = b"<network-security-config><base-config/></network-security-config>";

        let apk = build_stored_zip(&[
            ("AndroidManifest.xml", &axml),
            ("assets/config.json", config_json),
            ("res/xml/network_security_config.xml", nsc),
            ("proto/tasks.proto", proto),
        ]);

        // Clean-Room must refuse APK inspection
        let denied = inspect_android_apk_bytes("app.apk", &apk, PolicyMode::CleanRoom).unwrap_err();
        assert_eq!(denied.kind, ErrorKind::PolicyDenied);

        // Authorized-Deep succeeds
        let report =
            inspect_android_apk_bytes("app.apk", &apk, PolicyMode::AuthorizedDeep).unwrap();
        assert!(report.has_android_manifest);
        assert!(report.has_network_security_config);
        assert_eq!(report.proto_files, vec!["proto/tasks.proto"]);
        assert!(report.endpoints.contains(&"https://mobile.example.com/v1/sync".to_string()));
        assert!(report.endpoints.contains(&"https://api.example.com/v2/items".to_string()));
        assert!(report.endpoints.contains(&"/api/v2/tasks".to_string()));
    }

    #[test]
    fn inspects_synthetic_ios_ipa_and_info_plist() {
        let plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>com.example.ios.todo</string>
    <key>CFBundleURLTypes</key>
    <array>
        <dict>
            <key>CFBundleURLSchemes</key>
            <array>
                <string>todoapp</string>
                <string>todoapp-auth</string>
            </array>
        </dict>
    </array>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSExceptionDomains</key>
        <dict>
            <key>api.example.com</key>
            <dict>
                <key>NSIncludesSubdomains</key>
                <true/>
            </dict>
            <key>cdn.example.com</key>
            <dict/>
        </dict>
    </dict>
</dict>
</plist>"#;
        let endpoints_json = br#"{"api": "https://api.example.com/v1/notes"}"#;
        let ipa = build_stored_zip(&[
            ("Payload/Todo.app/Info.plist", plist),
            ("Payload/Todo.app/config.json", endpoints_json),
        ]);

        let denied = inspect_ios_ipa_bytes("app.ipa", &ipa, PolicyMode::CleanRoom).unwrap_err();
        assert_eq!(denied.kind, ErrorKind::PolicyDenied);

        let report = inspect_ios_ipa_bytes("app.ipa", &ipa, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(report.bundle_id.as_deref(), Some("com.example.ios.todo"));
        assert_eq!(report.url_schemes, vec!["todoapp", "todoapp-auth"]);
        assert_eq!(report.ats_domains, vec!["api.example.com", "cdn.example.com"]);
        assert!(report.endpoints.contains(&"https://api.example.com/v1/notes".to_string()));
    }

    fn build_synthetic_asar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut data_section = Vec::new();
        let mut files_map = serde_json::Map::new();

        for (name, content) in files {
            let offset = data_section.len();
            data_section.extend_from_slice(content);
            files_map.insert(
                (*name).to_string(),
                serde_json::json!({
                    "size": content.len(),
                    "offset": offset.to_string(),
                }),
            );
        }

        let header_obj = serde_json::json!({ "files": files_map });
        let json_bytes = serde_json::to_vec(&header_obj).unwrap();
        let json_len = json_bytes.len() as u32;
        let padded_json_len = (json_bytes.len() + 3) & !3;
        let header_payload_size = 4u32 + (padded_json_len as u32);
        let header_pickle_size = 4u32 + header_payload_size;

        let mut out = Vec::new();
        out.extend_from_slice(&4u32.to_le_bytes()); // pickle1 payload size
        out.extend_from_slice(&header_pickle_size.to_le_bytes()); // pickle1 uint32 value
        out.extend_from_slice(&header_payload_size.to_le_bytes()); // pickle2 payload size
        out.extend_from_slice(&json_len.to_le_bytes()); // string byte length
        out.extend_from_slice(&json_bytes);
        while out.len() < 8 + (header_pickle_size as usize) {
            out.push(0);
        }
        out.extend_from_slice(&data_section);
        out
    }

    #[test]
    fn inspects_real_binary_electron_asar_pickle() {
        let main_js = br#"
            ipcMain.handle('notes:list', async () => fetch('/api/v1/notes'));
            ipcRenderer.invoke("notes:create", { title: "hi" });
            const base = "https://desktop.example.com/v2/sync";
        "#;
        let asar = build_synthetic_asar(&[("main.js", main_js), ("package.json", b"{}")]);

        let denied =
            inspect_electron_asar_bytes("app.asar", &asar, PolicyMode::CleanRoom).unwrap_err();
        assert_eq!(denied.kind, ErrorKind::PolicyDenied);

        let report =
            inspect_electron_asar_bytes("app.asar", &asar, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(report.files, vec!["main.js", "package.json"]);
        assert_eq!(report.ipc_channels, vec!["notes:create", "notes:list"]);
        assert!(report.api_routes.contains(&"/api/v1/notes".to_string()));
        assert!(
            report
                .api_routes
                .contains(&"https://desktop.example.com/v2/sync".to_string())
        );
    }

    #[test]
    fn synthesizes_dbus_introspection_xml() {
        let xml = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
            "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
        <node name="/com/example/Todo">
            <interface name="org.freedesktop.DBus.Introspectable">
                <method name="Introspect">
                    <arg name="xml" type="s" direction="out"/>
                </method>
            </interface>
            <interface name="com.example.TodoService">
                <method name="ListItems">
                    <arg name="limit" type="u" direction="in"/>
                    <arg name="items" type="as" direction="out"/>
                </method>
                <method name="DeleteItem">
                    <arg name="id" type="s" direction="in"/>
                </method>
            </interface>
        </node>"#;

        let bundle =
            synthesize_from_dbus_xml("todo-dbus", "todo.xml", xml, PolicyMode::CleanRoom).unwrap();
        assert_eq!(bundle.target.kind, TargetKind::Desktop);
        assert_eq!(bundle.target.base_url, "dbus://session/com/example/Todo");
        assert_eq!(bundle.target.endpoints.len(), 2);

        let list_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.command_path == "todo-service list-items")
            .unwrap();
        assert_eq!(list_ep.effects, Effects::ReadOnly);
        assert_eq!(list_ep.params.len(), 1);
        assert_eq!(list_ep.params[0].param_type, "integer");
        assert_eq!(list_ep.output_fields.len(), 1);
        assert_eq!(list_ep.output_fields[0].field_type, FieldType::Array);

        let del_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.command_path == "todo-service delete-item")
            .unwrap();
        assert!(del_ep.destructive);
    }

    #[test]
    fn synthesizes_macos_sdef_xml() {
        let sdef = r#"<?xml version="1.0" encoding="UTF-8"?>
        <dictionary title="Notes">
            <suite name="Notes Suite" code="NOTE">
                <command name="create note" code="NOTEcrte" description="Create a new note">
                    <parameter name="title" code="titl" type="text" description="Note title"/>
                    <parameter name="pinned" code="pind" type="boolean" optional="yes"/>
                    <result type="text" description="New note ID"/>
                </command>
                <command name="delete note" code="NOTEdelt" description="Delete a note">
                    <direct-parameter type="text" description="Note ID"/>
                </command>
            </suite>
        </dictionary>"#;

        let bundle =
            synthesize_from_sdef_xml("notes-cli", "Notes.sdef", sdef, PolicyMode::CleanRoom)
                .unwrap();
        assert_eq!(bundle.target.kind, TargetKind::Desktop);
        assert_eq!(bundle.target.endpoints.len(), 2);

        let create_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.command_path == "create-note")
            .unwrap();
        assert_eq!(create_ep.params.len(), 2);
        assert!(create_ep.params[0].required);
        assert!(!create_ep.params[1].required);
        assert_eq!(create_ep.output_fields.len(), 1);

        let del_ep = bundle
            .target
            .endpoints
            .iter()
            .find(|e| e.command_path == "delete-note")
            .unwrap();
        assert!(del_ep.destructive);
        assert_eq!(del_ep.params[0].cli_flag, "--target");
    }

    #[test]
    fn extracts_web_hydration_next_data_json_ld_and_routes() {
        let html = r#"<!doctype html>
        <html>
          <head>
            <script type="application/ld+json">
              {"@context":"https://schema.org","@graph":[{"@type":"Organization"},{"@type":["Product","Thing"]}]}
            </script>
          </head>
          <body>
            <script id="__NEXT_DATA__" type="application/json">
              {"buildId":"next_build_99","page":"/items","props":{"api":"/api/v1/items"}}
            </script>
            <script>fetch("/v2/orders"); fetch("/graphql");</script>
          </body>
        </html>"#;

        let extracted = extract_web_hydration(html);
        assert_eq!(extracted.next_build_id.as_deref(), Some("next_build_99"));
        assert_eq!(
            extracted.json_ld_types,
            vec!["Organization", "Product", "Thing"]
        );
        assert!(extracted.api_routes.contains(&"/api/v1/items".to_string()));
        assert!(extracted.api_routes.contains(&"/v2/orders".to_string()));
        assert!(extracted.api_routes.contains(&"/graphql".to_string()));
    }

    #[test]
    fn fuses_spec_and_wire_trusting_wire_on_conflicts_and_preserving_all_endpoints() {
        let openapi = r#"{
            "openapi": "3.0.3",
            "info": {"title": "Todo API", "version": "1.0.0"},
            "servers": [{"url": "https://spec.example.com"}],
            "paths": {
                "/v1/todos": {
                    "get": {"summary": "List todos from spec"}
                },
                "/v1/admin/stats": {
                    "get": {"summary": "Admin stats only in spec"}
                }
            }
        }"#;
        let spec_bundle =
            synthesize_from_openapi("todo", "openapi.json", openapi, PolicyMode::CleanRoom)
                .unwrap();

        let har = include_str!("../../../fixtures/sample-todo.har");
        let wire_bundle =
            synthesize_from_har("todo", "sample-todo.har", har, PolicyMode::CleanRoom).unwrap();

        let fused = fuse_specs(&spec_bundle.target, &wire_bundle.target);

        // Wire base_url & auth win over spec
        assert_eq!(fused.merged.base_url, wire_bundle.target.base_url);
        assert!(matches!(fused.merged.auth, AuthFlow::BearerToken { .. }));

        // Conflicts recorded (base_url, cardinality/pagination on /v1/todos)
        assert!(fused.conflicts.iter().any(|c| c.field == "base_url"));
        assert!(fused.conflicts.iter().any(|c| c.command_path == "todos list" && c.field == "cardinality"));

        // Spec-only endpoint (/v1/admin/stats) AND wire-only endpoints are all preserved
        assert!(
            fused
                .merged
                .endpoints
                .iter()
                .any(|e| e.path_template == "/v1/admin/stats")
        );
        assert!(
            fused
                .merged
                .endpoints
                .iter()
                .any(|e| e.path_template == "/v1/todos/{todo_id}")
        );
        // Overlapping /v1/todos endpoint took wire's Unbounded cardinality
        let todos_list = fused
            .merged
            .endpoints
            .iter()
            .find(|e| e.method == "GET" && e.path_template == "/v1/todos")
            .unwrap();
        assert_eq!(todos_list.cardinality, Some(Cardinality::Unbounded));
    }

    #[test]
    fn inspect_path_handles_binary_and_new_text_formats() {
        let tmp_dir = std::env::temp_dir().join(format!("cli_anything_inspect_{}", std::process::id()));
        std::fs::create_dir_all(&tmp_dir).unwrap();

        // Binary ASAR file
        let asar_path = tmp_dir.join("sample.asar");
        let asar_bytes = build_synthetic_asar(&[("app.js", b"ipcMain.handle('ping', () => {});")]);
        std::fs::write(&asar_path, &asar_bytes).unwrap();
        assert_eq!(
            inspect_path(&asar_path, PolicyMode::CleanRoom).unwrap_err().kind,
            ErrorKind::PolicyDenied
        );
        let asar_summary = inspect_path(&asar_path, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(asar_summary.format, "electron-asar");
        assert_eq!(asar_summary.discovered_endpoints, 1);

        // Text GraphQL SDL file
        let gql_path = tmp_dir.join("schema.graphql");
        std::fs::write(&gql_path, "type Query { health: String! }").unwrap();
        let gql_summary = inspect_path(&gql_path, PolicyMode::CleanRoom).unwrap();
        assert_eq!(gql_summary.format, "graphql-sdl");
        assert_eq!(gql_summary.discovered_endpoints, 1);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    fn encode_bplist00_count(buf: &mut Vec<u8>, high_nibble: u8, count: usize) {
        if count < 15 {
            buf.push((high_nibble << 4) | (count as u8));
        } else if count <= u8::MAX as usize {
            buf.push((high_nibble << 4) | 0x0f);
            buf.push(0x10); // 1-byte int
            buf.push(count as u8);
        } else {
            buf.push((high_nibble << 4) | 0x0f);
            buf.push(0x11); // 2-byte big-endian int
            buf.extend_from_slice(&(count as u16).to_be_bytes());
        }
    }

    fn build_synthetic_bplist00_dict(entries: &[(&str, &str, bool)]) -> Vec<u8> {
        // Object 0: root dict referencing keys 1..=N and values (N+1)..=2N
        let mut out = Vec::from(b"bplist00".as_slice());
        let mut offsets: Vec<u16> = Vec::new();
        let n = entries.len();

        // Object 0: dict
        offsets.push(out.len() as u16);
        encode_bplist00_count(&mut out, 0xd, n);
        for i in 0..n {
            out.push((1 + i) as u8);
        }
        for i in 0..n {
            out.push((1 + n + i) as u8);
        }

        // Keys (ASCII)
        for (k, _, _) in entries {
            offsets.push(out.len() as u16);
            encode_bplist00_count(&mut out, 0x5, k.len());
            out.extend_from_slice(k.as_bytes());
        }

        // Values (ASCII or UTF-16BE)
        for (_, v, is_utf16) in entries {
            offsets.push(out.len() as u16);
            if *is_utf16 {
                let units: Vec<u16> = v.encode_utf16().collect();
                encode_bplist00_count(&mut out, 0x6, units.len());
                for u in units {
                    out.extend_from_slice(&u.to_be_bytes());
                }
            } else {
                encode_bplist00_count(&mut out, 0x5, v.len());
                out.extend_from_slice(v.as_bytes());
            }
        }

        let offset_table_offset = out.len() as u64;
        for off in &offsets {
            out.extend_from_slice(&off.to_be_bytes());
        }

        // 32-byte trailer
        out.extend_from_slice(&[0u8; 6]); // unused + sort_version
        out.push(2); // offset_int_size = 2 bytes
        out.push(1); // object_ref_size = 1 byte
        out.extend_from_slice(&(offsets.len() as u64).to_be_bytes()); // num_objects
        out.extend_from_slice(&0u64.to_be_bytes()); // top_object = 0
        out.extend_from_slice(&offset_table_offset.to_be_bytes());
        out
    }

    #[test]
    fn parses_synthetic_bplist00_ascii_and_utf16be_and_wires_into_ipa_inspector() {
        let bplist = build_synthetic_bplist00_dict(&[
            ("CFBundleIdentifier", "com.example.ios.binary", false),
            ("APIBaseURL", "https://api.example.com/v2/mobile", false),
            ("CFBundleDisplayName", "Todo ★ App", true),
        ]);

        let strings = parse_bplist00_strings(&bplist).unwrap();
        assert!(strings.contains(&"CFBundleIdentifier".to_string()));
        assert!(strings.contains(&"com.example.ios.binary".to_string()));
        assert!(strings.contains(&"https://api.example.com/v2/mobile".to_string()));
        assert!(strings.contains(&"Todo ★ App".to_string()));

        // Invalid bplist returns Usage error
        assert_eq!(
            parse_bplist00_strings(b"not-a-bplist").unwrap_err().kind,
            ErrorKind::Usage
        );

        // Wire into inspect_ios_ipa_bytes
        let ipa = build_stored_zip(&[("Payload/BinaryTodo.app/Info.plist", &bplist)]);
        let report = inspect_ios_ipa_bytes("binary.ipa", &ipa, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(report.bundle_id.as_deref(), Some("com.example.ios.binary"));
        assert!(
            report
                .endpoints
                .contains(&"https://api.example.com/v2/mobile".to_string())
        );
    }

    #[test]
    fn device_capture_plans_enforce_policy_and_explicit_refusals() {
        // Clean-Room must be denied for both Android ADB and iOS simctl
        assert_eq!(
            plan_adb_debug_capture(None, 8888, PolicyMode::CleanRoom)
                .unwrap_err()
                .kind,
            ErrorKind::PolicyDenied
        );
        assert_eq!(
            plan_ios_simctl_capture(None, 8888, PolicyMode::CleanRoom)
                .unwrap_err()
                .kind,
            ErrorKind::PolicyDenied
        );

        // Authorized-Deep returns deterministic commands and explicit refusal notes
        let adb_plan =
            plan_adb_debug_capture(Some("emulator-5554"), 8888, PolicyMode::AuthorizedDeep)
                .unwrap();
        assert_eq!(adb_plan.platform, "android");
        assert_eq!(adb_plan.tool, "adb");
        assert!(
            adb_plan
                .commands
                .contains(&"adb -s emulator-5554 reverse tcp:8888 tcp:8888".to_string())
        );
        assert!(
            adb_plan
                .policy_notes
                .iter()
                .any(|n| n.contains("network_security_config.xml"))
        );
        assert!(
            adb_plan
                .policy_notes
                .iter()
                .any(|n| n.contains("SSL-pinning bypass") && n.contains("root"))
        );

        let ios_plan =
            plan_ios_simctl_capture(Some("1234-ABCD"), 8080, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(ios_plan.platform, "ios");
        assert_eq!(ios_plan.tool, "xcrun");
        assert!(
            ios_plan
                .commands
                .iter()
                .any(|c| c.contains("xcrun simctl keychain 1234-ABCD add-root-cert"))
        );
        assert!(
            ios_plan
                .policy_notes
                .iter()
                .any(|n| n.contains("App Attest") && n.contains("jailbreak"))
        );
    }

    #[test]
    fn inspects_persisted_sqlite_json_toml_and_xml_plist_formats() {
        // SQLite 3 header: 16-byte magic + 2-byte big-endian page size (4096 = 0x1000)
        let mut sqlite_bytes = Vec::from(b"SQLite format 3\0".as_slice());
        sqlite_bytes.extend_from_slice(&4096u16.to_be_bytes());
        sqlite_bytes.extend_from_slice(&[0u8; 82]); // pad to 100-byte header
        sqlite_bytes.extend_from_slice(b"CREATE TABLE projects (id INTEGER PRIMARY KEY, name TEXT);");

        let sq = inspect_persisted_format_bytes("workspace.db", &sqlite_bytes).unwrap();
        assert_eq!(sq.format, "sqlite3");
        assert!(sq.root_keys.contains(&"page_size:4096".to_string()));
        assert!(sq.root_keys.contains(&"table:projects".to_string()));
        assert!(sq.suggested_commands.iter().any(|c| c.contains("sqlite3")));

        // JSON
        let json_rep = inspect_persisted_format_bytes(
            "project.json",
            br#"{"version": 2, "layers": [], "canvas": {"w": 800}}"#,
        )
        .unwrap();
        assert_eq!(json_rep.format, "json");
        assert_eq!(json_rep.root_keys, vec!["canvas", "layers", "version"]);
        assert!(json_rep.suggested_commands.iter().any(|c| c.contains("jq")));

        // TOML
        let toml_rep = inspect_persisted_format_bytes(
            "config.toml",
            b"title = \"Demo\"\n[server]\nport = 8080\n[database.pool]\nsize = 4\n",
        )
        .unwrap();
        assert_eq!(toml_rep.format, "toml");
        assert_eq!(toml_rep.root_keys, vec!["database", "server", "title"]);
        assert!(!toml_rep.suggested_commands.is_empty());

        // XML Plist
        let plist_rep = inspect_persisted_format_bytes(
            "Settings.plist",
            b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>Theme</key><string>Dark</string></dict></plist>",
        )
        .unwrap();
        assert_eq!(plist_rep.format, "plist-xml");
        assert_eq!(plist_rep.root_keys, vec!["Theme"]);
        assert!(
            plist_rep
                .suggested_commands
                .iter()
                .any(|c| c.contains("plutil"))
        );
    }

    #[test]
    fn introspect_live_dbus_returns_clean_errors_when_invalid_or_unavailable() {
        let usage_err = introspect_live_dbus("org.example.App", "no-leading-slash").unwrap_err();
        assert_eq!(usage_err.kind, ErrorKind::Usage);

        let not_found_err =
            introspect_live_dbus("org.example.NonExistentService999", "/org/example/None")
                .unwrap_err();
        assert_eq!(not_found_err.kind, ErrorKind::NotFound);
        assert!(not_found_err.hint.is_some());
    }

    #[test]
    fn extracts_js_quoted_template_literal_and_trpc_routes() {
        let js = r#"
            fetch("/api/v2/projects");
            axios.post('/v1/tasks/{id}');
            fetch(`/api/v1/users/${userId}/posts`);
            fetch(`/v2/orgs/${params.orgId}/items/${encodeURIComponent(itemId)}?active=1`);
            await trpc.todos.list.query();
            await trpc.todos.create.mutate({ title: "ship" });
            trpc.projects.get.useQuery({ id: 1 });
        "#;
        let routes = extract_js_routes(js);
        assert_eq!(
            routes,
            vec![
                "/api/v1/users/{userId}/posts",
                "/api/v2/projects",
                "/trpc/projects.get",
                "/trpc/todos.create",
                "/trpc/todos.list",
                "/v1/tasks/{id}",
                "/v2/orgs/{orgId}/items/{itemId}",
            ]
        );
    }

    #[test]
    fn oxc_ast_extracts_fetch_axios_ky_template_literals_and_trpc_from_tsx() {
        let tsx = r#"
            import React from "react";

            interface Props {
                id: string;
                orderId: number;
            }

            export async function loadAll(id: string, orderId: number): Promise<void> {
                await fetch("/api/todos", { method: "POST", body: "{}" });
                await fetch(`/api/v1/users/${id}`);
                await axios.post("/api/orders", { total: 42 });
                await axios.delete(`/api/orders/${orderId}`);
                await ky.get("/api/health");
                await ky.patch(`/api/items/${id}?draft=false`);
                await trpc.todos.list.query();
                await trpc.todos.create.mutate({ title: "ship" });
            }

            export const TodoButton = ({ id }: Props) => (
                <button onClick={() => fetch(`/api/v1/todos/${id}/archive`, { method: "PUT" })}>
                    Archive
                </button>
            );
        "#;

        let endpoints = extract_js_ast_endpoints(tsx, "TodoButton.tsx").unwrap();
        assert!(endpoints.contains(&JsEndpointCandidate {
            method: "POST".to_string(),
            path: "/api/todos".to_string(),
            call_site: "fetch".to_string(),
        }));
        assert!(endpoints.contains(&JsEndpointCandidate {
            method: "GET".to_string(),
            path: "/api/v1/users/{id}".to_string(),
            call_site: "fetch".to_string(),
        }));
        assert!(endpoints.contains(&JsEndpointCandidate {
            method: "POST".to_string(),
            path: "/api/orders".to_string(),
            call_site: "axios.post".to_string(),
        }));
        assert!(endpoints.contains(&JsEndpointCandidate {
            method: "DELETE".to_string(),
            path: "/api/orders/{orderId}".to_string(),
            call_site: "axios.delete".to_string(),
        }));
        assert!(endpoints.contains(&JsEndpointCandidate {
            method: "GET".to_string(),
            path: "/api/health".to_string(),
            call_site: "ky.get".to_string(),
        }));
        assert!(endpoints.contains(&JsEndpointCandidate {
            method: "PATCH".to_string(),
            path: "/api/items/{id}".to_string(),
            call_site: "ky.patch".to_string(),
        }));
        assert!(endpoints.contains(&JsEndpointCandidate {
            method: "GET".to_string(),
            path: "/trpc/todos.list".to_string(),
            call_site: "trpc.todos.list.query".to_string(),
        }));
        assert!(endpoints.contains(&JsEndpointCandidate {
            method: "POST".to_string(),
            path: "/trpc/todos.create".to_string(),
            call_site: "trpc.todos.create.mutate".to_string(),
        }));
        assert!(endpoints.contains(&JsEndpointCandidate {
            method: "PUT".to_string(),
            path: "/api/v1/todos/{id}/archive".to_string(),
            call_site: "fetch".to_string(),
        }));
    }

    #[test]
    fn inspect_path_supports_tsx_with_policy_enforcement() {
        let dir = std::env::temp_dir().join(format!(
            "cli-anything-tsx-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let tsx_path = dir.join("app.tsx");
        std::fs::write(
            &tsx_path,
            r#"export const App = () => <div onClick={() => ky.post("/api/ping")} />;"#,
        )
        .unwrap();

        let denied = inspect_path(&tsx_path, PolicyMode::CleanRoom).unwrap_err();
        assert_eq!(denied.kind, ErrorKind::PolicyDenied);

        let summary = inspect_path(&tsx_path, PolicyMode::AuthorizedDeep).unwrap();
        assert_eq!(summary.format, "js-bundle");
        assert!(summary.discovered_endpoints >= 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipc_pipes_enforces_clean_room_and_parses_device_outputs() {
        let adb_denied = list_adb_devices(PolicyMode::CleanRoom).unwrap_err();
        assert_eq!(adb_denied.kind, ErrorKind::PolicyDenied);

        let ios_denied = list_ios_simulators(PolicyMode::CleanRoom).unwrap_err();
        assert_eq!(ios_denied.kind, ErrorKind::PolicyDenied);

        // In environments without adb/xcrun installed, AuthorizedDeep returns clean NotFound.
        if let Err(err) = list_adb_devices(PolicyMode::AuthorizedDeep) {
            assert_eq!(err.kind, ErrorKind::NotFound);
        }
        if let Err(err) = list_ios_simulators(PolicyMode::AuthorizedDeep) {
            assert_eq!(err.kind, ErrorKind::NotFound);
        }

        let adb_stdout = "\
* daemon not running; starting now at tcp:5037
* daemon started successfully
List of devices attached
emulator-5554\tdevice
0123456789ABCDEF\tunauthorized
";
        let android_devices = parse_adb_devices_output(adb_stdout);
        assert_eq!(
            android_devices,
            vec![
                DiscoveredDevice {
                    id: "emulator-5554".to_string(),
                    state: "device".to_string(),
                    platform: "android".to_string(),
                },
                DiscoveredDevice {
                    id: "0123456789ABCDEF".to_string(),
                    state: "unauthorized".to_string(),
                    platform: "android".to_string(),
                },
            ]
        );

        let simctl_json = r#"{
            "devices": {
                "com.apple.CoreSimulator.SimRuntime.iOS-18-0": [
                    { "udid": "1111-2222-3333", "name": "iPhone 16", "state": "Booted" },
                    { "udid": "4444-5555-6666", "name": "iPad Pro", "state": "Shutdown" }
                ]
            }
        }"#;
        let ios_devices = parse_ios_simulators_json(simctl_json).unwrap();
        assert_eq!(
            ios_devices,
            vec![
                DiscoveredDevice {
                    id: "1111-2222-3333".to_string(),
                    state: "Booted".to_string(),
                    platform: "ios".to_string(),
                },
                DiscoveredDevice {
                    id: "4444-5555-6666".to_string(),
                    state: "Shutdown".to_string(),
                    platform: "ios".to_string(),
                },
            ]
        );
    }

    #[test]
    fn normalize_ipc_endpoint_handles_windows_unix_and_rejects_traversal() {
        let win = normalize_ipc_endpoint("cli-anything-daemon", true).unwrap();
        assert_eq!(win.path, r"\\.\pipe\cli-anything-daemon");
        assert_eq!(win.platform, "windows");
        assert!(!win.framing.is_empty());

        let unix = normalize_ipc_endpoint("cli-anything-daemon", false).unwrap();
        assert!(unix.path.ends_with("/cli-anything-daemon.sock"));
        assert_eq!(unix.platform, "unix");
        assert!(!unix.framing.is_empty());

        for bad in ["../escape", "..\\escape", "dir/name", "dir\\name", "", "bad name"] {
            let err_win = normalize_ipc_endpoint(bad, true).unwrap_err();
            assert_eq!(err_win.kind, ErrorKind::Usage, "expected Usage for '{bad}' on Windows");
            let err_unix = normalize_ipc_endpoint(bad, false).unwrap_err();
            assert_eq!(err_unix.kind, ErrorKind::Usage, "expected Usage for '{bad}' on Unix");
        }
    }

    #[test]
    fn derive_command_path_preserves_rest_and_handles_rpc_verbs() {
        // Existing REST behavior must remain 100% intact.
        assert_eq!(derive_command_path("GET", "/v1/todos"), "todos list");
        assert_eq!(derive_command_path("GET", "/v1/todos/{todo_id}"), "todos get");
        assert_eq!(derive_command_path("POST", "/v1/todos"), "todos create");
        assert_eq!(derive_command_path("PUT", "/v1/todos/{todo_id}"), "todos update");
        assert_eq!(derive_command_path("DELETE", "/v1/todos/{todo_id}"), "todos delete");

        // RPC-style trailing action verbs use preceding segments joined by '-'.
        assert_eq!(derive_command_path("GET", "/products/get"), "products get");
        assert_eq!(derive_command_path("GET", "/product/item/get"), "product-item get");
        assert_eq!(derive_command_path("GET", "/order/items/get"), "order-items get");
        assert_eq!(
            derive_command_path("POST", "/product/price_quantity/update"),
            "product-price-quantity update"
        );
        assert_eq!(derive_command_path("POST", "/auth/token/create"), "auth-token create");
        assert_eq!(derive_command_path("POST", "/auth/token/refresh"), "auth-token refresh");
    }

    #[test]
    fn deduplicate_command_paths_eliminates_collisions_deterministically() {
        let openapi = r#"{
            "openapi": "3.0.3",
            "info": { "title": "Dup Test", "version": "1.0.0" },
            "paths": {
                "/v1/items": {
                    "get": { "summary": "List v1 items" }
                },
                "/v2/items": {
                    "get": { "summary": "List v2 items" }
                }
            }
        }"#;
        let bundle =
            synthesize_from_openapi("dup-cli", "dup.openapi.json", openapi, PolicyMode::CleanRoom)
                .unwrap();
        let names: Vec<&str> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| e.command_path.as_str())
            .collect();
        assert_eq!(names, vec!["items list", "items-2 list"]);
        let doc = cli_anything_ir::compile_target_to_clispec(&bundle.target);
        let report = cli_anything_ir::validate_clispec(&doc);
        assert!(report.valid, "findings: {:?}", report.findings);
        assert_eq!(report.score, 100);
    }

    #[test]
    fn synthesize_from_openapi_extracts_params_body_and_security_schemes() {
        let openapi = r##"{
            "openapi": "3.0.3",
            "info": { "title": "Rich API", "version": "1.0.0" },
            "servers": [{ "url": "https://api.rich.example" }],
            "components": {
                "securitySchemes": {
                    "BearerAuth": { "type": "http", "scheme": "bearer" }
                },
                "schemas": {
                    "CreateWidget": {
                        "type": "object",
                        "required": ["widgetName"],
                        "properties": {
                            "widgetName": { "type": "string", "description": "Widget display name" },
                            "count": { "type": "integer" }
                        }
                    }
                }
            },
            "paths": {
                "/widgets/{widget_id}": {
                    "parameters": [
                        { "name": "widget_id", "in": "path", "required": true, "schema": { "type": "string" } }
                    ],
                    "post": {
                        "summary": "Create widget",
                        "parameters": [
                            { "name": "dryRun", "in": "query", "schema": { "type": "boolean" } },
                            { "name": "X-Tenant-Id", "in": "header", "required": true, "schema": { "type": "string" } }
                        ],
                        "requestBody": {
                            "required": true,
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/CreateWidget" }
                                }
                            }
                        }
                    }
                }
            }
        }"##;
        let bundle =
            synthesize_from_openapi("rich-cli", "rich.openapi.json", openapi, PolicyMode::CleanRoom)
                .unwrap();
        assert_eq!(
            bundle.target.auth,
            AuthFlow::BearerToken {
                env_var: "RICH_CLI_TOKEN".to_string(),
                refresh_url: None,
            }
        );
        assert_eq!(bundle.target.endpoints.len(), 1);
        let ep = &bundle.target.endpoints[0];
        assert_eq!(ep.media_type.as_deref(), Some("application/json"));
        let by_flag: BTreeMap<&str, &ParamSpec> = ep
            .params
            .iter()
            .map(|p| (p.cli_flag.as_str(), p))
            .collect();
        assert_eq!(by_flag["--widget-id"].location, ParamLocation::Path);
        assert!(by_flag["--widget-id"].required);
        assert_eq!(by_flag["--dry-run"].location, ParamLocation::Query);
        assert_eq!(by_flag["--dry-run"].param_type, "boolean");
        assert_eq!(by_flag["--x-tenant-id"].location, ParamLocation::Header);
        assert!(by_flag["--x-tenant-id"].required);
        assert_eq!(by_flag["--widget-name"].location, ParamLocation::Body);
        assert!(by_flag["--widget-name"].required);
        assert_eq!(by_flag["--count"].location, ParamLocation::Body);
        assert_eq!(by_flag["--count"].param_type, "integer");
        assert!(!by_flag["--count"].required);
    }

    #[test]
    fn synthesize_lazada_open_platform_fixture_validates_clispec_100() {
        let fixture_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/lazada-open-platform.openapi.json");
        let spec_json = std::fs::read_to_string(&fixture_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", fixture_path.display()));
        let bundle = synthesize_from_openapi(
            "lazada-cli",
            "fixtures/lazada-open-platform.openapi.json",
            &spec_json,
            PolicyMode::CleanRoom,
        )
        .unwrap();

        assert_eq!(bundle.target.base_url, "https://api.lazada.sg/rest");
        assert_eq!(bundle.target.endpoints.len(), 12);
        assert!(matches!(
            bundle.target.auth,
            AuthFlow::ApiKey {
                placement: ParamLocation::Query,
                ..
            }
        ));

        // Verify distinct, clean RPC command paths and extracted parameters.
        let by_cmd: BTreeMap<&str, &EndpointSpec> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| (e.command_path.as_str(), e))
            .collect();
        assert_eq!(by_cmd.len(), 12);
        assert!(by_cmd.contains_key("products get"));
        assert!(by_cmd.contains_key("product-item get"));
        assert!(by_cmd.contains_key("product create"));
        assert!(by_cmd.contains_key("product-price-quantity update"));
        assert!(by_cmd.contains_key("orders get"));
        assert!(by_cmd.contains_key("order get"));
        assert!(by_cmd.contains_key("order-items get"));
        assert!(by_cmd.contains_key("category-tree get"));
        assert!(by_cmd.contains_key("brands get"));
        assert!(by_cmd.contains_key("seller get"));
        assert!(by_cmd.contains_key("auth-token create"));
        assert!(by_cmd.contains_key("auth-token refresh"));

        assert!(
            by_cmd["brands get"]
                .params
                .iter()
                .any(|p| p.cli_flag == "--start-row" && p.param_type == "integer" && p.required)
        );
        assert!(
            by_cmd["product create"]
                .params
                .iter()
                .any(|p| p.cli_flag == "--payload" && p.location == ParamLocation::Body && p.required)
        );

        let doc = cli_anything_ir::compile_target_to_clispec(&bundle.target);
        let report = cli_anything_ir::validate_clispec(&doc);
        assert!(report.valid, "clispec findings: {:?}", report.findings);
        assert_eq!(report.score, 100);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn synthesize_aliexpress_open_platform_fixture_validates_clispec_100() {
        let fixture_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/aliexpress-open-platform.openapi.json");
        let spec_json = std::fs::read_to_string(&fixture_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", fixture_path.display()));
        let bundle = synthesize_from_openapi(
            "aliexpress-cli",
            "fixtures/aliexpress-open-platform.openapi.json",
            &spec_json,
            PolicyMode::CleanRoom,
        )
        .unwrap();

        assert_eq!(bundle.target.base_url, "https://api-sg.aliexpress.com/sync");
        assert_eq!(bundle.target.endpoints.len(), 12);
        assert!(matches!(
            bundle.target.auth,
            AuthFlow::ApiKey {
                placement: ParamLocation::Query,
                ref name,
                ..
            } if name == "app_key"
        ));

        let by_cmd: BTreeMap<&str, &EndpointSpec> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| (e.command_path.as_str(), e))
            .collect();
        assert_eq!(by_cmd.len(), 12);
        assert!(by_cmd.contains_key("affiliate-products query"));
        assert!(by_cmd.contains_key("affiliate-product-detail get"));
        assert!(by_cmd.contains_key("affiliate-hotproducts query"));
        assert!(by_cmd.contains_key("affiliate-categories get"));
        assert!(by_cmd.contains_key("affiliate-link generate"));
        assert!(by_cmd.contains_key("ds-product get"));
        assert!(by_cmd.contains_key("ds-order get"));
        assert!(by_cmd.contains_key("ds-order create"));
        assert!(by_cmd.contains_key("ds-freight query"));
        assert!(by_cmd.contains_key("logistics-tracking get"));
        assert!(by_cmd.contains_key("auth-token create"));
        assert!(by_cmd.contains_key("auth-token refresh"));

        assert!(
            by_cmd["affiliate-products query"]
                .params
                .iter()
                .any(|p| p.cli_flag == "--page-size" && p.param_type == "integer")
        );
        assert!(
            by_cmd["affiliate-link generate"]
                .params
                .iter()
                .any(|p| p.cli_flag == "--tracking-id"
                    && p.location == ParamLocation::Body
                    && p.required)
        );
        assert!(
            by_cmd["ds-product get"]
                .params
                .iter()
                .any(|p| p.cli_flag == "--product-id"
                    && p.param_type == "integer"
                    && p.required)
        );
        assert!(
            by_cmd["logistics-tracking get"]
                .params
                .iter()
                .any(|p| p.cli_flag == "--logistics-no" && p.required)
        );

        let doc = cli_anything_ir::compile_target_to_clispec(&bundle.target);
        let report = cli_anything_ir::validate_clispec(&doc);
        assert!(report.valid, "clispec findings: {:?}", report.findings);
        assert_eq!(report.score, 100);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn synthesizes_swagger_2_0_host_basepath_schemes_body_formdata_and_security_definitions() {
        let swagger2 = r##"{
            "swagger": "2.0",
            "info": { "title": "Swagger Petstore", "version": "1.0.7" },
            "host": "petstore.swagger.io",
            "basePath": "/v2",
            "schemes": ["http", "https"],
            "security": [{ "api_key": [] }],
            "securityDefinitions": {
                "api_key": { "type": "apiKey", "name": "api_key", "in": "header" },
                "petstore_auth": {
                    "type": "oauth2",
                    "authorizationUrl": "https://petstore.swagger.io/oauth/authorize",
                    "flow": "implicit",
                    "scopes": { "write:pets": "modify pets" }
                }
            },
            "definitions": {
                "Pet": {
                    "type": "object",
                    "required": ["name"],
                    "properties": {
                        "id": { "type": "integer" },
                        "name": { "type": "string", "description": "Pet name" }
                    }
                }
            },
            "paths": {
                "/pet": {
                    "post": {
                        "summary": "Add a new pet",
                        "parameters": [
                            { "in": "body", "name": "body", "required": true, "schema": { "$ref": "#/definitions/Pet" } }
                        ]
                    }
                },
                "/pet/{petId}": {
                    "get": {
                        "summary": "Find pet by ID",
                        "parameters": [
                            { "in": "query", "name": "petId", "type": "string" },
                            { "in": "path", "name": "petId", "required": true, "type": "integer" }
                        ]
                    },
                    "post": {
                        "summary": "Updates a pet with form data",
                        "parameters": [
                            { "in": "path", "name": "petId", "required": true, "type": "integer" },
                            { "in": "formData", "name": "status", "type": "string" }
                        ]
                    }
                },
                "/_health": {
                    "get": { "summary": "Health check" }
                }
            }
        }"##;

        let bundle = synthesize_from_openapi(
            "petstore2-cli",
            "petstore-swagger2.json",
            swagger2,
            PolicyMode::CleanRoom,
        )
        .unwrap();
        assert_eq!(bundle.target.base_url, "https://petstore.swagger.io/v2");
        assert_eq!(
            bundle.target.auth,
            AuthFlow::ApiKey {
                placement: ParamLocation::Header,
                name: "api_key".to_string(),
                env_var: "PETSTORE2_CLI_API_KEY".to_string(),
            }
        );

        let by_cmd: BTreeMap<&str, &EndpointSpec> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| (e.command_path.as_str(), e))
            .collect();

        // Body schema resolved via #/definitions/Pet
        let create_pet = by_cmd["pet create"];
        assert_eq!(create_pet.media_type.as_deref(), Some("application/json"));
        assert!(
            create_pet
                .params
                .iter()
                .any(|p| p.cli_flag == "--name" && p.location == ParamLocation::Body && p.required)
        );
        assert!(
            create_pet
                .params
                .iter()
                .any(|p| p.cli_flag == "--id" && p.location == ParamLocation::Body && p.param_type == "integer")
        );

        // Path param wins over same-named query param and preserves Swagger 2.0 direct `type: integer`
        let get_pet = by_cmd["pet get"];
        assert!(
            get_pet
                .params
                .iter()
                .any(|p| p.cli_flag == "--pet-id" && p.location == ParamLocation::Path && p.param_type == "integer")
        );

        // formData param extracted with form media_type
        let update_pet = by_cmd["pet-2 create"];
        assert_eq!(
            update_pet.media_type.as_deref(),
            Some("application/x-www-form-urlencoded")
        );
        assert!(
            update_pet
                .params
                .iter()
                .any(|p| p.cli_flag == "--status" && p.location == ParamLocation::Body)
        );

        // Leading underscore path sanitized (never `-health list`)
        assert!(by_cmd.contains_key("health list"));

        let doc = cli_anything_ir::compile_target_to_clispec(&bundle.target);
        let report = cli_anything_ir::validate_clispec(&doc);
        assert!(report.valid, "clispec findings: {:?}", report.findings);
        assert_eq!(report.score, 100);
    }

    #[test]
    fn resolves_openapi_3_relative_and_templated_server_urls() {
        let relative_only = r#"{
            "openapi": "3.0.4",
            "info": { "title": "Relative" },
            "servers": [{ "url": "/api/v3" }],
            "paths": { "/items": { "get": { "summary": "List" } } }
        }"#;
        let b1 = synthesize_from_openapi("rel-cli", "rel.json", relative_only, PolicyMode::CleanRoom)
            .unwrap();
        assert_eq!(b1.target.base_url, "https://api.example.com/api/v3");

        let mixed = r#"{
            "openapi": "3.0.1",
            "info": { "title": "Mixed" },
            "servers": [
                { "url": "/api/rest_v1" },
                { "url": "https://{env}.wikipedia.org/api/rest_v1", "variables": { "env": { "default": "en" } } }
            ],
            "paths": { "/page/summary/{title}": { "get": { "summary": "Summary" } } }
        }"#;
        let b2 = synthesize_from_openapi("wiki-cli", "wiki.json", mixed, PolicyMode::CleanRoom)
            .unwrap();
        assert_eq!(b2.target.base_url, "https://en.wikipedia.org/api/rest_v1");
    }

    #[test]
    fn extracts_nextjs_app_router_rsc_hydration_and_build_manifest_id() {
        let html = r#"
            <html>
            <head>
                <script src="/_next/static/build_abc12345/_buildManifest.js"></script>
                <script type="application/ld+json">
                    {"@context":"https://schema.org","@graph":[{"@type":"WebSite"},{"@type":"Organization"}]}
                </script>
            </head>
            <body>
                <script>self.__next_f.push([1,"{\"endpoint\":\"/api/v2/deployments\"}"])</script>
            </body>
            </html>
        "#;
        let ext = extract_web_hydration(html);
        assert_eq!(ext.next_build_id.as_deref(), Some("build_abc12345"));
        assert!(ext.json_ld_types.contains(&"WebSite".to_string()));
        assert!(ext.json_ld_types.contains(&"Organization".to_string()));
        assert!(ext.api_routes.contains(&"/api/v2/deployments".to_string()));
    }

    #[test]
    fn openapi_empty_and_whitespace_summary_falls_back_and_passes_clispec_100() {
        let spec = r#"{
            "swagger": "2.0",
            "info": { "title": "RottenTomatoes", "version": "1.0" },
            "host": "api.rottentomatoes.com",
            "basePath": "/api/public/v1.0",
            "schemes": ["https"],
            "paths": {
                "/lists.json": {
                    "get": {
                        "summary": "",
                        "description": "   "
                    }
                },
                "/lists/dvds.json": {
                    "get": {
                        "summary": "   ",
                        "description": "List DVD collections"
                    }
                }
            }
        }"#;

        let bundle = synthesize_from_openapi("rt-cli", "rt.json", spec, PolicyMode::CleanRoom)
            .unwrap();
        let by_cmd: BTreeMap<&str, &EndpointSpec> = bundle
            .target
            .endpoints
            .iter()
            .map(|e| (e.command_path.as_str(), e))
            .collect();

        assert_eq!(by_cmd["lists list"].description, "GET /lists.json");
        assert_eq!(by_cmd["dvds list"].description, "List DVD collections");

        let clispec = compile_target_to_clispec(&bundle.target);
        let report = validate_clispec(&clispec);
        assert!(report.valid, "clispec findings: {:?}", report.findings);
        assert_eq!(report.score, 100);
    }

    #[test]
    fn openapi_and_swagger_detect_http_basic_auth() {
        let oas3 = r#"{
            "openapi": "3.0.3",
            "info": { "title": "Twilio" },
            "servers": [{ "url": "https://api.twilio.com" }],
            "components": {
                "securitySchemes": {
                    "accountSid_authToken": { "type": "http", "scheme": "basic" }
                }
            },
            "paths": {
                "/2010-04-01/Accounts.json": { "get": { "summary": "List accounts" } }
            }
        }"#;
        let b3 = synthesize_from_openapi("twilio-cli", "twilio.json", oas3, PolicyMode::CleanRoom)
            .unwrap();
        assert_eq!(
            b3.target.auth,
            AuthFlow::BasicAuth {
                env_var: "TWILIO_CLI_BASIC_AUTH".to_string(),
            }
        );

        let sw2 = r#"{
            "swagger": "2.0",
            "info": { "title": "LegacyBasic" },
            "host": "api.legacy.test",
            "securityDefinitions": {
                "basicAuth": { "type": "basic" }
            },
            "paths": {
                "/items": { "get": { "summary": "List items" } }
            }
        }"#;
        let b2 = synthesize_from_openapi("legacy-cli", "legacy.json", sw2, PolicyMode::CleanRoom)
            .unwrap();
        assert_eq!(
            b2.target.auth,
            AuthFlow::BasicAuth {
                env_var: "LEGACY_CLI_BASIC_AUTH".to_string(),
            }
        );
    }

    #[test]
    fn openapi_resolves_relative_oauth2_urls_against_base_url() {
        let spec = r#"{
            "openapi": "3.0.3",
            "info": { "title": "BritBox" },
            "servers": [{ "url": "https://api.britbox.test/v3" }],
            "components": {
                "securitySchemes": {
                    "oauthPassword": {
                        "type": "oauth2",
                        "flows": {
                            "password": {
                                "tokenUrl": "/account/authorization",
                                "scopes": {}
                            }
                        }
                    }
                }
            },
            "paths": {
                "/shows": { "get": { "summary": "List shows" } }
            }
        }"#;
        let bundle = synthesize_from_openapi("bb-cli", "bb.json", spec, PolicyMode::CleanRoom)
            .unwrap();
        assert_eq!(
            bundle.target.auth,
            AuthFlow::BearerToken {
                env_var: "BB_CLI_TOKEN".to_string(),
                refresh_url: Some("https://api.britbox.test/account/authorization".to_string()),
            }
        );

        let pkce_spec = r#"{
            "openapi": "3.0.3",
            "info": { "title": "PkceRelative" },
            "servers": [{ "url": "https://auth.example.test/api" }],
            "components": {
                "securitySchemes": {
                    "oauth": {
                        "type": "oauth2",
                        "flows": {
                            "authorizationCode": {
                                "authorizationUrl": "/oauth/authorize",
                                "tokenUrl": "/oauth/token",
                                "scopes": { "read": "Read access" }
                            }
                        }
                    }
                }
            },
            "paths": {
                "/me": { "get": { "summary": "Get profile" } }
            }
        }"#;
        let pkce_bundle = synthesize_from_openapi(
            "pkce-cli",
            "pkce.json",
            pkce_spec,
            PolicyMode::CleanRoom,
        )
        .unwrap();
        assert_eq!(
            pkce_bundle.target.auth,
            AuthFlow::OAuth2Pkce {
                authorize_url: "https://auth.example.test/oauth/authorize".to_string(),
                token_url: "https://auth.example.test/oauth/token".to_string(),
                scopes: vec!["read".to_string()],
            }
        );
    }

    #[test]
    fn openapi_multi_auth_prefers_top_level_security_then_scheme_priority() {
        // Without top-level `security`, bearer/oauth2/basic beat arbitrary lexicographically-earlier apiKey schemes.
        let no_top_security = r#"{
            "openapi": "3.0.3",
            "info": { "title": "MultiAuthFallback" },
            "servers": [{ "url": "https://api.multi.test" }],
            "components": {
                "securitySchemes": {
                    "Customkey2": { "type": "apiKey", "in": "header", "name": "X-2" },
                    "bearerAuth": { "type": "http", "scheme": "bearer" },
                    "oauthCode": {
                        "type": "oauth2",
                        "flows": {
                            "authorizationCode": {
                                "authorizationUrl": "https://api.multi.test/auth",
                                "tokenUrl": "https://api.multi.test/token",
                                "scopes": {}
                            }
                        }
                    }
                }
            },
            "paths": { "/records": { "get": { "summary": "List records" } } }
        }"#;
        let b1 = synthesize_from_openapi(
            "multi-cli",
            "multi.json",
            no_top_security,
            PolicyMode::CleanRoom,
        )
        .unwrap();
        assert_eq!(
            b1.target.auth,
            AuthFlow::BearerToken {
                env_var: "MULTI_CLI_TOKEN".to_string(),
                refresh_url: None,
            }
        );

        // With explicit top-level `security`, the first referenced scheme wins.
        let with_top_security = r#"{
            "openapi": "3.0.3",
            "info": { "title": "MultiAuthExplicit" },
            "servers": [{ "url": "https://api.multi.test" }],
            "security": [{ "zApiKey": [] }, { "aBearer": [] }],
            "components": {
                "securitySchemes": {
                    "aBearer": { "type": "http", "scheme": "bearer" },
                    "zApiKey": { "type": "apiKey", "in": "header", "name": "X-Custom-Key" }
                }
            },
            "paths": { "/records": { "get": { "summary": "List records" } } }
        }"#;
        let b2 = synthesize_from_openapi(
            "multi-cli",
            "multi2.json",
            with_top_security,
            PolicyMode::CleanRoom,
        )
        .unwrap();
        assert_eq!(
            b2.target.auth,
            AuthFlow::ApiKey {
                placement: ParamLocation::Header,
                name: "X-Custom-Key".to_string(),
                env_var: "MULTI_CLI_API_KEY".to_string(),
            }
        );
    }

    #[test]
    fn derive_command_path_strips_json_xml_and_kebab_cases_pascal_case() {
        assert_eq!(derive_command_path("GET", "/2010-04-01/Accounts.json"), "accounts list");
        assert_eq!(derive_command_path("GET", "/lists.json"), "lists list");
        assert_eq!(
            derive_command_path("GET", "/2010-04-01/Accounts/{Sid}/AuthorizedConnectApps.json"),
            "authorized-connect-apps list"
        );
        assert_eq!(derive_command_path("GET", "/v1/Feeds.xml"), "feeds list");
        assert_eq!(derive_command_path("POST", "/v1/UserProfiles"), "user-profiles create");
    }
}



